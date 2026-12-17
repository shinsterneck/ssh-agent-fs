// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Shin Sterneck
//
// ssh-agent-fs - read-only FUSE filesystem exposing the SSH agent's
// public keys as predictable files for use in ~/.ssh/config.

use ssh_agent_client_rs::{Client, Identity};

use fuser::{
    FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry,
    Request,
};
use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// TTL settings
const TTL: Duration = Duration::from_secs(1);
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const AGENT_TIMEOUT: Duration = Duration::from_secs(3);
const AGENT_RETRY_INTERVAL: Duration = Duration::from_secs(5);

const ROOT_INO: u64 = 1;

#[derive(Clone)]
struct KeyFile {
    name: String,
    content: Vec<u8>,
    ino: u64,
}

struct SshAgentFs {
    sock_path: String,
    entries: HashMap<u64, KeyFile>,
    name_to_ino: HashMap<String, u64>,
    next_ino: u64,
    last_refresh: SystemTime,
    next_refresh: SystemTime,
    agent_error: Option<String>,
    reported_skips: HashSet<String>,
    uid: u32,
    gid: u32,
}

impl SshAgentFs {
    fn new(sock_path: String) -> Self {
        Self {
            sock_path,
            entries: HashMap::new(),
            name_to_ino: HashMap::new(),
            next_ino: 2,
            // Force first refresh on first call.
            last_refresh: UNIX_EPOCH,
            next_refresh: UNIX_EPOCH,
            agent_error: None,
            reported_skips: HashSet::new(),
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        }
    }

    /// Re-query the agent and rebuild entry tables. If ssh-agent is unreachable, keep whatever was cached.
    /// Returns whether the agent answered.
    fn refresh(&mut self) -> bool {
        let mut client = match connect_agent(Path::new(&self.sock_path)) {
            Ok(c) => c,
            Err(e) => {
                self.agent_failed(format!("connect failed: {e}"));
                return false;
            }
        };

        let identities = match client.list_all_identities() {
            Ok(v) => v,
            Err(e) => {
                self.agent_failed(format!("listing identities failed: {e}"));
                return false;
            }
        };
        if self.agent_error.take().is_some() {
            eprintln!("ssh-agent-fs: agent reachable again");
        }

        let mut keys: Vec<KeyInfo> = Vec::new();
        let mut contents: Vec<Vec<u8>> = Vec::new();

        for identity in identities {
            let (comment, fp_label, openssh_result) = match &identity {
                Identity::PublicKey(pk) => {
                    let label = fingerprint_label(
                        pk.algorithm().as_str(),
                        &pk.fingerprint(ssh_key::HashAlg::Sha256),
                        false,
                    );
                    (pk.comment().to_string(), label, pk.to_openssh())
                }
                Identity::Certificate(cert) => {
                    let label = fingerprint_label(
                        cert.algorithm().as_str(),
                        &cert.public_key().fingerprint(ssh_key::HashAlg::Sha256),
                        true,
                    );
                    (cert.comment().to_string(), label, cert.to_openssh())
                }
            };

            let openssh = match openssh_result {
                Ok(s) => s,
                Err(e) => {
                    if self.reported_skips.insert(fp_label.clone()) {
                        eprintln!("ssh-agent-fs: skipping key {fp_label}: {e}");
                    }
                    continue;
                }
            };
            let mut content = openssh.into_bytes();
            content.push(b'\n');

            keys.push(KeyInfo { comment, fp_label });
            contents.push(content);
        }

        let mut new_entries: HashMap<u64, KeyFile> = HashMap::new();
        let mut new_name_to_ino: HashMap<String, u64> = HashMap::new();

        for (name, content) in assign_names(&keys).into_iter().zip(contents) {
            let previous = self
                .name_to_ino
                .get(&name)
                .copied()
                .filter(|ino| self.entries.get(ino).is_some_and(|e| e.content == content));
            let ino = match previous {
                Some(ino) => ino,
                None => {
                    let ino = self.next_ino;
                    self.next_ino += 1;
                    ino
                }
            };

            new_name_to_ino.insert(name.clone(), ino);
            new_entries.insert(ino, KeyFile { name, content, ino });
        }

        self.entries = new_entries;
        self.name_to_ino = new_name_to_ino;
        self.last_refresh = SystemTime::now();
        true
    }

    /// Record an agent failure, logging it only if it differs from the one
    /// already reported. Cached keys keep being served meanwhile.
    fn agent_failed(&mut self, msg: String) {
        if self.agent_error.as_ref() != Some(&msg) {
            eprintln!("ssh-agent-fs: {msg} (serving cached keys)");
            self.agent_error = Some(msg);
        }
    }

    fn maybe_refresh(&mut self) {
        if SystemTime::now() < self.next_refresh {
            return;
        }
        let wait = if self.refresh() {
            REFRESH_INTERVAL
        } else {
            AGENT_RETRY_INTERVAL
        };
        self.next_refresh = SystemTime::now() + wait;
    }

    fn file_attr(&self, ino: u64, size: u64) -> FileAttr {
        FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: self.last_refresh,
            mtime: self.last_refresh,
            ctime: self.last_refresh,
            crtime: self.last_refresh,
            kind: FileType::RegularFile,
            perm: 0o444,
            nlink: 1,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        }
    }

    fn dir_attr(&self) -> FileAttr {
        FileAttr {
            ino: ROOT_INO,
            size: 0,
            blocks: 0,
            atime: self.last_refresh,
            mtime: self.last_refresh,
            ctime: self.last_refresh,
            crtime: self.last_refresh,
            kind: FileType::Directory,
            perm: 0o555,
            nlink: 2,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        }
    }
}

/// Connect to the agent with read and write timeouts, so a hung agent makes
/// the request fail instead of blocking the filesystem forever.
fn connect_agent(path: &Path) -> std::io::Result<Client> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(AGENT_TIMEOUT))?;
    stream.set_write_timeout(Some(AGENT_TIMEOUT))?;
    Ok(Client::with_read_write(Box::new(stream)))
}

struct KeyInfo {
    comment: String,
    fp_label: String,
}

/// Choose a filename for every key, in agent order. Names are guaranteed to
/// be unique.
///
/// The first key with a given comment gets `<comment>.pub`. Any further key
/// with the same comment gets `<comment>_<fingerprint label>.pub`, which
/// depends only on the key itself, so that name never refers to a different
/// key when others are added, removed or reordered. (The plain name follows
/// agent order and can move.) A numeric `_N` suffix is only a last resort for
/// names that would still collide.
fn assign_names(keys: &[KeyInfo]) -> Vec<String> {
    let mut taken: HashSet<String> = HashSet::new();
    let mut seen_bases: HashSet<String> = HashSet::new();
    keys.iter()
        .map(|k| {
            let base = sanitize_name(&k.comment).unwrap_or_else(|| k.fp_label.clone());
            let base = if seen_bases.insert(base.clone()) || base == k.fp_label {
                base
            } else {
                format!("{base}_{}", k.fp_label)
            };
            let name = unique_name(&base, &taken);
            taken.insert(name.clone());
            name
        })
        .collect()
}

/// `<base>.pub` if free, otherwise the first free `<base>_N.pub`.
fn unique_name(base: &str, taken: &HashSet<String>) -> String {
    let plain = format!("{base}.pub");
    if !taken.contains(&plain) {
        return plain;
    }
    (1..)
        .map(|n| format!("{base}_{n}.pub"))
        .find(|candidate| !taken.contains(candidate))
        .expect("an unbounded range always yields a free name")
}

/// Make a comment safe to use as a single filename component. Returns `None`
/// if there's nothing left after stripping path-unfriendly chars - the caller
/// then falls back to a fingerprint-based label.
fn sanitize_name(s: &str) -> Option<String> {
    let cleaned: String = s
        .chars()
        .map(|c| match c {
            '/' | '\\' | '\0' => '_',
            c if c.is_control() || c.is_whitespace() => '_',
            c => c,
        })
        .collect();
    let trimmed = cleaned.trim_matches('_').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Build a stable, filename-safe label from a key's algorithm and SHA256
/// fingerprint, e.g. `ed25519-SHA256_C_9O1TB2`. Certificates get a `-cert`
/// marker so they never share a label with their plain key.
fn fingerprint_label(algorithm: &str, fp: &ssh_key::Fingerprint, is_cert: bool) -> String {
    let algo = algorithm.strip_prefix("ssh-").unwrap_or(algorithm);
    let algo = if is_cert {
        format!("{algo}-cert")
    } else {
        algo.to_string()
    };

    let suffix: String = fp
        .to_string()
        .split(':')
        .nth(1)
        .unwrap_or("")
        .chars()
        .take(8)
        .map(|c| match c {
            '/' | '+' | '=' => '_',
            c => c,
        })
        .collect();

    format!("{algo}-SHA256_{suffix}")
}

impl Filesystem for SshAgentFs {
    fn lookup(&mut self, _req: &Request, parent: u64, name: &OsStr, reply: ReplyEntry) {
        if parent != ROOT_INO {
            reply.error(libc::ENOENT);
            return;
        }
        self.maybe_refresh();

        let name = match name.to_str() {
            Some(s) => s,
            None => {
                reply.error(libc::ENOENT);
                return;
            }
        };
        match self.name_to_ino.get(name).copied() {
            Some(ino) => match self.entries.get(&ino) {
                Some(entry) => {
                    let attr = self.file_attr(ino, entry.content.len() as u64);
                    reply.entry(&TTL, &attr, 0);
                }
                None => reply.error(libc::ENOENT),
            },
            None => reply.error(libc::ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request, ino: u64, reply: ReplyAttr) {
        if ino == ROOT_INO {
            reply.attr(&TTL, &self.dir_attr());
            return;
        }
        self.maybe_refresh();
        match self.entries.get(&ino) {
            Some(entry) => {
                let attr = self.file_attr(ino, entry.content.len() as u64);
                reply.attr(&TTL, &attr);
            }
            None => reply.error(libc::ENOENT),
        }
    }

    fn read(
        &mut self,
        _req: &Request,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        self.maybe_refresh();
        match self.entries.get(&ino) {
            Some(entry) => {
                let len = entry.content.len();
                let start = (offset as usize).min(len);
                let end = start.saturating_add(size as usize).min(len);
                reply.data(&entry.content[start..end]);
            }
            None => reply.error(libc::ENOENT),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        if ino != ROOT_INO {
            reply.error(libc::ENOENT);
            return;
        }
        self.maybe_refresh();

        let mut entries: Vec<(u64, FileType, String)> = Vec::with_capacity(self.entries.len() + 2);
        entries.push((ROOT_INO, FileType::Directory, ".".to_string()));
        entries.push((ROOT_INO, FileType::Directory, "..".to_string()));
        for e in self.entries.values() {
            entries.push((e.ino, FileType::RegularFile, e.name.clone()));
        }

        for (i, (entry_ino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(entry_ino, (i + 1) as i64, kind, &name) {
                break;
            }
        }
        reply.ok();
    }
}

fn default_mountpoint(uid: u32) -> Result<PathBuf, String> {
    let mut errors = Vec::new();
    for mountpoint in available_mountpoints(uid) {
        match ensure_safe_dir(&mountpoint, uid) {
            Ok(()) => return Ok(mountpoint),
            Err(e) => errors.push(format!("  {}: {e}", mountpoint.display())),
        }
    }
    Err(format!(
        "no suitable runtime directory found:\n{}",
        errors.join("\n")
    ))
}

fn available_mountpoints(uid: u32) -> Vec<PathBuf> {
    let mut out = Vec::new();

    if let Ok(xdg) = env::var("XDG_RUNTIME_DIR") {
        if !xdg.is_empty() {
            out.push(PathBuf::from(xdg).join("ssh-agent-fs"));
        }
    }

    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if run_user.is_dir() {
        let p = run_user.join("ssh-agent-fs");
        if !out.contains(&p) {
            out.push(p);
        }
    }

    if let Ok(tmp) = env::var("TMPDIR") {
        if !tmp.is_empty() {
            out.push(PathBuf::from(tmp).join(format!("ssh-agent-fs-{uid}")));
        }
    }

    out.push(PathBuf::from(format!("/tmp/ssh-agent-fs-{uid}")));
    out
}

/// Create `path` (and any missing intermediate components inside an
/// already-trusted parent) with mode 0700, or verify it's already a directory
/// owned by `expected_uid`. Uses `symlink_metadata` so a symlink pointed at a
/// directory *not* owned is rejected even if the target check would pass.
fn ensure_safe_dir(path: &Path, expected_uid: u32) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if !md.file_type().is_dir() {
                return Err(format!("not a directory (got {:?})", md.file_type()));
            }
            if md.uid() != expected_uid {
                return Err(format!(
                    "owned by uid {} (expected {expected_uid}); refusing to mount",
                    md.uid()
                ));
            }
            let mode = md.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod 0700 failed: {e}"))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|e| format!("create: {e}"))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 0700 failed: {e}"))?;
            Ok(())
        }
        Err(e) => Err(format!("stat: {e}")),
    }
}

fn print_help(prog: &str) {
    println!(
        "Usage: {prog} [MOUNTPOINT]

Mounts a FUSE filesystem exposing the SSH agent's public keys as predictable
files (one .pub per identity), so you can reference them in ~/.ssh/config or
in other SSH clients.

If MOUNTPOINT is omitted, a per-user runtime directory is chosen automatically:
  $XDG_RUNTIME_DIR/ssh-agent-fs/   (preferred)
  /run/user/$UID/ssh-agent-fs/
  $TMPDIR/ssh-agent-fs-$UID/
  /tmp/ssh-agent-fs-$UID/

The chosen directory will be created with mode 0700 if it doesn't exist, and
the process refuses to start if it exists but is owned by another user.

Environment:
  SSH_AUTH_SOCK   required; path to the SSH agent's Unix socket."
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let prog = args.first().map(String::as_str).unwrap_or("ssh-agent-fs");

    let uid = unsafe { libc::getuid() };

    let mountpoint: PathBuf = match args.get(1).map(String::as_str) {
        Some("-h") | Some("--help") => {
            print_help(prog);
            return;
        }
        Some(p) => {
            let p = PathBuf::from(p);
            if let Err(e) = ensure_safe_dir(&p, uid) {
                eprintln!("ssh-agent-fs: {}: {e}", p.display());
                std::process::exit(1);
            }
            p
        }
        None => match default_mountpoint(uid) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("ssh-agent-fs: {e}");
                std::process::exit(1);
            }
        },
    };

    let sock_path =
        env::var("SSH_AUTH_SOCK").expect("SSH_AUTH_SOCK is not set; is your agent running?");

    eprintln!("ssh-agent-fs: mounting at {}", mountpoint.display());

    let fs = SshAgentFs::new(sock_path);

    let options = vec![
        MountOption::RO,
        MountOption::FSName("ssh-agent".to_string()),
        MountOption::Subtype("sshagentfs".to_string()),
        MountOption::AutoUnmount,
        MountOption::DefaultPermissions,
    ];

    if let Err(e) = fuser::mount2(fs, &mountpoint, &options) {
        eprintln!("ssh-agent-fs: mount failed: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn sanitize_passes_through_clean_input() {
        assert_eq!(sanitize_name("work-laptop").as_deref(), Some("work-laptop"));
        assert_eq!(
            sanitize_name("alice@example.com").as_deref(),
            Some("alice@example.com")
        );
    }

    #[test]
    fn sanitize_replaces_path_separators_and_whitespace() {
        assert_eq!(sanitize_name("hello world").as_deref(), Some("hello_world"));
        assert_eq!(sanitize_name("a/b\\c").as_deref(), Some("a_b_c"));
    }

    #[test]
    fn sanitize_returns_none_for_empty_or_garbage_only() {
        assert_eq!(sanitize_name(""), None);
        assert_eq!(sanitize_name("   "), None);
        assert_eq!(sanitize_name("///"), None);
        assert_eq!(sanitize_name("\t\n  "), None);
    }

    fn key(comment: &str, fp_label: &str) -> KeyInfo {
        KeyInfo {
            comment: comment.to_string(),
            fp_label: fp_label.to_string(),
        }
    }

    #[test]
    fn assign_names_uses_comment_or_fingerprint() {
        let names = assign_names(&[
            key("work", "ed25519-SHA256_aaaa"),
            key("", "rsa-SHA256_bbbb"),
        ]);
        assert_eq!(names, ["work.pub", "rsa-SHA256_bbbb.pub"]);
    }

    #[test]
    fn assign_names_never_produces_duplicates() {
        let names = assign_names(&[
            key("work", "a"),
            key("work", "b"),
            key("work_1", "c"),
            key("work_1", "d"),
        ]);
        let unique: HashSet<&String> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "duplicate names: {names:?}");
    }

    #[test]
    fn assign_names_qualifies_duplicate_comments_with_fingerprint() {
        let names = assign_names(&[
            key("work", "ed25519-SHA256_aaaa"),
            key("work", "rsa-SHA256_bbbb"),
        ]);
        assert_eq!(names, ["work.pub", "work_rsa-SHA256_bbbb.pub"]);
    }

    #[test]
    fn assign_names_duplicate_name_does_not_depend_on_other_keys() {
        let before = assign_names(&[key("work", "a"), key("work", "b"), key("work", "c")]);
        let after = assign_names(&[key("work", "a"), key("work", "c")]);
        assert_eq!(before[2], "work_c.pub");
        assert_eq!(after[1], "work_c.pub");
    }

    #[test]
    fn fingerprint_label_is_stable_for_known_key() {
        let key_str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcv0iqu0jysOQa1yqNUYZ02NtFL8Aw3GdMr8wMjqOQy";
        let pk = ssh_key::PublicKey::from_str(key_str).expect("parse known test key");
        let label = fingerprint_label(
            pk.algorithm().as_str(),
            &pk.fingerprint(ssh_key::HashAlg::Sha256),
            false,
        );

        assert!(label.starts_with("ed25519-SHA256_"), "got: {label}");
        let suffix = &label["ed25519-SHA256_".len()..];
        assert_eq!(suffix.len(), 8, "suffix should be 8 chars, got {suffix:?}");
        assert!(
            suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "suffix must be filename-safe, got {suffix:?}",
        );

        let label2 = fingerprint_label(
            pk.algorithm().as_str(),
            &pk.fingerprint(ssh_key::HashAlg::Sha256),
            false,
        );
        assert_eq!(label, label2);
    }

    #[test]
    fn fingerprint_label_strips_ssh_prefix() {
        let key_str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcv0iqu0jysOQa1yqNUYZ02NtFL8Aw3GdMr8wMjqOQy";
        let pk = ssh_key::PublicKey::from_str(key_str).unwrap();
        let fp = pk.fingerprint(ssh_key::HashAlg::Sha256);
        let label = fingerprint_label("ssh-ed25519", &fp, false);
        assert!(
            label.starts_with("ed25519-SHA256_"),
            "should strip ssh- prefix, got: {label}"
        );

        let cert_label = fingerprint_label("ssh-ed25519", &fp, true);
        assert!(
            cert_label.starts_with("ed25519-cert-SHA256_"),
            "should mark certificates, got: {cert_label}"
        );
        assert_ne!(label, cert_label);
    }
}
