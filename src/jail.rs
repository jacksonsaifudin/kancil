//! Workspace file jail for the v1 file tools (`file_list`, `file_read`,
//! `file_write`, `file_delete` — the only built-in tools in v1).
//!
//! The jail is enforced at open time, never check-then-open:
//! - Preferred: `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`
//!   relative to a workspace-root directory fd.
//! - Fallback: fd-relative traversal, opening each path component with
//!   `openat(dirfd, name, O_NOFOLLOW)` and descending fd by fd.
//! - If neither mechanism is available, file tools refuse to run
//!   (fail closed) rather than falling back to canonicalize-then-open.
//!
//! Symlinks at any component (including the final one), `..`, and absolute
//! paths are refused. Opens refuse FIFOs, devices, sockets, and any
//! non-regular file (checked via `fstat` on the opened fd, not the path).
//! A regular file with link count > 1 is refused for read/write/delete: a
//! hardlink can name an inode whose other name lives outside the jail.
//! Residual race, honestly: an external actor with workspace write access
//! could create a hardlink after the check; that does not widen what the
//! already-opened fd can reach, and writes re-check the temp file's link
//! count before rename. The real mitigation is workspace permissions.
//! `file_delete` refuses directories entirely in v1 (files only, no
//! recursive delete) and is approval-gated by the caller. `file_list`
//! marks symlink entries without following them.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// Which open mechanism the jail uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JailMechanism {
    Openat2,
    FdRelative,
}

impl JailMechanism {
    pub fn name(&self) -> &'static str {
        match self {
            JailMechanism::Openat2 => {
                "openat2 RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV"
            }
            JailMechanism::FdRelative => "fd-relative openat(O_NOFOLLOW) per component",
        }
    }
}

/// One `file_list` entry. Symlinks are marked, never followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub name: String,
    /// "file", "dir", "symlink", or "other".
    pub kind: &'static str,
    pub size: u64,
    /// False for non-UTF-8 names: shown escaped and tagged, never
    /// reusable as a literal path (L2).
    pub addressable: bool,
}

const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn cstring(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("path contains a NUL byte: {s:?}"))
}

/// Validate a jail-relative path and split it into components.
/// Rejects absolute paths, `..`, empty components, and NUL bytes.
/// An empty path (or ".") names the workspace root itself and is only
/// meaningful for `file_list`; callers that need a file reject it.
pub fn path_components(path: &str) -> Result<Vec<String>, String> {
    if path.contains('\0') {
        return Err("path contains a NUL byte".to_string());
    }
    if path.starts_with('/') {
        return Err(format!(
            "absolute paths are refused by the file jail: {path}"
        ));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for comp in trimmed.split('/') {
        match comp {
            "" => return Err(format!("path has an empty component: {path}")),
            "." => return Err(format!("path component '.' is refused: {path}")),
            ".." => {
                return Err(format!(
                    "path traversal '..' is refused by the file jail: {path}"
                ))
            }
            c => out.push(c.to_string()),
        }
    }
    Ok(out)
}

/// Canonical identity of a jail-relative target: exactly the
/// components [`path_components`] hands to every jail operation
/// (read/write/delete/precondition), rejoined with `/`. This is
/// the ONE normalization shared by the jail and by effect
/// identity (anti-replay), so representations the jail treats as
/// the same file can never look like different effects: trailing
/// slashes are dropped (`note.txt/` == `note.txt`), and the
/// workspace root (`""`, `"."`, `"./"`) canonicalizes to `""`.
/// Forms the jail refuses outright — `./note.txt`, `a//b`,
/// `a/./b`, `..`, absolute paths — are refused here too, so they
/// can never reach a mutation under any spelling.
pub fn canonical_relative_path(path: &str) -> Result<String, String> {
    Ok(path_components(path)?.join("/"))
}

fn fstat(fd: i32) -> Result<libc::stat, String> {
    // SAFETY: stat is plain data; fstat fills it or returns -1.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            return Err(format!("fstat failed: {}", std::io::Error::last_os_error()));
        }
        Ok(st)
    }
}

fn fstatat_nofollow(dirfd: i32, name: &[u8]) -> Result<Option<libc::stat>, String> {
    let cname = CString::new(name).map_err(|_| "path contains a NUL byte".to_string())?;
    // SAFETY: as above; AT_SYMLINK_NOFOLLOW never follows the final link.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(dirfd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) != 0 {
            if errno() == libc::ENOENT {
                return Ok(None);
            }
            return Err(format!(
                "cannot stat {}: {}",
                String::from_utf8_lossy(name),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Some(st))
    }
}

/// Mount id of an open fd via statx(2) (stx_mnt_id at offset 0x90
/// in struct statx, kernel >= 5.8 with STATX_MNT_ID). None when the
/// kernel/filesystem does not report it. Bind mounts share st_dev
/// with their source filesystem, so device checks alone cannot see
/// them; mount-id comparison can (H9).
fn mnt_id_fd(fd: i32) -> Option<u64> {
    statx_mnt_id(fd, "", libc::AT_EMPTY_PATH)
}

fn mnt_id_at(dirfd: i32, name: &[u8]) -> Option<u64> {
    let cname = CString::new(name).ok()?;
    statx_mnt_id(dirfd, cname.to_str().ok()?, libc::AT_SYMLINK_NOFOLLOW)
}

fn statx_mnt_id(dirfd: i32, path: &str, flags: i32) -> Option<u64> {
    const STATX_MNT_ID: u32 = 0x0000_1000;
    let cpath = CString::new(path).ok()?;
    let mut buf = [0u8; 256];
    // SAFETY: statx syscall with a 256-byte buffer (sizeof struct
    // statx) and a valid C path; AT_EMPTY_PATH uses dirfd itself.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dirfd,
            cpath.as_ptr(),
            flags,
            STATX_MNT_ID,
            buf.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return None;
    }
    let mask = u32::from_ne_bytes(buf[0..4].try_into().ok()?);
    if mask & STATX_MNT_ID == 0 {
        return None;
    }
    Some(u64::from_ne_bytes(buf[144..152].try_into().ok()?))
}

/// Display form of a directory entry name: UTF-8 as-is, other bytes
/// escaped as \xNN so distinct non-UTF-8 names stay distinct.
fn display_name(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        // Escape backslashes so a literal name containing the text
        // of an escape can never collide with an escaped name.
        Ok(text) => text.replace('\\', "\\\\"),
        Err(_) => bytes
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() && *b != b'\\' {
                    (*b as char).to_string()
                } else {
                    format!("\\x{b:02x}")
                }
            })
            .collect(),
    }
}

fn kind_of(mode: libc::mode_t) -> &'static str {
    match mode & libc::S_IFMT {
        libc::S_IFREG => "file",
        libc::S_IFDIR => "dir",
        libc::S_IFLNK => "symlink",
        _ => "other",
    }
}

/// Refuse anything that is not a regular file with a single link.
/// Checked on the opened fd (`fstat`), never on the path.
fn check_regular_single_link(st: &libc::stat, what: &str) -> Result<(), String> {
    let kind = kind_of(st.st_mode);
    if kind != "file" {
        return Err(format!(
            "refusing to open {what}: it is a {kind}, not a regular file \
             (FIFOs, devices, sockets, directories and symlinks are refused)"
        ));
    }
    if st.st_nlink > 1 {
        return Err(format!(
            "refusing {what}: link count {} > 1 (hardlink could name an \
             inode outside the workspace jail)",
            st.st_nlink
        ));
    }
    Ok(())
}

/// A workspace jail rooted at a directory fd.
pub struct Jail {
    root: OwnedFd,
    root_path: PathBuf,
    root_canonical: PathBuf,
    root_mnt_id: Option<u64>,
    mechanism: JailMechanism,
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub max_list_entries: usize,
}

impl Jail {
    /// Open the workspace root (creating it if missing) and pick the
    /// strongest available mechanism. Fails closed when neither openat2
    /// nor fd-relative traversal can work.
    pub fn open(
        workspace: &Path,
        max_read_bytes: u64,
        max_write_bytes: u64,
        max_list_entries: usize,
    ) -> Result<Jail, String> {
        Self::open_with(
            workspace,
            max_read_bytes,
            max_write_bytes,
            max_list_entries,
            None,
        )
    }

    /// Like `open`, optionally forcing a mechanism (used by tests to prove
    /// the fallback path; forcing an unavailable mechanism fails closed).
    pub fn open_with(
        workspace: &Path,
        max_read_bytes: u64,
        max_write_bytes: u64,
        max_list_entries: usize,
        force: Option<JailMechanism>,
    ) -> Result<Jail, String> {
        // Created atomically 0700 per component, never
        // create_dir_all-then-chmod (M4).
        crate::ensure_private_dir(workspace)?;
        let cpath = CString::new(workspace.as_os_str().as_bytes())
            .map_err(|_| "workspace path contains a NUL byte".to_string())?;
        // SAFETY: open with O_DIRECTORY|O_NOFOLLOW on a valid C string.
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "cannot open workspace {} as a directory (symlink roots are refused): {}",
                workspace.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fd is a fresh owned descriptor.
        let root = unsafe { OwnedFd::from_raw_fd(fd) };
        // The jail's race guarantees assume only the operator can write
        // the workspace: enforce ownership and no group/world write.
        {
            let st = fstat(root.as_raw_fd())?;
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if st.st_uid != euid {
                return Err(format!(
                    "workspace {} is owned by uid {}, not the current user {}; \
                     refusing file tools",
                    workspace.display(),
                    st.st_uid,
                    euid
                ));
            }
            if st.st_mode & 0o077 != 0 {
                // Refuse, never chmod: a shared workspace (e.g.
                // workspace = "." in a shared cwd) must not have
                // its permissions silently changed for other
                // services. The operator chmods deliberately or
                // chooses a private workspace directory.
                return Err(format!(
                    "workspace {} has mode {:03o}, not private 0700; \
                     refusing file tools without changing its \
                     permissions (chmod 0700 it deliberately, or \
                     choose a private workspace directory)",
                    workspace.display(),
                    st.st_mode & 0o777
                ));
            }
        }
        let mechanism = match force {
            Some(m) => {
                if m == JailMechanism::Openat2 && !Self::probe_openat2(root.as_raw_fd()) {
                    return Err(
                        "openat2 is not available on this kernel; file tools refuse \
                         to run without a jail mechanism (fail closed)"
                            .to_string(),
                    );
                }
                m
            }
            None => {
                if Self::probe_openat2(root.as_raw_fd()) {
                    JailMechanism::Openat2
                } else {
                    // fd-relative openat(O_NOFOLLOW) is POSIX; if even that
                    // fails on "." the jail cannot work at all.
                    let dot = cstring(".")?;
                    // SAFETY: openat on the root fd.
                    let probe = unsafe {
                        libc::openat(
                            root.as_raw_fd(),
                            dot.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if probe < 0 {
                        return Err("no file-jail mechanism available (openat2 unsupported and \
                             fd-relative openat failed); file tools refuse to run \
                             (fail closed)"
                            .to_string());
                    }
                    // SAFETY: probe is a fresh owned descriptor.
                    drop(unsafe { OwnedFd::from_raw_fd(probe) });
                    JailMechanism::FdRelative
                }
            }
        };
        let root_mnt_id = mnt_id_fd(root.as_raw_fd());
        if mechanism == JailMechanism::FdRelative && root_mnt_id.is_none() {
            // Without openat2 RESOLVE_NO_XDEV and without statx
            // mount ids, a bind mount inside the workspace would be
            // invisible; fail closed (H9).
            return Err(
                "no mount-crossing protection available (openat2 unsupported \
                 and statx mount id unavailable); file tools refuse to run \
                 (fail closed)"
                    .to_string(),
            );
        }
        Ok(Jail {
            root_canonical: workspace
                .canonicalize()
                .unwrap_or_else(|_| workspace.to_path_buf()),
            root,
            root_path: workspace.to_path_buf(),
            root_mnt_id,
            mechanism,
            max_read_bytes,
            max_write_bytes,
            max_list_entries,
        })
    }

    fn probe_openat2(rootfd: i32) -> bool {
        let dot = match CString::new(".") {
            Ok(c) => c,
            Err(_) => return false,
        };
        let how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH
                | RESOLVE_NO_MAGICLINKS
                | RESOLVE_NO_SYMLINKS
                | RESOLVE_NO_XDEV,
        };
        // SAFETY: openat2 syscall with a valid open_how of known size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                rootfd,
                dot.as_ptr(),
                &how as *const OpenHow,
                std::mem::size_of::<OpenHow>(),
            )
        };
        if fd < 0 {
            return false;
        }
        // SAFETY: fd is a fresh owned descriptor.
        drop(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        true
    }

    pub fn mechanism(&self) -> JailMechanism {
        self.mechanism
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Open `components` relative to `dirfd` with the jail mechanism.
    /// `flags` must not include O_CREAT (creation goes through the parent
    /// fd with O_EXCL in `write`).
    fn check_mount(&self, fd: i32, what: &str) -> Result<(), String> {
        if let Some(root_mnt) = self.root_mnt_id {
            // Fallback mechanism: a missing per-object mount ID is
            // fail-closed, never a pass (H9).
            let Some(mnt) = mnt_id_fd(fd) else {
                return Err(format!(
                    "refusing {what}: cannot determine its mount id; \
                     the jail fails closed without openat2"
                ));
            };
            if mnt != root_mnt {
                return Err(format!(
                    "refusing {what}: it is on a different mount than the \
                     workspace root (bind mount crossing the jail)"
                ));
            }
        }
        Ok(())
    }

    fn check_mount_at(&self, dirfd: i32, name: &[u8], what: &str) -> Result<(), String> {
        if let Some(root_mnt) = self.root_mnt_id {
            let Some(mnt) = mnt_id_at(dirfd, name) else {
                return Err(format!(
                    "refusing {what}: cannot determine its mount id; \
                     the jail fails closed without openat2"
                ));
            };
            if mnt != root_mnt {
                return Err(format!(
                    "refusing {what}: it is on a different mount than the \
                     workspace root (bind mount crossing the jail)"
                ));
            }
        }
        Ok(())
    }

    /// The opened parent directory must still live beneath the
    /// workspace root (reparenting detection, M3): /proc/self/fd
    /// names the directory's current path. A race between this
    /// check and the mutation remains (documented residual), but a
    /// parent already moved outside is refused before any effect.
    fn check_parent_in_workspace(&self, parent: &OwnedFd, what: &str) -> Result<(), String> {
        let link = format!("/proc/self/fd/{}", parent.as_raw_fd());
        match std::fs::read_link(&link) {
            Ok(target) => {
                let text = target.to_string_lossy();
                let clean = text.strip_suffix(" (deleted)").unwrap_or(&text);
                if text.ends_with(" (deleted)")
                    || !Path::new(clean).starts_with(&self.root_canonical)
                {
                    return Err(format!(
                        "refusing {what}: parent directory was moved outside \
                         the workspace (now {clean})"
                    ));
                }
                Ok(())
            }
            Err(e) => Err(format!(
                "refusing {what}: cannot verify the parent directory is \
                 still inside the workspace ({e}); failing closed"
            )),
        }
    }

    fn open_components(
        &self,
        dirfd: i32,
        components: &[String],
        flags: i32,
    ) -> Result<OwnedFd, String> {
        if components.is_empty() {
            // The root itself: dup the directory fd.
            // SAFETY: F_DUPFD_CLOEXEC on a valid fd.
            let fd = unsafe { libc::fcntl(dirfd, libc::F_DUPFD_CLOEXEC, 0) };
            if fd < 0 {
                return Err(format!(
                    "cannot dup workspace fd: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // SAFETY: fresh owned descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        match self.mechanism {
            JailMechanism::Openat2 => {
                let joined = components.join("/");
                let cpath = cstring(&joined)?;
                let how = OpenHow {
                    flags: (flags | libc::O_CLOEXEC) as u64,
                    mode: 0,
                    resolve: RESOLVE_BENEATH
                        | RESOLVE_NO_MAGICLINKS
                        | RESOLVE_NO_SYMLINKS
                        | RESOLVE_NO_XDEV,
                };
                // SAFETY: openat2 with RESOLVE_BENEATH confines resolution
                // to beneath dirfd; symlinks that would escape fail ELOOP.
                let fd = unsafe {
                    libc::syscall(
                        libc::SYS_openat2,
                        dirfd,
                        cpath.as_ptr(),
                        &how as *const OpenHow,
                        std::mem::size_of::<OpenHow>(),
                    )
                };
                if fd < 0 {
                    let e = errno();
                    return Err(Self::open_error(&joined, e));
                }
                // SAFETY: fresh owned descriptor.
                let owned = unsafe { OwnedFd::from_raw_fd(fd as i32) };
                self.check_mount(owned.as_raw_fd(), &joined)?;
                Ok(owned)
            }
            JailMechanism::FdRelative => {
                let mut current: Option<OwnedFd> = None;
                let mut cur_fd = dirfd;
                for (i, comp) in components.iter().enumerate() {
                    let last = i + 1 == components.len();
                    let comp_flags = if last {
                        flags | libc::O_NOFOLLOW | libc::O_CLOEXEC
                    } else {
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
                    };
                    let cname = cstring(comp)?;
                    // SAFETY: openat relative to the current directory fd;
                    // O_NOFOLLOW refuses a symlink at this component.
                    let fd = unsafe { libc::openat(cur_fd, cname.as_ptr(), comp_flags) };
                    if fd < 0 {
                        return Err(Self::open_error(&components.join("/"), errno()));
                    }
                    // SAFETY: fresh owned descriptor.
                    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                    cur_fd = owned.as_raw_fd();
                    current = Some(owned);
                }
                let owned = current.expect("non-empty components");
                self.check_mount(owned.as_raw_fd(), &components.join("/"))?;
                Ok(owned)
            }
        }
    }

    fn open_error(path: &str, e: i32) -> String {
        match e {
            libc::ELOOP => {
                format!("refusing {path}: symlink in path (the file jail never follows symlinks)")
            }
            libc::ENOENT => format!("no such file in workspace: {path}"),
            libc::ENOTDIR => format!("not a directory along path: {path}"),
            libc::EACCES | libc::EPERM => format!("permission denied in workspace: {path}"),
            _ => format!(
                "cannot open {path} in workspace: {}",
                std::io::Error::from_raw_os_error(e)
            ),
        }
    }

    /// Open the parent directory of `components` (root for one component).
    fn open_parent(&self, components: &[String]) -> Result<OwnedFd, String> {
        let parent = &components[..components.len() - 1];
        self.open_components(
            self.root.as_raw_fd(),
            parent,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    }

    /// `file_list`: entries of a workspace directory (root when `path` is
    /// empty or "."). Symlinks are marked, never followed. Output is
    /// capped at `max_list_entries`; truncation is reported.
    pub fn list(&self, path: &str) -> Result<(Vec<ListEntry>, bool), String> {
        let components = path_components(path)?;
        let dir = self.open_components(
            self.root.as_raw_fd(),
            &components,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )?;
        let st = fstat(dir.as_raw_fd())?;
        if kind_of(st.st_mode) != "dir" {
            return Err(format!("refusing to list {path}: not a directory"));
        }
        // Read entries through /proc/self/fd so the listing is bound to
        // the already-jailed fd, not to a re-resolved path.
        let proc_path = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let read_dir = std::fs::read_dir(&proc_path)
            .map_err(|e| format!("cannot list workspace directory {path}: {e}"))?;
        let mut entries = Vec::new();
        let mut truncated = false;
        for entry in read_dir {
            let entry = entry.map_err(|e| format!("cannot read directory entry: {e}"))?;
            if entries.len() >= self.max_list_entries {
                truncated = true;
                break;
            }
            let raw_name = entry.file_name();
            let addressable = std::str::from_utf8(raw_name.as_bytes()).is_ok();
            let name = if addressable {
                raw_name.to_string_lossy().to_string()
            } else {
                display_name(raw_name.as_bytes())
            };
            // fstatat on the jailed dir fd with the ORIGINAL filename
            // bytes, never following the entry (non-UTF-8 names are
            // classified correctly and shown escaped).
            let (kind, size) = match fstatat_nofollow(dir.as_raw_fd(), raw_name.as_bytes())? {
                Some(st) => (kind_of(st.st_mode), st.st_size.max(0) as u64),
                None => ("other", 0),
            };
            entries.push(ListEntry {
                name,
                kind,
                size,
                addressable,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok((entries, truncated))
    }

    /// Open a regular file for reading, with all jail checks on the fd.
    fn open_regular(&self, path: &str) -> Result<(OwnedFd, libc::stat), String> {
        let components = path_components(path)?;
        if components.is_empty() {
            return Err("path names the workspace root, not a file".to_string());
        }
        // Inspect WITHOUT opening first: a device/FIFO is refused from
        // fstatat metadata, so its driver open never runs.
        let parent = self.open_parent(&components)?;
        let name = &components[components.len() - 1];
        let before = fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())?
            .ok_or_else(|| format!("no such file in workspace: {path}"))?;
        check_regular_single_link(&before, path)?;
        self.check_mount_at(parent.as_raw_fd(), name.as_bytes(), path)?;
        let fd = self.open_components(
            self.root.as_raw_fd(),
            &components,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )?;
        let st = fstat(fd.as_raw_fd())?;
        check_regular_single_link(&st, path)?;
        if st.st_dev != before.st_dev || st.st_ino != before.st_ino {
            return Err(format!("refusing {path}: file was replaced while opening"));
        }
        Ok((fd, st))
    }

    /// `file_read`: contents of a regular file inside the jail, size-capped.
    pub fn read(&self, path: &str) -> Result<Vec<u8>, String> {
        let (fd, st) = self.open_regular(path)?;
        if st.st_size < 0 || st.st_size as u64 > self.max_read_bytes {
            return Err(format!(
                "refusing to read {path}: {} bytes exceeds max_read_bytes {}",
                st.st_size, self.max_read_bytes
            ));
        }
        let file = std::fs::File::from(fd);
        let mut buf = Vec::with_capacity(st.st_size as usize);
        // Bounded read: a file that grows (or lies about its size) can
        // never allocate past max_read_bytes + 1.
        file.take(self.max_read_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {path}: {e}"))?;
        if buf.len() as u64 > self.max_read_bytes {
            return Err(format!(
                "refusing {path}: grew past max_read_bytes {} while reading",
                self.max_read_bytes
            ));
        }
        Ok(buf)
    }

    /// Content hash precondition for approval binding: `sha256:<hex>` of
    /// the current contents, or `absent` when the file does not exist.
    /// Refuses symlinks/hardlinks/non-regular files like a read would.
    pub fn precondition(
        &self,
        path: &str,
        hash: &dyn Fn(&[u8]) -> String,
    ) -> Result<String, String> {
        let components = path_components(path)?;
        if components.is_empty() {
            return Err("path names the workspace root, not a file".to_string());
        }
        let parent = self.open_parent(&components)?;
        let name = &components[components.len() - 1];
        match fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())? {
            None => Ok("absent".to_string()),
            Some(st) => {
                check_regular_single_link(&st, path)?;
                self.check_mount_at(parent.as_raw_fd(), name.as_bytes(), path)?;
                let bytes = self.read(path)?;
                Ok(format!("sha256:{}", hash(&bytes)))
            }
        }
    }

    /// Current precondition of `name` inside the already-opened
    /// jailed parent, hashed from the opened fd (inode pinned
    /// against the fstatat), plus the target stat when present.
    /// Used for the final re-check immediately before rename /
    /// unlink (TOCTOU narrowing): the approval-bound
    /// hash is verified as late as the filesystem allows.
    fn current_precondition(
        &self,
        parent: &OwnedFd,
        name: &str,
        path: &str,
        hash: &dyn Fn(&[u8]) -> String,
    ) -> Result<(String, Option<libc::stat>), String> {
        match fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())? {
            None => Ok(("absent".to_string(), None)),
            Some(st) => {
                check_regular_single_link(&st, path)?;
                self.check_mount_at(parent.as_raw_fd(), name.as_bytes(), path)?;
                if st.st_size < 0 || st.st_size as u64 > self.max_read_bytes {
                    return Err(format!(
                        "refusing {path}: {} bytes exceeds max_read_bytes {}",
                        st.st_size, self.max_read_bytes
                    ));
                }
                let cname = cstring(name)?;
                // SAFETY: openat in the jailed parent, nofollow.
                let fd = unsafe {
                    libc::openat(
                        parent.as_raw_fd(),
                        cname.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(format!(
                        "cannot open {path} for precondition re-check: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                // SAFETY: fresh owned descriptor.
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                let opened = fstat(fd.as_raw_fd())?;
                check_regular_single_link(&opened, path)?;
                if opened.st_dev != st.st_dev || opened.st_ino != st.st_ino {
                    return Err(format!("refusing {path}: file was replaced while opening"));
                }
                let file = std::fs::File::from(fd);
                let mut buf = Vec::new();
                file.take(self.max_read_bytes.saturating_add(1))
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("cannot read {path}: {e}"))?;
                if buf.len() as u64 > self.max_read_bytes {
                    return Err(format!(
                        "refusing {path}: grew past max_read_bytes {} while reading",
                        self.max_read_bytes
                    ));
                }
                // The name must still name the inode we hashed.
                match fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())? {
                    Some(named) if named.st_dev == st.st_dev && named.st_ino == st.st_ino => {}
                    _ => {
                        return Err(format!(
                            "refusing {path}: file was replaced during precondition re-check"
                        ))
                    }
                }
                Ok((format!("sha256:{}", hash(&buf)), Some(st)))
            }
        }
    }

    /// `file_write`: atomic write — temp file in the same jailed parent
    /// directory, fsync, link-count re-check, renameat, fsync directory.
    /// Refuses to replace a symlink/hardlink/directory/FIFO/device.
    /// Returns the number of bytes written.
    pub fn write(&self, path: &str, content: &[u8]) -> Result<u64, String> {
        self.write_checked(path, content, None, &|_| String::new())
    }

    /// `file_write` with an approval-bound precondition: the
    /// target hash is re-verified inside the jail immediately
    /// before the rename (the narrowest window the filesystem
    /// allows), and an existing target's permission bits
    /// (0o777; setuid/setgid/sticky dropped) are preserved on
    /// the replacement instead of silently resetting to 0600.
    pub fn write_checked(
        &self,
        path: &str,
        content: &[u8],
        expected_precondition: Option<&str>,
        hash: &dyn Fn(&[u8]) -> String,
    ) -> Result<u64, String> {
        if content.len() as u64 > self.max_write_bytes {
            return Err(format!(
                "refusing to write {path}: {} bytes exceeds max_write_bytes {}",
                content.len(),
                self.max_write_bytes
            ));
        }
        let components = path_components(path)?;
        if components.is_empty() {
            return Err("path names the workspace root, not a file".to_string());
        }
        let parent = self.open_parent(&components)?;
        let name = components[components.len() - 1].clone();
        let mut existing_mode: Option<libc::mode_t> = None;
        if let Some(st) = fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())? {
            check_regular_single_link(&st, path)?;
            self.check_mount_at(parent.as_raw_fd(), name.as_bytes(), path)?;
            existing_mode = Some(st.st_mode & 0o777);
        }
        self.check_parent_in_workspace(&parent, path)?;
        // Unique temp name in the same directory; O_EXCL|O_NOFOLLOW so a
        // planted symlink can never redirect the write.
        let mut attempt = 0u32;
        let (temp_name, temp_fd) = loop {
            let temp_name = format!(
                ".kancil-tmp-{}-{}-{attempt}",
                std::process::id(),
                crate::now_unix()
            );
            let cname = cstring(&temp_name)?;
            // SAFETY: openat in the jailed parent with O_EXCL creation.
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd >= 0 {
                // SAFETY: fresh owned descriptor.
                break (temp_name, unsafe { OwnedFd::from_raw_fd(fd) });
            }
            if errno() != libc::EEXIST || attempt > 100 {
                return Err(format!(
                    "cannot create temp file in workspace for {path}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            attempt += 1;
        };
        let cleanup = |parent: &OwnedFd, temp_name: &str| {
            if let Ok(cname) = cstring(temp_name) {
                // SAFETY: unlinkat in the jailed parent.
                unsafe {
                    libc::unlinkat(parent.as_raw_fd(), cname.as_ptr(), 0);
                }
            }
        };
        let mut file = std::fs::File::from(temp_fd);
        if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
            cleanup(&parent, &temp_name);
            return Err(format!("cannot write {path}: {e}"));
        }
        // Re-check link count on the temp file before rename (hardlink
        // race mitigation stated in the module docs).
        let st = fstat(file.as_raw_fd())?;
        if st.st_nlink != 1 {
            cleanup(&parent, &temp_name);
            return Err(format!(
                "refusing to write {path}: temp file link count {} != 1",
                st.st_nlink
            ));
        }
        let temp_ino = (st.st_dev, st.st_ino);
        // The temp NAME must still name the inode we wrote.
        match fstatat_nofollow(parent.as_raw_fd(), temp_name.as_bytes())? {
            Some(named) if (named.st_dev, named.st_ino) == temp_ino => {}
            _ => {
                cleanup(&parent, &temp_name);
                return Err(format!(
                    "refusing to write {path}: temp file was substituted before rename"
                ));
            }
        }
        // Final precondition re-check immediately before rename
        // (approval TOCTOU narrowing) + freshest existing mode.
        if let Some(expected) = expected_precondition {
            match self.current_precondition(&parent, &name, path, hash) {
                Ok((current, st)) => {
                    if current != expected {
                        cleanup(&parent, &temp_name);
                        return Err(format!(
                            "refusing to write {path}: target changed after approval \
                             (precondition {expected} -> {current}); fresh approval required"
                        ));
                    }
                    existing_mode = st.map(|st| st.st_mode & 0o777);
                }
                Err(e) => {
                    cleanup(&parent, &temp_name);
                    return Err(e);
                }
            }
        }
        if let Some(mode) = existing_mode {
            // Preserve the replaced file's permission bits.
            // SAFETY: fchmod on our temp fd.
            if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
                let e = std::io::Error::last_os_error();
                cleanup(&parent, &temp_name);
                return Err(format!(
                    "cannot preserve mode {mode:03o} writing {path}: {e}"
                ));
            }
            if let Err(e) = file.sync_all() {
                cleanup(&parent, &temp_name);
                return Err(format!("cannot write {path}: {e}"));
            }
        }
        drop(file);
        if let Err(e) = self.check_parent_in_workspace(&parent, path) {
            cleanup(&parent, &temp_name);
            return Err(e);
        }
        let ctemp = cstring(&temp_name)?;
        let cname = cstring(&name)?;
        // SAFETY: renameat within the same jailed parent directory.
        let rc = unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                ctemp.as_ptr(),
                parent.as_raw_fd(),
                cname.as_ptr(),
            )
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            cleanup(&parent, &temp_name);
            return Err(format!("cannot rename temp file onto {path}: {e}"));
        }
        // The renamed target must be the inode we wrote. Any stat
        // failure AFTER the rename is post-effect uncertainty,
        // never ordinary failure (M12).
        match fstatat_nofollow(parent.as_raw_fd(), name.as_bytes()) {
            Ok(Some(named)) if (named.st_dev, named.st_ino) == temp_ino => {}
            Ok(_) => {
                return Err(format!(
                    "write to {path} may have been substituted during rename; \
                     outcome uncertain, inspect the workspace"
                ));
            }
            Err(e) => {
                return Err(format!(
                    "write to {path} renamed but verification stat failed ({e}); \
                     outcome uncertain, inspect the workspace"
                ));
            }
        }
        if let Err(e) = self.check_parent_in_workspace(&parent, path) {
            return Err(format!(
                "write to {path} completed but {e}; outcome uncertain, \
                 inspect the workspace"
            ));
        }
        // fsync the directory so the rename itself is durable; a sync
        // failure is reported, never silently treated as success.
        // SAFETY: fsync on the parent directory fd.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(format!(
                "wrote {path} but directory fsync failed ({}); durability uncertain",
                std::io::Error::last_os_error()
            ));
        }
        Ok(content.len() as u64)
    }

    /// `file_delete`: unlink one regular file. Directories are refused
    /// entirely in v1. Approval gating is the caller's job; the jail
    /// checks (symlink/hardlink/non-regular) apply here regardless.
    pub fn delete(&self, path: &str) -> Result<(), String> {
        self.delete_checked(path, None, &|_| String::new())
    }

    /// `file_delete` with an approval-bound precondition,
    /// re-verified inside the jail immediately before unlink.
    pub fn delete_checked(
        &self,
        path: &str,
        expected_precondition: Option<&str>,
        hash: &dyn Fn(&[u8]) -> String,
    ) -> Result<(), String> {
        let components = path_components(path)?;
        if components.is_empty() {
            return Err("refusing to delete the workspace root".to_string());
        }
        let parent = self.open_parent(&components)?;
        let name = &components[components.len() - 1];
        let st = fstatat_nofollow(parent.as_raw_fd(), name.as_bytes())?
            .ok_or_else(|| format!("no such file in workspace: {path}"))?;
        if kind_of(st.st_mode) == "dir" {
            return Err(format!(
                "refusing to delete {path}: directories are never deleted in v1"
            ));
        }
        check_regular_single_link(&st, path)?;
        self.check_mount_at(parent.as_raw_fd(), name.as_bytes(), path)?;
        self.check_parent_in_workspace(&parent, path)?;
        if let Some(expected) = expected_precondition {
            let (current, _) = self.current_precondition(&parent, name, path, hash)?;
            if current != expected {
                return Err(format!(
                    "refusing to delete {path}: target changed after approval \
                     (precondition {expected} -> {current}); fresh approval required"
                ));
            }
        }
        let cname = cstring(name)?;
        // SAFETY: unlinkat in the jailed parent; final component checked
        // above with AT_SYMLINK_NOFOLLOW.
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), cname.as_ptr(), 0) };
        if rc != 0 {
            return Err(format!(
                "cannot delete {path}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fsync on the parent directory fd.
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(format!(
                "deleted {path} but directory fsync failed ({}); durability uncertain",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_ws(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kancil-jail-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ws")).expect("ws");
        // Trusted-ancestor rule: test ancestors must not be
        // group/world-writable (umask here creates 0770+).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [&dir, &dir.join("ws")] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        dir
    }

    fn jail(dir: &Path, force: Option<JailMechanism>) -> Jail {
        Jail::open_with(&dir.join("ws"), 1024, 1024, 100, force).expect("jail")
    }

    #[test]
    fn jail_roundtrip_both_mechanisms() {
        for force in [None, Some(JailMechanism::FdRelative)] {
            let dir = fresh_ws(&format!("roundtrip-{force:?}"));
            let j = jail(&dir, force);
            j.write("notes/a.txt", b"hello").unwrap_err(); // parent must exist
            std::fs::create_dir_all(dir.join("ws/notes")).unwrap();
            assert_eq!(j.write("notes/a.txt", b"hello").unwrap(), 5);
            assert_eq!(j.read("notes/a.txt").unwrap(), b"hello");
            let (entries, truncated) = j.list("notes").unwrap();
            assert!(!truncated);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].kind, "file");
            j.delete("notes/a.txt").unwrap();
            assert!(j.read("notes/a.txt").is_err());
        }
    }

    #[test]
    fn jail_refuses_escapes() {
        let dir = fresh_ws("escapes");
        std::fs::write(dir.join("outside.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(dir.join("outside.txt"), dir.join("ws/link.txt")).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("ws/dirlink")).unwrap();
        std::fs::hard_link(dir.join("outside.txt"), dir.join("ws/hard.txt")).unwrap();
        // FIFO inside the workspace.
        let fifo = CString::new(dir.join("ws/pipe").to_str().unwrap()).unwrap();
        // SAFETY: mkfifo on a fresh path in the temp workspace.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for force in [None, Some(JailMechanism::FdRelative)] {
            let j = jail(&dir, force);
            assert!(j.read("../outside.txt").is_err(), "{force:?}");
            assert!(j.read("/etc/passwd").is_err(), "{force:?}");
            assert!(j.read("link.txt").is_err(), "symlink file {force:?}");
            assert!(
                j.read("dirlink/outside.txt").is_err(),
                "symlink dir {force:?}"
            );
            assert!(j.read("hard.txt").is_err(), "hardlink {force:?}");
            assert!(j.read("pipe").is_err(), "fifo {force:?}");
            assert!(
                j.write("link.txt", b"x").is_err(),
                "write symlink {force:?}"
            );
            assert!(
                j.write("hard.txt", b"x").is_err(),
                "write hardlink {force:?}"
            );
            assert!(j.delete("link.txt").is_err(), "delete symlink {force:?}");
            assert!(j.delete("hard.txt").is_err(), "delete hardlink {force:?}");
            assert!(j.delete(".").is_err(), "delete root {force:?}");
            std::fs::create_dir_all(dir.join("ws/sub")).unwrap();
            assert!(j.delete("sub").is_err(), "delete dir {force:?}");
            // Listing marks symlinks without following them.
            let (entries, _) = j.list("").unwrap();
            let link = entries.iter().find(|e| e.name == "link.txt").unwrap();
            assert_eq!(link.kind, "symlink");
        }
        // Outside file untouched by all of the above.
        assert_eq!(std::fs::read(dir.join("outside.txt")).unwrap(), b"secret");
    }

    #[test]
    fn jail_size_caps() {
        let dir = fresh_ws("caps");
        let j = Jail::open(&dir.join("ws"), 4, 4, 2).unwrap();
        assert!(j.write("big.txt", b"12345").is_err());
        std::fs::write(dir.join("ws/big.txt"), b"12345").unwrap();
        assert!(j.read("big.txt").is_err());
        for n in ["a", "b", "c"] {
            std::fs::write(dir.join(format!("ws/{n}")), b"x").unwrap();
        }
        let (entries, truncated) = j.list("").unwrap();
        assert_eq!(entries.len(), 2);
        assert!(truncated);
    }

    #[test]
    fn canonical_relative_path_matches_jail_normalization() {
        // The only alias spellings the jail accepts are trailing
        // slashes (and root spellings); they must canonicalize to
        // the one identity effect keys are built from.
        for alias in ["note.txt", "note.txt/", "note.txt///"] {
            assert_eq!(canonical_relative_path(alias).unwrap(), "note.txt");
        }
        for alias in ["a/b.txt", "a/b.txt/", "a/b.txt//"] {
            assert_eq!(canonical_relative_path(alias).unwrap(), "a/b.txt");
        }
        for root in ["", ".", "./", ".//"] {
            assert_eq!(canonical_relative_path(root).unwrap(), "", "{root:?}");
        }
        // Every other non-canonical spelling is refused by the
        // jail itself, so it can never mutate under an alias.
        for refused in [
            "./note.txt",
            "a//b.txt",
            "a/./b.txt",
            "a/.",
            "../note.txt",
            "a/../b.txt",
            "/note.txt",
            "//note.txt",
        ] {
            assert!(
                canonical_relative_path(refused).is_err(),
                "{refused:?} must be refused"
            );
            assert!(path_components(refused).is_err(), "{refused:?}");
        }
    }
}
