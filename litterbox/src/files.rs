use anyhow::{Context, Result, anyhow, ensure};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use nix::sys::signal::kill;
use nix::sys::stat::Mode;
use nix::unistd::{Pid, mkfifo};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::env;

const APP_DIR_NAME: &str = "litterbox";

/// Validate a Litterbox name against path traversal, CLI flag injection, and
/// Podman label/filter injection.
///
/// Matches Podman's container naming rules: non-empty, starts with an ASCII
/// alphanumeric character, and contains only ASCII alphanumerics, `.`, `_`, or `-`.
pub fn validate_lbx_name(lbx_name: &str) -> Result<&str> {
    let mut bytes = lbx_name.bytes();
    let valid = matches!(bytes.next(), Some(first) if first.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));

    ensure!(
        valid,
        "Invalid Litterbox name {lbx_name:?}: must start with an ASCII letter or digit and \
         contain only ASCII letters, digits, '.', '_', or '-'"
    );

    Ok(lbx_name)
}

fn app_path(base: Result<PathBuf>, relative_path: &str) -> Result<PathBuf> {
    Ok(base?.join(APP_DIR_NAME).join(relative_path))
}

fn config_path(relative_path: &str) -> Result<PathBuf> {
    app_path(env::xdg_config_home(), relative_path)
}

fn data_path(relative_path: &str) -> Result<PathBuf> {
    app_path(env::xdg_data_home(), relative_path)
}

fn state_path(relative_path: &str) -> Result<PathBuf> {
    app_path(env::xdg_state_home(), relative_path)
}

fn runtime_path(relative_path: &str) -> Result<PathBuf> {
    app_path(env::xdg_runtime_dir(), relative_path)
}

pub fn dockerfile_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    config_path(&format!("definitions/{lbx_name}.Dockerfile"))
}

pub fn keyfile_path() -> Result<PathBuf> {
    data_path("keys.ron")
}

pub fn keyfile_lock_path() -> Result<PathBuf> {
    data_path("keys.ron.lock")
}

pub fn lbx_home_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    data_path(&format!("homes/{lbx_name}"))
}

pub fn settings_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    config_path(&format!("definitions/{lbx_name}.ron"))
}

pub fn ssh_sock_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("ssh/{lbx_name}.sock"))
}

pub fn confirm_fifo_dir() -> Result<PathBuf> {
    runtime_path("confirm")
}

pub fn daemon_ready_dir() -> Result<PathBuf> {
    runtime_path("ready")
}

/// Atomically creates an empty file at `path` if no entry exists there yet.
fn ensure_file_exists(path: &Path) -> Result<()> {
    ensure_parent_dir(path)?;
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(_) => Ok(()),
        Err(cause) if cause.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(cause) => Err(cause).with_context(|| format!("Failed to create {path:?}")),
    }
}

/// Ensure a private parent directory and an empty placeholder file exist at
/// `path` so Podman has a bind-mount source before the daemon binds the socket.
fn ensure_sock_placeholder(path: &Path, label: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_dir()
    {
        fs::remove_dir(path)
            .with_context(|| format!("Failed to remove stale {label} placeholder dir {path:?}"))?;
    }
    ensure_file_exists(path)
}

/// Makes sure the SSH agent socket path exists so that podman has a file to
/// bind-mount before the daemon has started and bound the actual socket.
pub fn ensure_ssh_sock_placeholder(lbx_name: &str) -> Result<()> {
    ensure_sock_placeholder(&ssh_sock_path(lbx_name)?, "SSH")
}

/// Makes sure the session lock file exists so that podman has a file to
/// bind-mount. Existing contents are left untouched.
pub fn ensure_session_lock_file(lbx_name: &str) -> Result<()> {
    ensure_file_exists(&session_lock_path(lbx_name)?)
}

pub fn dbus_sock_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("dbus/{lbx_name}.sock"))
}

#[cfg(feature = "dbus-url-opening")]
pub fn dbus_config_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("dbus/{lbx_name}.conf"))
}

/// Makes sure a placeholder exists at the D-Bus proxy socket path so Podman
/// has a bind-mount source before the daemon binds the real socket.
pub fn ensure_dbus_sock_placeholder(lbx_name: &str) -> Result<()> {
    ensure_sock_placeholder(&dbus_sock_path(lbx_name)?, "D-Bus")
}

/// Create a directory (and parents) and restrict it to the current user.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("Failed to create private directory {path:?}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set permissions on {path:?}"))?;
    Ok(())
}

pub fn daemon_lock_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("daemon-{lbx_name}.lock"))
}

pub fn session_lock_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("session-{lbx_name}.lock"))
}

/// Host directory that holds the dynamically mounted project directories for
/// a Litterbox. It is bind-mounted into the container at
/// [`crate::mounts::CONTAINER_SHARED_DIR`].
pub fn mounts_dir_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("mounts/{lbx_name}"))
}

/// Serialises mount changes for a Litterbox across concurrent `enter`
/// invocations.
pub fn mount_lock_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    runtime_path(&format!("mounts-{lbx_name}.lock"))
}

pub fn daemon_log_path(lbx_name: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    state_path(&format!("logs/daemon-{lbx_name}.log"))
}

pub fn daemon_log_file(lbx_name: &str) -> Result<File> {
    let path = daemon_log_path(lbx_name)?;
    ensure_parent_dir(&path)?;

    File::create(&path).context("Could not create daemon log file")
}

pub fn is_pid_alive(pid: Pid) -> bool {
    kill(pid, None).is_ok()
}

/// Remove `path` if it exists (file, socket, symlink, or empty directory).
/// Returns `Ok(true)` if an entry was removed, or `Ok(false)` if missing.
fn remove_entry_if_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => {
            fs::remove_dir(path)?;
            Ok(true)
        }
        Ok(_) => {
            fs::remove_file(path)?;
            Ok(true)
        }
        Err(cause) if cause.kind() == ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(cause.into()),
    }
}

/// Remove `path` if it exists. Returns `Ok(true)` if the file was removed, or
/// `Ok(false)` if it did not exist.
pub fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(cause) if cause.kind() == ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(cause.into()),
    }
}

/// Acquire a blocking `flock(2)` on `file`, retrying on `EINTR`.
fn lock_file(mut file: File, arg: FlockArg, path: &Path) -> Result<Flock<File>> {
    loop {
        match Flock::lock(file, arg) {
            Ok(locked) => return Ok(locked),
            Err((returned, Errno::EINTR)) => file = returned,
            Err((_, cause)) => return Err(anyhow!("Failed to lock {path:?}: {cause}")),
        }
    }
}

/// Holds an exclusive `flock(2)` advisory lock on a lockfile until dropped.
pub struct FileLock(#[allow(dead_code)] Flock<File>);

impl fmt::Debug for FileLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileLock(..)")
    }
}

impl FileLock {
    /// Open or create `path` and acquire an exclusive blocking `flock(2)` lock.
    pub fn acquire_exclusive(path: &Path, mode: Option<u32>, label: &str) -> Result<Self> {
        ensure_parent_dir(path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        if let Some(mode) = mode {
            opts.mode(mode);
        }
        let file = opts
            .open(path)
            .with_context(|| format!("Failed to open {label} {path:?}"))?;

        Ok(Self(lock_file(file, FlockArg::LockExclusive, path)?))
    }
}

/// Tracks active terminal session PIDs for a single Litterbox.
pub struct SessionLockFile {
    path: PathBuf,
}

impl SessionLockFile {
    pub fn for_litterbox(lbx_name: &str) -> Result<Self> {
        Ok(Self {
            path: session_lock_path(lbx_name)?,
        })
    }

    #[cfg(test)]
    pub fn from_path(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_pids(&self) -> Result<Vec<Pid>> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(cause) if cause.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(cause) => return Err(cause.into()),
        };

        let mut locked = lock_file(file, FlockArg::LockShared, &self.path)?;
        Self::read_pids_from_file(&mut locked)
    }

    pub fn has_active_sessions(&self) -> Result<bool> {
        Ok(!self.read_pids()?.is_empty())
    }

    pub fn add_pid(&self, pid: Pid) -> Result<()> {
        self.update_pids(true, |pids| {
            if pids.contains(&pid) {
                false
            } else {
                pids.push(pid);
                true
            }
        })
    }

    pub fn remove_pid(&self, pid: Pid) -> Result<()> {
        self.update_pids(false, |pids| {
            let before = pids.len();
            pids.retain(|&p| p != pid);
            pids.len() != before
        })
    }

    pub fn cleanup_dead_pids(&self) -> Result<()> {
        self.update_pids(false, |pids| {
            let before = pids.len();
            pids.retain(|&pid| is_pid_alive(pid));
            pids.len() != before
        })
    }

    fn update_pids(&self, create: bool, mutate: impl FnOnce(&mut Vec<Pid>) -> bool) -> Result<()> {
        if create {
            ensure_parent_dir(&self.path)?;
        }

        let file = match OpenOptions::new()
            .create(create)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(cause) if !create && cause.kind() == ErrorKind::NotFound => return Ok(()),
            Err(cause) => return Err(cause.into()),
        };

        let mut locked = lock_file(file, FlockArg::LockExclusive, &self.path)?;
        let mut pids = Self::read_pids_from_file(&mut locked)?;

        if !mutate(&mut pids) {
            return Ok(());
        }

        Self::write_pids_in_place(&mut locked, &pids)
    }

    fn read_pids_from_file(file: &mut File) -> Result<Vec<Pid>> {
        let mut content = String::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_string(&mut content)?;

        content
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                line.trim()
                    .parse()
                    .map(Pid::from_raw)
                    .map_err(anyhow::Error::from)
            })
            .collect()
    }

    /// Rewrite the session lockfile in-place without an intermediate 0-byte
    /// truncation window when PIDs remain, keeping the bind-mounted inode
    /// intact for `lbx-init wait`.
    fn write_pids_in_place(file: &mut File, pids: &[Pid]) -> Result<()> {
        let content = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("\n");

        file.seek(SeekFrom::Start(0))?;
        file.write_all(content.as_bytes())?;
        file.set_len(content.len() as u64)?;
        file.flush()?;
        Ok(())
    }
}

pub fn pipewire_socket_path() -> Result<PathBuf> {
    let mut xdg_runtime_dir = env::xdg_runtime_dir()?;
    xdg_runtime_dir.push("pipewire-0");

    Ok(xdg_runtime_dir)
}

pub fn pulse_socket_path() -> Result<PathBuf> {
    let mut xdg_runtime_dir = env::xdg_runtime_dir()?;
    xdg_runtime_dir.push("pulse");
    xdg_runtime_dir.push("native");

    Ok(xdg_runtime_dir)
}

/// Returns `true` if `path` exists (following symlinks) and refers to a Unix
/// domain socket. Rejects missing paths, directories, regular files, and other
/// non-socket entries.
pub fn is_unix_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {parent:?}"))?;
    }
    Ok(())
}

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

fn write_file_atomic(path: &Path, contents: &str, mode: Option<u32>) -> Result<()> {
    ensure_parent_dir(path)?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");

    let (tmp_path, mut file) = loop {
        let seq = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        if let Some(m) = mode {
            opts.mode(m);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("Failed to create temporary file {candidate:?}"));
            }
        }
    };

    let write_result = (|| -> Result<()> {
        if let Some(m) = mode {
            file.set_permissions(fs::Permissions::from_mode(m))
                .with_context(|| format!("Failed to set permissions on {tmp_path:?}"))?;
        }
        file.write_all(contents.as_bytes())
            .with_context(|| format!("Failed to write {tmp_path:?}"))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync {tmp_path:?}"))?;
        Ok(())
    })();

    drop(file);

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("Failed to atomically replace {path:?} with {tmp_path:?}"));
    }

    Ok(())
}

/// Follow symlinks for non-private config/definition writes so dotfiles-managed
/// symlinks are preserved and their target file is replaced atomically.
fn resolve_write_target(path: &Path) -> Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&current)
                    .with_context(|| format!("Failed to read symlink {current:?}"))?;
                current = if link_target.is_absolute() {
                    link_target
                } else {
                    current
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(link_target)
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(current),
            Err(err) => {
                return Err(err).with_context(|| format!("Failed to inspect {current:?}"));
            }
        }
    }

    anyhow::bail!("Too many levels of symbolic links while resolving {path:?}");
}

pub fn write_file(path: &Path, contents: &str) -> Result<()> {
    let target = resolve_write_target(path)?;
    let existing_mode = match fs::metadata(&target) {
        Ok(meta) => Some(meta.permissions().mode() & 0o777),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(err).with_context(|| format!("Failed to inspect {target:?}")),
    };
    write_file_atomic(&target, contents, existing_mode)
}

/// Atomically write sensitive data (such as key files or exported private keys)
/// with owner-only `0600` permissions. Intentionally does not follow symlinks.
pub fn write_private_file(path: &Path, contents: &str) -> Result<()> {
    write_file_atomic(path, contents, Some(0o600))
}

pub fn read_file(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)?)
}

/// Guards a host-side daemon Unix socket. Ensures a private parent directory,
/// removes stale placeholders/sockets before binding, and cleans up on drop.
pub struct SocketFileGuard {
    path: PathBuf,
    label: &'static str,
    warn_if_missing_on_drop: bool,
}

impl SocketFileGuard {
    fn prepare(path: PathBuf, label: &'static str, warn_if_missing_on_drop: bool) -> Result<Self> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }

        if remove_entry_if_exists(&path)? {
            log::debug!("Deleted old {label} socket: {path:#?}");
        }

        Ok(Self {
            path,
            label,
            warn_if_missing_on_drop,
        })
    }

    pub fn for_ssh(lbx_name: &str) -> Result<Self> {
        Self::prepare(ssh_sock_path(lbx_name)?, "SSH", true)
    }

    #[cfg(feature = "dbus-url-opening")]
    pub fn for_dbus(lbx_name: &str) -> Result<Self> {
        Self::prepare(dbus_sock_path(lbx_name)?, "D-Bus proxy", false)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SocketFileGuard {
    fn drop(&mut self) {
        match remove_file_if_exists(&self.path) {
            Ok(true) => {}
            Ok(false) if self.warn_if_missing_on_drop => {
                log::error!(
                    "No {} socket file to clean up: {:#?}",
                    self.label,
                    self.path
                );
            }
            Ok(false) => {}
            Err(e) => log::error!("Failed to remove {:#?}, error: {:#?}", self.path, e),
        }
    }
}

const MAX_FIFO_RESPONSE_BYTES: usize = 1024;
static NEXT_FIFO_ID: AtomicU64 = AtomicU64::new(0);

/// Per-request named pipe (FIFO) for external SSH confirmation hooks.
///
/// Opened `O_RDWR | O_NONBLOCK` before the hook is spawned so writers never
/// block on open and empty reads return immediately. Removed on drop.
pub struct ConfirmFifo {
    path: PathBuf,
    file: File,
}

impl ConfirmFifo {
    pub fn new() -> Result<Self> {
        Self::new_in(&confirm_fifo_dir()?)
    }

    pub(crate) fn new_in(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create FIFO directory {dir:?}"))?;

        let seq = NEXT_FIFO_ID.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("confirm-{}-{seq}.fifo", std::process::id()));
        let _ = remove_file_if_exists(&path);

        mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR)
            .with_context(|| format!("Failed to create confirmation FIFO {path:?}"))?;

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(OFlag::O_NONBLOCK.bits())
            .open(&path)
        {
            Ok(file) => file,
            Err(err) => {
                let _ = remove_file_if_exists(&path);
                return Err(err)
                    .with_context(|| format!("Failed to open confirmation FIFO {path:?}"));
            }
        };

        Ok(Self { path, file })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read_available(&mut self) -> Result<Option<String>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];

        while buf.len() < MAX_FIFO_RESPONSE_BYTES {
            match self.file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = MAX_FIFO_RESPONSE_BYTES - buf.len();
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }

        if buf.is_empty() {
            return Ok(None);
        }

        let text =
            String::from_utf8(buf).context("Confirmation FIFO output was not valid UTF-8")?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_owned()))
        }
    }
}

impl Drop for ConfirmFifo {
    fn drop(&mut self) {
        if let Err(err) = remove_file_if_exists(&self.path) {
            log::error!(
                "Failed to remove confirmation FIFO {:#?}, error: {err:#?}",
                self.path
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::test_env::EnvGuard;

    #[test]
    fn paths_respect_explicit_xdg_env_vars() {
        let _guard = EnvGuard::set(&[
            ("HOME", Some("/tmp/fake-home")),
            ("XDG_CONFIG_HOME", Some("/tmp/xdg-config")),
            ("XDG_DATA_HOME", Some("/tmp/xdg-data")),
            ("XDG_STATE_HOME", Some("/tmp/xdg-state")),
            ("XDG_RUNTIME_DIR", Some("/tmp/xdg-runtime")),
        ]);

        assert_eq!(
            dockerfile_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-config/litterbox/definitions/dev.Dockerfile")
        );
        assert_eq!(
            settings_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-config/litterbox/definitions/dev.ron")
        );
        assert_eq!(
            lbx_home_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-data/litterbox/homes/dev")
        );
        assert_eq!(
            keyfile_path().unwrap(),
            PathBuf::from("/tmp/xdg-data/litterbox/keys.ron")
        );
        assert_eq!(
            daemon_log_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-state/litterbox/logs/daemon-dev.log")
        );
        assert_eq!(
            ssh_sock_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/ssh/dev.sock")
        );
        assert_eq!(
            confirm_fifo_dir().unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/confirm")
        );
        assert_eq!(
            daemon_lock_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/daemon-dev.lock")
        );
        assert_eq!(
            session_lock_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/session-dev.lock")
        );
        assert_eq!(
            mount_lock_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/mounts-dev.lock")
        );
        assert_eq!(
            mounts_dir_path("dev").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/litterbox/mounts/dev")
        );
    }

    #[test]
    fn paths_fall_back_to_xdg_defaults_when_unset() {
        let _guard = EnvGuard::set(&[
            ("HOME", Some("/tmp/fake-home")),
            ("XDG_CONFIG_HOME", None),
            ("XDG_DATA_HOME", None),
            ("XDG_STATE_HOME", None),
            ("XDG_RUNTIME_DIR", Some("/tmp/xdg-runtime")),
        ]);

        assert_eq!(
            dockerfile_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.config/litterbox/definitions/dev.Dockerfile")
        );
        assert_eq!(
            settings_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.config/litterbox/definitions/dev.ron")
        );
        assert_eq!(
            lbx_home_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.local/share/litterbox/homes/dev")
        );
        assert_eq!(
            keyfile_path().unwrap(),
            PathBuf::from("/tmp/fake-home/.local/share/litterbox/keys.ron")
        );
        assert_eq!(
            daemon_log_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.local/state/litterbox/logs/daemon-dev.log")
        );
    }

    #[test]
    fn paths_ignore_empty_or_relative_xdg_env_vars() {
        let _guard = EnvGuard::set(&[
            ("HOME", Some("/tmp/fake-home")),
            ("XDG_CONFIG_HOME", Some("")),
            ("XDG_DATA_HOME", Some("relative/data")),
            ("XDG_STATE_HOME", Some("relative/state")),
            ("XDG_RUNTIME_DIR", Some("/tmp/xdg-runtime")),
        ]);

        assert_eq!(
            dockerfile_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.config/litterbox/definitions/dev.Dockerfile")
        );
        assert_eq!(
            lbx_home_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.local/share/litterbox/homes/dev")
        );
        assert_eq!(
            daemon_log_path("dev").unwrap(),
            PathBuf::from("/tmp/fake-home/.local/state/litterbox/logs/daemon-dev.log")
        );
    }

    #[test]
    fn runtime_paths_reject_empty_or_relative_xdg_runtime_dir() {
        let _guard = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some("relative/runtime"))]);

        let err = ssh_sock_path("dev").unwrap_err();
        assert!(err.to_string().contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn session_lockfile_adds_deduplicates_removes_and_cleans_pids() {
        let path = std::env::temp_dir().join(format!(
            "litterbox-session-lock-test-{}.lock",
            std::process::id()
        ));
        let _ = remove_file_if_exists(&path);

        let lock = SessionLockFile::from_path(path.clone());
        assert!(!lock.has_active_sessions().unwrap());

        let me = Pid::this();
        lock.add_pid(me).unwrap();
        lock.add_pid(me).unwrap();
        assert_eq!(lock.read_pids().unwrap(), vec![me]);
        assert!(lock.has_active_sessions().unwrap());

        // Add an unused PID and verify cleanup removes it while keeping current process
        let dead_pid = Pid::from_raw(i32::MAX - 1);
        lock.add_pid(dead_pid).unwrap();
        assert_eq!(lock.read_pids().unwrap(), vec![me, dead_pid]);

        lock.cleanup_dead_pids().unwrap();
        assert_eq!(lock.read_pids().unwrap(), vec![me]);

        lock.remove_pid(me).unwrap();
        assert!(!lock.has_active_sessions().unwrap());

        assert!(remove_file_if_exists(&path).unwrap());
        assert!(!remove_file_if_exists(&path).unwrap());
    }

    #[test]
    fn confirm_fifo_reads_nonblocking_writes_and_cleans_up_on_drop() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-confirm-fifo-unit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let fifo_path;
        {
            let mut fifo = ConfirmFifo::new_in(&dir).unwrap();
            fifo_path = fifo.path().to_path_buf();

            let mode = fs::metadata(&fifo_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Empty FIFO returns Ok(None) without blocking
            assert_eq!(fifo.read_available().unwrap(), None);

            // Write with newline
            let mut writer = OpenOptions::new().write(true).open(&fifo_path).unwrap();
            writeln!(writer, "Approved").unwrap();
            drop(writer);
            assert_eq!(fifo.read_available().unwrap(), Some("Approved".to_string()));

            // Write without trailing newline
            let mut writer = OpenOptions::new().write(true).open(&fifo_path).unwrap();
            write!(writer, "ApprovedFor10s").unwrap();
            drop(writer);
            assert_eq!(
                fifo.read_available().unwrap(),
                Some("ApprovedFor10s".to_string())
            );
        }

        // Removed on drop
        assert!(!fifo_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_lbx_name_accepts_valid_and_rejects_traversal_or_injection() {
        for valid in ["dev", "my-box_1.2", "A0", "work.box-2"] {
            assert_eq!(validate_lbx_name(valid).unwrap(), valid);
        }

        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "-flag",
            "../escape",
            "a/b",
            r"a\b",
            "a b",
            "a=b",
            "a,b",
            "box\0name",
        ] {
            assert!(
                validate_lbx_name(invalid).is_err(),
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn write_private_file_enforces_0600_for_new_and_existing_files() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-private-file-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested/secret.key");

        write_private_file(&path, "secret-1").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret-1");

        // Loosen permissions and verify write_private_file tightens them again
        // via atomic rename without leaving temp files behind.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&path, "secret-2").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret-2");
        let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("secret.key")]);

        // write_private_file must not follow symlinks.
        let outside = dir.join("outside.txt");
        fs::write(&outside, "keep-me").unwrap();
        let link = dir.join("private-link.key");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        write_private_file(&link, "private-val").unwrap();
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "write_private_file should replace symlink rather than writing through it"
        );
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep-me");
        assert_eq!(fs::read_to_string(&link).unwrap(), "private-val");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_file_preserves_symlinks_and_existing_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-write-file-symlink-mode-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("dotfiles")).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();

        // Symlinked config file: target is updated atomically and symlink stays intact.
        let target = dir.join("dotfiles/dev.ron");
        fs::write(&target, "v1").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();

        let link = dir.join("config/dev.ron");
        std::os::unix::fs::symlink("../dotfiles/dev.ron", &link).unwrap();

        write_file(&link, "v2").unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "write_file must preserve symlink"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "v2");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o640,
            "write_file must preserve existing permissions"
        );

        // Regular file with custom permissions preserves them too.
        let regular = dir.join("config/custom.ron");
        fs::write(&regular, "a").unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o600)).unwrap();
        write_file(&regular, "b").unwrap();
        assert_eq!(
            fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&regular).unwrap(), "b");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dbus_sock_placeholder_recovers_from_empty_dir() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-dbus-placeholder-dir-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _guard = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some(dir.to_str().unwrap()))]);

        let sock_path = dbus_sock_path("dev").unwrap();
        fs::create_dir_all(&sock_path).unwrap();
        assert!(sock_path.is_dir());

        ensure_dbus_sock_placeholder("dev").unwrap();
        assert!(sock_path.is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_lockfile_preserves_inode_and_serializes_concurrent_updates() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::Arc;

        let path = std::env::temp_dir().join(format!(
            "litterbox-session-lock-concurrent-{}.lock",
            std::process::id()
        ));
        let _ = remove_file_if_exists(&path);

        let lock = Arc::new(SessionLockFile::from_path(path.clone()));
        // Removing from a missing file should not create it.
        lock.remove_pid(Pid::from_raw(999)).unwrap();
        assert!(!path.exists());

        lock.add_pid(Pid::from_raw(1000)).unwrap();
        let original_ino = fs::metadata(&path).unwrap().ino();

        let mut handles = Vec::new();
        for offset in 1..=8 {
            let lock = Arc::clone(&lock);
            handles.push(std::thread::spawn(move || {
                lock.add_pid(Pid::from_raw(1000 + offset)).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let mut pids = lock.read_pids().unwrap();
        pids.sort_by_key(|p| p.as_raw());
        let expected: Vec<Pid> = (1000..=1008).map(Pid::from_raw).collect();
        assert_eq!(pids, expected);
        assert_eq!(
            fs::metadata(&path).unwrap().ino(),
            original_ino,
            "session lockfile must be updated in-place to keep bind-mount inode intact"
        );

        let _ = remove_file_if_exists(&path);
    }

    #[test]
    fn ensure_file_exists_creates_missing_and_preserves_existing_file_and_socket() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = std::env::temp_dir().join(format!(
            "litterbox-ensure-file-exists-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        // Creates parent dirs and an empty file when missing.
        let regular = dir.join("nested/session.lock");
        ensure_file_exists(&regular).unwrap();
        assert!(regular.is_file());
        assert_eq!(fs::read_to_string(&regular).unwrap(), "");

        // Preserves existing contents and inode (even when read-only).
        fs::write(&regular, "12345\n").unwrap();
        let original_ino = fs::metadata(&regular).unwrap().ino();
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o444)).unwrap();
        ensure_file_exists(&regular).unwrap();
        assert_eq!(fs::read_to_string(&regular).unwrap(), "12345\n");
        assert_eq!(fs::metadata(&regular).unwrap().ino(), original_ino);
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();

        // Leaves an existing live Unix domain socket untouched and connectable.
        let sock_path = dir.join("ssh/dev.sock");
        ensure_parent_dir(&sock_path).unwrap();
        let _listener = UnixListener::bind(&sock_path).unwrap();
        ensure_file_exists(&sock_path).unwrap();
        assert!(UnixStream::connect(&sock_path).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_file_exists_does_not_follow_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-ensure-file-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("outside-target");
        let link = dir.join("dangling.sock");
        symlink(&target, &link).unwrap();

        ensure_file_exists(&link).unwrap();
        assert!(
            !target.exists(),
            "ensure_file_exists must not create a file through a dangling symlink"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_file_exists_never_truncates_concurrently_created_lockfile() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-ensure-file-race-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let pid = Pid::from_raw(4242);
        for iter in 0..100 {
            let path = dir.join(format!("session-{iter}.lock"));
            let path_for_thread = path.clone();

            let handle = std::thread::spawn(move || ensure_file_exists(&path_for_thread));
            let lock = SessionLockFile::from_path(path.clone());
            lock.add_pid(pid).unwrap();
            handle.join().unwrap().unwrap();

            assert_eq!(lock.read_pids().unwrap(), vec![pid]);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pulse_socket_path_uses_xdg_runtime_dir_and_is_unix_socket_validates_type() {
        use crate::env::test_env::EnvGuard;
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-pulse-socket-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("pulse")).unwrap();

        let _env = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some(dir.to_str().unwrap()))]);
        let expected = dir.join("pulse/native");
        assert_eq!(pulse_socket_path().unwrap(), expected);
        assert!(!is_unix_socket(&expected));

        // Regular files and directories are rejected.
        assert!(!is_unix_socket(&dir.join("pulse")));
        fs::write(&expected, b"not a socket").unwrap();
        assert!(!is_unix_socket(&expected));
        fs::remove_file(&expected).unwrap();

        // A real Unix domain socket and a symlink to it are accepted.
        let _listener = UnixListener::bind(&expected).unwrap();
        let sock_link = dir.join("pulse-link");
        std::os::unix::fs::symlink(&expected, &sock_link).unwrap();
        assert!(is_unix_socket(&expected));
        assert!(is_unix_socket(&sock_link));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_lock_sets_mode_and_excludes_concurrent_nonblocking_lock() {
        let dir =
            std::env::temp_dir().join(format!("litterbox-file-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let lock_path = dir.join("nested/test.lock");
        let guard = FileLock::acquire_exclusive(&lock_path, Some(0o600), "test lock").unwrap();
        assert_eq!(
            fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Another open file descriptor cannot acquire a non-blocking exclusive lock while held.
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(Flock::lock(probe, FlockArg::LockExclusiveNonblock).is_err());

        drop(guard);

        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(Flock::lock(probe, FlockArg::LockExclusiveNonblock).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_file_guard_cleans_stale_entries_and_removes_socket_on_drop() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-socket-guard-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let sock_path = dir.join("ssh/dev.sock");
        fs::create_dir_all(&sock_path).unwrap();

        let guard = SocketFileGuard::prepare(sock_path.clone(), "SSH", false).unwrap();
        assert!(!sock_path.exists());
        assert_eq!(
            fs::metadata(sock_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        fs::write(guard.path(), b"sock").unwrap();
        assert!(sock_path.exists());
        drop(guard);
        assert!(!sock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
