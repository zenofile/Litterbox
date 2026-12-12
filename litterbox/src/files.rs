use anyhow::{Context, Result};
use nix::fcntl::OFlag;
use nix::sys::signal::kill;
use nix::sys::stat::Mode;
use nix::unistd::{Pid, mkfifo};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::env;

const APP_DIR_NAME: &str = "litterbox";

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
    config_path(&format!("definitions/{lbx_name}.Dockerfile"))
}

pub fn keyfile_path() -> Result<PathBuf> {
    data_path("keys.ron")
}

pub fn lbx_home_path(lbx_name: &str) -> Result<PathBuf> {
    data_path(&format!("homes/{lbx_name}"))
}

pub fn settings_path(lbx_name: &str) -> Result<PathBuf> {
    config_path(&format!("definitions/{lbx_name}.ron"))
}

pub fn ssh_sock_path(lbx_name: &str) -> Result<PathBuf> {
    runtime_path(&format!("ssh/{lbx_name}.sock"))
}

pub fn confirm_fifo_dir() -> Result<PathBuf> {
    runtime_path("confirm")
}

/// Creates an empty file at `path` if it does not exist yet.
fn ensure_file_exists(path: &Path) -> Result<()> {
    if !path.exists() {
        write_file(path, "")?;
    }

    Ok(())
}

/// Makes sure the SSH agent socket path exists so that podman has a file to
/// bind-mount before the daemon has started and bound the actual socket.
pub fn ensure_ssh_sock_placeholder(lbx_name: &str) -> Result<()> {
    ensure_file_exists(&ssh_sock_path(lbx_name)?)
}

/// Makes sure the session lock file exists so that podman has a file to
/// bind-mount. Existing contents are left untouched.
pub fn ensure_session_lock_file(lbx_name: &str) -> Result<()> {
    ensure_file_exists(&session_lock_path(lbx_name)?)
}

pub fn daemon_lock_path(lbx_name: &str) -> Result<PathBuf> {
    runtime_path(&format!("daemon-{lbx_name}.lock"))
}

pub fn session_lock_path(lbx_name: &str) -> Result<PathBuf> {
    runtime_path(&format!("session-{lbx_name}.lock"))
}

/// Host directory that holds the dynamically mounted project directories for
/// a Litterbox. It is bind-mounted into the container at
/// [`crate::mounts::CONTAINER_SHARED_DIR`].
pub fn mounts_dir_path(lbx_name: &str) -> Result<PathBuf> {
    runtime_path(&format!("mounts/{lbx_name}"))
}

/// Serialises mount changes for a Litterbox across concurrent `enter`
/// invocations.
pub fn mount_lock_path(lbx_name: &str) -> Result<PathBuf> {
    runtime_path(&format!("mounts-{lbx_name}.lock"))
}

pub fn daemon_log_path(lbx_name: &str) -> Result<PathBuf> {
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

/// Remove `path` if it exists. Returns `Ok(true)` if the file was removed, or
/// `Ok(false)` if it did not exist.
pub fn remove_file_if_exists(path: &Path) -> Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(cause) if cause.kind() == ErrorKind::NotFound => Ok(false),
        Err(cause) => Err(cause.into()),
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
        if !self.path.exists() {
            return Ok(Vec::new());
        }

        let content = read_file(&self.path)?;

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

    pub fn has_active_sessions(&self) -> Result<bool> {
        Ok(!self.read_pids()?.is_empty())
    }

    pub fn add_pid(&self, pid: Pid) -> Result<()> {
        let mut pids = self.read_pids()?;

        if !pids.contains(&pid) {
            pids.push(pid);
            self.write_pids(&pids)?;
        }

        Ok(())
    }

    pub fn remove_pid(&self, pid: Pid) -> Result<()> {
        let mut pids = self.read_pids()?;

        pids.retain(|&p| p != pid);
        self.write_pids(&pids)
    }

    pub fn cleanup_dead_pids(&self) -> Result<()> {
        if !self.path.exists() {
            return Ok(());
        }

        let pids = self.read_pids()?;
        let alive_pids: Vec<_> = pids
            .iter()
            .copied()
            .filter(|&pid| is_pid_alive(pid))
            .collect();

        if pids == alive_pids {
            return Ok(());
        }

        self.write_pids(&alive_pids)
    }

    fn write_pids(&self, pids: &[Pid]) -> Result<()> {
        let content = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("\n");

        write_file(&self.path, &content)
    }
}

pub fn pipewire_socket_path() -> Result<PathBuf> {
    let mut xdg_runtime_dir = env::xdg_runtime_dir()?;
    xdg_runtime_dir.push("pipewire-0");

    Ok(xdg_runtime_dir)
}

pub fn wayland_socket_path(display: &str) -> Result<PathBuf> {
    Ok(env::xdg_runtime_dir()?.join(display))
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

pub fn write_file(path: &Path, contents: &str) -> Result<()> {
    ensure_parent_dir(path)?;
    fs::write(path, contents)?;
    Ok(())
}

pub fn read_file(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)?)
}

pub struct SshSockFile {
    path: PathBuf,
}

impl SshSockFile {
    pub fn new(lbx_name: &str) -> Result<Self> {
        let path = ssh_sock_path(lbx_name)?;

        if fs::exists(&path)? {
            log::warn!("Deleting old SSH socket: {path:#?}");
            fs::remove_file(&path)?;
        } else {
            ensure_parent_dir(&path)?;
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SshSockFile {
    fn drop(&mut self) {
        match remove_file_if_exists(&self.path) {
            Ok(true) => {}
            Ok(false) => log::error!("No SSH socket file to clean up: {:#?}", self.path()),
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
            wayland_socket_path("wayland-0").unwrap(),
            PathBuf::from("/tmp/xdg-runtime/wayland-0")
        );
        assert_eq!(
            wayland_socket_path("/run/custom/wayland-1").unwrap(),
            PathBuf::from("/run/custom/wayland-1")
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
}
