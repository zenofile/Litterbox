use anyhow::{Context, Result};
use nix::unistd::Pid;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::env;

const APP_DIR_NAME: &str = "litterbox";

fn config_path(relative_path: &str) -> Result<PathBuf> {
    Ok(env::xdg_config_home()?
        .join(APP_DIR_NAME)
        .join(relative_path))
}

fn data_path(relative_path: &str) -> Result<PathBuf> {
    Ok(env::xdg_data_home()?.join(APP_DIR_NAME).join(relative_path))
}

fn state_path(relative_path: &str) -> Result<PathBuf> {
    Ok(env::xdg_state_home()?
        .join(APP_DIR_NAME)
        .join(relative_path))
}

fn runtime_path(relative_path: &str) -> Result<PathBuf> {
    Ok(env::xdg_runtime_dir()?
        .join(APP_DIR_NAME)
        .join(relative_path))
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
    let output_dir = path.parent().expect("Path should have parent.");

    fs::create_dir_all(output_dir)?;

    File::create(&path).context("Could not create daemon log file")
}

pub fn append_pid_to_session_lockfile(path: &Path, pid: Pid) -> Result<()> {
    let mut pids = read_pids_from_session_lockfile(path)?;

    if !pids.contains(&pid) {
        pids.push(pid);

        write_pids_to_session_lockfile(path, &pids)?;
    }

    Ok(())
}

pub fn remove_pid_from_session_lockfile(path: &Path, pid: Pid) -> Result<()> {
    let mut pids = read_pids_from_session_lockfile(path)?;

    pids.retain(|&p| p != pid);
    write_pids_to_session_lockfile(path, &pids)?;

    Ok(())
}

pub fn write_pids_to_session_lockfile(path: &Path, pids: &[Pid]) -> Result<()> {
    let content = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("\n");

    write_file(path, &content)
}

pub fn read_pids_from_session_lockfile(path: &Path) -> Result<Vec<Pid>> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let content = read_file(path)?;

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

pub fn cleanup_dead_pids_from_session_lockfile(path: &Path) -> Result<()> {
    use nix::sys::signal::kill;

    if !path.exists() {
        return Ok(());
    }

    let pids = read_pids_from_session_lockfile(path)?;
    let alive_pids = pids
        .iter()
        .copied()
        .filter(|&pid| kill(pid, None).is_ok())
        .collect::<Vec<_>>();

    if pids == alive_pids {
        return Ok(());
    }

    write_pids_to_session_lockfile(path, &alive_pids)?;

    Ok(())
}

pub fn pipewire_socket_path() -> Result<PathBuf> {
    let mut xdg_runtime_dir = env::xdg_runtime_dir()?;
    xdg_runtime_dir.push("pipewire-0");

    Ok(xdg_runtime_dir)
}

pub fn write_file(path: &Path, contents: &str) -> Result<()> {
    let output_dir = path.parent().expect("Path should have parent.");
    fs::create_dir_all(output_dir)?;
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
    pub fn new(lbx_name: &str, create_empty_placeholder: bool) -> Result<Self> {
        let path = ssh_sock_path(lbx_name)?;
        let path_ref = &path;

        if fs::exists(path_ref)? {
            log::warn!("Deleting old SSH socket: {:#?}", path_ref);
            fs::remove_file(path_ref)?;
        } else {
            let ssh_dir = path_ref.parent().expect("SSH path should have parent.");
            fs::create_dir_all(ssh_dir)?;

            if create_empty_placeholder {
                fs::File::create(path_ref)?;
            }
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SshSockFile {
    fn drop(&mut self) {
        if let Ok(true) = fs::exists(self.path.clone()) {
            if let Err(e) = fs::remove_file(self.path.clone()) {
                log::error!("Failed to remove {:#?}, error: {:#?}", self.path, e);
            }
        } else {
            log::error!("No SSH socket file to clean up: {:#?}", self.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvGuard {
        fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
            let mut saved = Vec::with_capacity(vars.len());
            for &(key, value) in vars {
                saved.push((key, std::env::var_os(key)));
                // SAFETY: Protected by ENV_LOCK across all tests touching these variables.
                unsafe {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
            Self { saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..).rev() {
                // SAFETY: Protected by ENV_LOCK across all tests touching these variables.
                unsafe {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    #[test]
    fn paths_respect_explicit_xdg_env_vars() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some("relative/runtime"))]);

        let err = ssh_sock_path("dev").unwrap_err();
        assert!(err.to_string().contains("XDG_RUNTIME_DIR"));
    }
}
