//! Handling of the host's Wayland socket when `expose_wayland` is enabled.
//!
//! Compositors can change the socket name between login sessions (for example,
//! `wayland-0` to `wayland-1`), while Podman bakes the bind mount into the
//! container at creation time. Containers created with Wayland record the host
//! socket path in the `work.litterbox.wayland_socket` label so `enter` can
//! recreate a stopped container when the session's socket changes.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

use crate::env;

/// Names inside the container's runtime directory (`$XDG_RUNTIME_DIR`) that are
/// mounted for other purposes and must not be shadowed by the Wayland socket.
const RESERVED_NAMES: &[&str] = &["ssh-agent.sock", "pipewire-0", "bus"];

/// The host's Wayland socket and the file name it gets inside the container's
/// runtime directory (`$XDG_RUNTIME_DIR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandSocket {
    /// Absolute path of the socket on the host.
    pub host_path: PathBuf,
    /// File name of the socket inside the container's runtime directory.
    pub name: String,
}

impl WaylandSocket {
    /// Resolve a `WAYLAND_DISPLAY` value into a host socket path and container
    /// socket name.
    ///
    /// Following libwayland conventions, a relative value is resolved inside
    /// `host_rt_dir` (`$XDG_RUNTIME_DIR`), while an absolute value is used as
    /// the host socket path directly.
    pub fn resolve(host_rt_dir: Option<&Path>, display: &str) -> Result<Self> {
        if display.is_empty() {
            bail!("WAYLAND_DISPLAY is empty");
        }

        let host_path = if Path::new(display).is_absolute() {
            PathBuf::from(display)
        } else {
            let rt_dir = host_rt_dir.context(
                "XDG_RUNTIME_DIR is not defined, so the Wayland socket cannot be located",
            )?;
            rt_dir.join(display)
        };

        let name = host_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .with_context(|| {
                format!(
                    "WAYLAND_DISPLAY '{display}' does not refer to a socket file with a valid name"
                )
            })?;

        // `:` separates fields in Podman's `--volume` argument.
        if host_path.to_string_lossy().contains(':') {
            bail!(
                "The Wayland socket path '{}' contains ':', which cannot be mounted into a \
                 Litterbox",
                host_path.display()
            );
        }

        if RESERVED_NAMES.contains(&name.as_str()) {
            bail!("'{name}' is reserved inside the Litterbox runtime directory");
        }

        Ok(Self { host_path, name })
    }

    /// Resolve the current session's Wayland socket, or `None` if
    /// `WAYLAND_DISPLAY` is unset or empty (for example, over SSH).
    pub fn from_env() -> Result<Option<Self>> {
        let display = match std::env::var("WAYLAND_DISPLAY") {
            Ok(display) if !display.is_empty() => display,
            Ok(_) | Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(err) => return Err(err).context("WAYLAND_DISPLAY is not valid UTF-8"),
        };

        let rt_dir = env::xdg_runtime_dir().ok();
        Self::resolve(rt_dir.as_deref(), &display).map(Some)
    }

    /// Path of the socket inside the container's runtime directory.
    pub fn container_path(&self, container_rt_dir: &Path) -> PathBuf {
        container_rt_dir.join(&self.name)
    }

    /// The `--env` argument pointing Wayland clients inside the container at
    /// the mounted socket.
    pub fn env_arg(&self) -> String {
        format!("WAYLAND_DISPLAY={}", self.name)
    }
}

/// What `enter` should do about the Wayland socket of an existing container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Nothing,
    Recreate,
    WarnRunning,
    MissingSocket(PathBuf),
}

/// Decide how to handle an existing container's recorded Wayland socket.
///
/// Containers without a recorded `work.litterbox.wayland_socket` label (such as
/// headless containers or older containers) return [`Action::Nothing`].
pub fn decide(
    recorded: Option<&Path>,
    current: Option<&Path>,
    running: bool,
    exists: impl Fn(&Path) -> bool,
) -> Action {
    let Some(recorded) = recorded else {
        return Action::Nothing;
    };

    if running {
        return match current {
            Some(current) if current != recorded => Action::WarnRunning,
            _ => Action::Nothing,
        };
    }

    match current {
        Some(current) if current != recorded => {
            if exists(current) {
                Action::Recreate
            } else {
                Action::MissingSocket(current.to_owned())
            }
        }
        _ => {
            if exists(recorded) {
                Action::Nothing
            } else {
                Action::MissingSocket(recorded.to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_RT: &str = "/run/user/1000";
    const OLD: &str = "/run/user/1000/wayland-0";
    const NEW: &str = "/run/user/1000/wayland-1";

    fn host_rt() -> Option<&'static Path> {
        Some(Path::new(HOST_RT))
    }

    fn p(path: &str) -> &Path {
        Path::new(path)
    }

    #[test]
    fn resolves_relative_display_inside_runtime_dir() {
        let socket = WaylandSocket::resolve(host_rt(), "wayland-1").unwrap();
        assert_eq!(socket.host_path, Path::new("/run/user/1000/wayland-1"));
        assert_eq!(socket.name, "wayland-1");
        assert_eq!(
            socket.container_path(Path::new("/run/user/4242")),
            Path::new("/run/user/4242/wayland-1")
        );
        assert_eq!(socket.env_arg(), "WAYLAND_DISPLAY=wayland-1");
    }

    #[test]
    fn resolves_absolute_display_without_requiring_runtime_dir() {
        let socket = WaylandSocket::resolve(None, "/tmp/custom/compositor-0").unwrap();
        assert_eq!(socket.host_path, Path::new("/tmp/custom/compositor-0"));
        assert_eq!(socket.name, "compositor-0");
        assert_eq!(
            socket.container_path(Path::new("/run/user/1000")),
            Path::new("/run/user/1000/compositor-0")
        );
        assert_eq!(socket.env_arg(), "WAYLAND_DISPLAY=compositor-0");
    }

    #[test]
    fn relative_display_requires_runtime_dir() {
        let err = WaylandSocket::resolve(None, "wayland-0").unwrap_err();
        assert!(err.to_string().contains("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn rejects_empty_or_invalid_display_names() {
        assert!(WaylandSocket::resolve(host_rt(), "").is_err());
        assert!(WaylandSocket::resolve(host_rt(), "..").is_err());
        assert!(WaylandSocket::resolve(host_rt(), "/").is_err());
    }

    #[test]
    fn rejects_paths_containing_colon() {
        assert!(
            WaylandSocket::resolve(host_rt(), "way:land")
                .unwrap_err()
                .to_string()
                .contains(':')
        );
        assert!(
            WaylandSocket::resolve(host_rt(), "/tmp/a:b/wayland-0")
                .unwrap_err()
                .to_string()
                .contains(':')
        );
        assert!(
            WaylandSocket::resolve(Some(Path::new("/run/us:er")), "wayland-0")
                .unwrap_err()
                .to_string()
                .contains(':')
        );
    }

    #[test]
    fn rejects_reserved_runtime_socket_names() {
        for reserved in ["ssh-agent.sock", "pipewire-0", "bus", "/tmp/bus"] {
            let err = WaylandSocket::resolve(host_rt(), reserved).unwrap_err();
            assert!(
                err.to_string().contains("reserved"),
                "unexpected error for {reserved}: {err:#}"
            );
        }
    }

    #[test]
    fn decide_does_nothing_without_recorded_socket() {
        for running in [false, true] {
            assert_eq!(
                decide(None, Some(p(NEW)), running, |_| false),
                Action::Nothing
            );
            assert_eq!(decide(None, None, running, |_| false), Action::Nothing);
        }
    }

    #[test]
    fn decide_does_nothing_when_socket_unchanged_and_exists() {
        assert_eq!(
            decide(Some(p(OLD)), Some(p(OLD)), false, |_| true),
            Action::Nothing
        );
    }

    #[test]
    fn decide_recreates_stopped_container_when_session_socket_changed_and_exists() {
        assert_eq!(
            decide(Some(p(OLD)), Some(p(NEW)), false, |path| path == p(NEW)),
            Action::Recreate
        );
    }

    #[test]
    fn decide_reports_missing_socket_when_target_does_not_exist() {
        assert_eq!(
            decide(Some(p(OLD)), Some(p(NEW)), false, |_| false),
            Action::MissingSocket(PathBuf::from(NEW))
        );
        assert_eq!(
            decide(Some(p(OLD)), Some(p(OLD)), false, |_| false),
            Action::MissingSocket(PathBuf::from(OLD))
        );
    }

    #[test]
    fn decide_uses_existing_mount_without_session_if_present_else_reports_missing() {
        assert_eq!(
            decide(Some(p(OLD)), None, false, |path| path == p(OLD)),
            Action::Nothing
        );
        assert_eq!(
            decide(Some(p(OLD)), None, false, |_| false),
            Action::MissingSocket(PathBuf::from(OLD))
        );
    }

    #[test]
    fn decide_warns_instead_of_recreating_running_container() {
        assert_eq!(
            decide(Some(p(OLD)), Some(p(NEW)), true, |_| true),
            Action::WarnRunning
        );
        assert_eq!(
            decide(Some(p(OLD)), Some(p(OLD)), true, |_| false),
            Action::Nothing
        );
        assert_eq!(decide(Some(p(OLD)), None, true, |_| false), Action::Nothing);
    }
}
