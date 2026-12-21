//! Handling of the host's Wayland socket when `expose_wayland` is enabled.
//!
//! Compositors can change the socket name between login sessions (for example,
//! `wayland-0` to `wayland-1`), while Podman bakes the bind mount into the
//! container at creation time. Containers created with Wayland record the host
//! socket path in the `work.litterbox.wayland_socket` label so `enter` can
//! recreate a stopped container when the session's socket changes.

use anyhow::{Context, Result, bail, ensure};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use crate::env;

/// Names inside the container's runtime directory (`$XDG_RUNTIME_DIR`) that are
/// mounted for other purposes and must not be shadowed by the Wayland socket.
const RESERVED_NAMES: &[&str] = &["ssh-agent.sock", "pipewire-0", "bus"];

/// Returns `true` if `name` is reserved for another Litterbox runtime socket
/// inside `$XDG_RUNTIME_DIR`.
fn is_reserved_name(name: &str) -> bool {
    RESERVED_NAMES.contains(&name)
}

/// Returns `true` if `path` exists (following symlinks) and refers to a Unix
/// domain socket. Rejects missing paths, directories, regular files, and other
/// non-socket entries so they can never be bind-mounted as a Wayland display.
pub fn is_unix_socket(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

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

        if display.chars().any(char::is_control) {
            bail!("WAYLAND_DISPLAY contains control characters");
        }

        if display.ends_with('/') {
            bail!("WAYLAND_DISPLAY '{display}' must refer to a socket file, not a directory");
        }

        // Reject `.` and `..` path segments explicitly: `Path::components`
        // normalizes away trailing/interior `.`, which would otherwise allow
        // values like `.` or `/run/user/1000/.` to resolve to `$XDG_RUNTIME_DIR`
        // itself and pass `file_name()`.
        if display.split('/').any(|seg| matches!(seg, "." | "..")) {
            bail!("WAYLAND_DISPLAY '{display}' must not contain '.' or '..' path segments");
        }

        let host_path = if Path::new(display).is_absolute() {
            PathBuf::from(display)
        } else {
            let rt_dir = host_rt_dir.context(
                "XDG_RUNTIME_DIR is not defined, so the Wayland socket cannot be located",
            )?;
            ensure!(
                rt_dir.is_absolute(),
                "XDG_RUNTIME_DIR must be an absolute path, got '{}'",
                rt_dir.display()
            );
            rt_dir.join(display)
        };

        let host_path_str = host_path.to_str().with_context(|| {
            format!(
                "The Wayland socket path '{}' is not valid UTF-8",
                host_path.display()
            )
        })?;

        if host_path_str.chars().any(char::is_control) {
            bail!("The Wayland socket path contains control characters");
        }

        // `:` separates fields in Podman's `--volume` argument.
        if host_path_str.contains(':') {
            bail!(
                "The Wayland socket path '{host_path_str}' contains ':', which cannot be mounted \
                 into a Litterbox",
            );
        }

        let name = host_path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .with_context(|| {
                format!(
                    "WAYLAND_DISPLAY '{display}' does not refer to a socket file with a valid name"
                )
            })?;

        if is_reserved_name(&name) {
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

        if Path::new(&display).is_absolute() {
            return Self::resolve(None, &display).map(Some);
        }

        let rt_dir = env::xdg_runtime_dir()
            .context("Cannot locate Wayland socket because XDG_RUNTIME_DIR is unavailable")?;
        Self::resolve(Some(&rt_dir), &display).map(Some)
    }

    /// Returns `true` when [`Self::host_path`] currently exists as a Unix
    /// domain socket.
    pub fn is_available(&self) -> bool {
        is_unix_socket(&self.host_path)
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

/// Decide how to handle a Wayland-enabled container's recorded Wayland socket.
///
/// Callers should only invoke this when Wayland applies to the container (for
/// example, when `expose_wayland` is enabled). If `work.litterbox.wayland_socket`
/// is missing (`recorded == None`), a stopped container is recreated once a
/// live Wayland socket is available in the current session, and left as-is
/// otherwise (such as over SSH or while running).
pub fn decide(
    recorded: Option<&Path>,
    current: Option<&Path>,
    running: bool,
    is_available: impl Fn(&Path) -> bool,
) -> Action {
    if running {
        return match (recorded, current) {
            (Some(recorded), Some(current)) if current != recorded => Action::WarnRunning,
            _ => Action::Nothing,
        };
    }

    match (recorded, current) {
        (Some(recorded), Some(current)) if current == recorded => {
            check_socket(recorded, is_available)
        }
        (Some(recorded), None) => check_socket(recorded, is_available),
        (_, Some(current)) => {
            if is_available(current) {
                Action::Recreate
            } else {
                Action::MissingSocket(current.to_owned())
            }
        }
        (None, None) => Action::Nothing,
    }
}

fn check_socket(path: &Path, is_available: impl Fn(&Path) -> bool) -> Action {
    if is_available(path) {
        Action::Nothing
    } else {
        Action::MissingSocket(path.to_owned())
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
        for invalid in [
            "",
            ".",
            "./",
            "./wayland-0",
            "foo/.",
            "foo/./wayland-0",
            "/run/user/1000/.",
            "..",
            "../etc/passwd",
            "/tmp/../etc/passwd",
            "/",
            "/tmp/",
            "wayland-0/",
            "wayland-0\n",
            "wayland-0\0",
        ] {
            assert!(
                WaylandSocket::resolve(host_rt(), invalid).is_err(),
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn rejects_relative_runtime_dir() {
        let err = WaylandSocket::resolve(Some(Path::new("relative/rt")), "wayland-0").unwrap_err();
        assert!(err.to_string().contains("absolute"));
    }

    #[test]
    fn is_unix_socket_accepts_sockets_and_symlinks_but_rejects_files_and_dirs() {
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-wayland-socket-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sock_path = dir.join("wayland-0");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        let sock_link = dir.join("wayland-link");
        std::os::unix::fs::symlink(&sock_path, &sock_link).unwrap();

        let regular_file = dir.join("not-a-socket");
        std::fs::write(&regular_file, b"hello").unwrap();
        let subdir = dir.join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        let missing = dir.join("missing");

        assert!(is_unix_socket(&sock_path));
        assert!(is_unix_socket(&sock_link));
        assert!(!is_unix_socket(&regular_file));
        assert!(!is_unix_socket(&subdir));
        assert!(!is_unix_socket(&missing));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn from_env_propagates_invalid_runtime_dir_and_allows_absolute_without_it() {
        use crate::env::test_env::EnvGuard;

        {
            let _guard = EnvGuard::set(&[
                ("WAYLAND_DISPLAY", Some("wayland-0")),
                ("XDG_RUNTIME_DIR", Some("relative/dir")),
            ]);
            let err = WaylandSocket::from_env().unwrap_err();
            let chain = format!("{err:#}");
            assert!(chain.contains("absolute"), "unexpected error: {chain}");
        }
        {
            let _guard = EnvGuard::set(&[
                ("WAYLAND_DISPLAY", Some("/tmp/custom/wayland-0")),
                ("XDG_RUNTIME_DIR", None),
            ]);
            let socket = WaylandSocket::from_env().unwrap().unwrap();
            assert_eq!(socket.host_path, Path::new("/tmp/custom/wayland-0"));
            assert_eq!(socket.name, "wayland-0");
        }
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
    fn decide_recreates_stopped_container_when_label_missing_and_session_socket_exists() {
        assert_eq!(
            decide(None, Some(p(NEW)), false, |path| path == p(NEW)),
            Action::Recreate
        );
    }

    #[test]
    fn decide_reports_missing_socket_when_label_missing_and_session_socket_dead() {
        assert_eq!(
            decide(None, Some(p(NEW)), false, |_| false),
            Action::MissingSocket(PathBuf::from(NEW))
        );
    }

    #[test]
    fn decide_does_nothing_when_label_missing_without_session_or_while_running() {
        assert_eq!(decide(None, None, false, |_| false), Action::Nothing);
        assert_eq!(decide(None, Some(p(NEW)), true, |_| true), Action::Nothing);
        assert_eq!(decide(None, None, true, |_| false), Action::Nothing);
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
