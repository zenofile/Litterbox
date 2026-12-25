use anyhow::{Context, Result, anyhow, bail};
use log::info;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use nix::unistd::Pid;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{
    agent, dbus_proxy, env, files, keys::Keys, mounts, podman::is_container_running,
    settings::LitterboxSettings,
};

const DAEMON_READY_SOCK_ENV: &str = "LITTERBOX_DAEMON_READY_SOCK";
const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(30);
static NEXT_READY_SOCK_ID: AtomicU64 = AtomicU64::new(0);

/// Short-lived Unix socket used by `daemon::start` to wait until the spawned
/// daemon has acquired its lock, decrypted keys, and bound its SSH socket.
struct ReadyListener {
    path: PathBuf,
    listener: UnixListener,
}

impl ReadyListener {
    fn bind() -> Result<Self> {
        Self::bind_in(&files::daemon_ready_dir()?)
    }

    fn bind_in(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("Failed to create daemon ready directory {dir:?}"))?;

        let seq = NEXT_READY_SOCK_ID.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("daemon-ready-{}-{seq}.sock", std::process::id()));
        let _ = files::remove_file_if_exists(&path);

        let listener = UnixListener::bind(&path)
            .with_context(|| format!("Failed to bind daemon readiness socket {path:?}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set permissions on {path:?}"))?;
        listener
            .set_nonblocking(true)
            .context("Failed to configure daemon readiness socket")?;

        Ok(Self { path, listener })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn wait_for_child(&self, child: &mut Child, log_path: &Path) -> Result<()> {
        let deadline = Instant::now() + DAEMON_START_TIMEOUT;

        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut msg = String::new();
                    let _ = stream.take(1024).read_to_string(&mut msg);
                    let trimmed = msg.trim();
                    if trimmed == "ok" {
                        return Ok(());
                    }
                    if trimmed.is_empty() {
                        bail!(
                            "Litterbox daemon failed to initialize. Check logs at {}",
                            log_path.display()
                        );
                    }
                    bail!("Litterbox daemon failed to initialize: {trimmed}");
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {}
                Err(err) => {
                    return Err(err).context("Failed to wait for daemon readiness");
                }
            }

            if let Some(status) = child
                .try_wait()
                .context("Failed to inspect Litterbox daemon status")?
            {
                bail!(
                    "Litterbox daemon exited before becoming ready ({status}). Check logs at {}",
                    log_path.display()
                );
            }

            if Instant::now() >= deadline {
                bail!(
                    "Timed out waiting for Litterbox daemon to start. Check logs at {}",
                    log_path.display()
                );
            }

            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for ReadyListener {
    fn drop(&mut self) {
        let _ = files::remove_file_if_exists(&self.path);
    }
}

fn notify_ready(result: Result<(), &anyhow::Error>) {
    let Some(path) = std::env::var_os(DAEMON_READY_SOCK_ENV) else {
        return;
    };

    if let Ok(mut stream) = UnixStream::connect(&path) {
        let message = match result {
            Ok(()) => "ok".to_owned(),
            Err(err) => format!("{err:#}"),
        };
        let _ = stream.write_all(message.as_bytes());
    }
}

pub fn start(lbx_name: &str) -> Result<()> {
    let settings = LitterboxSettings::load(lbx_name)?;
    let confirmer = agent::resolve_confirmer(
        LitterboxSettings::effective_confirm_command(settings.as_ref()).as_deref(),
    )?;

    let keys = Keys::load()?;
    if matches!(confirmer, agent::Confirmer::Disabled) {
        let confirmed = keys.confirmed_key_names(lbx_name);
        if !confirmed.is_empty() {
            eprintln!(
                "Warning: No graphical display or confirmation hook is configured. \
                 SSH keys requiring confirmation ({}) will be declined. \
                 Attach them with `--no-confirm`, set `confirm_command` in the container settings, \
                 or set `LITTERBOX_CONFIRM_COMMAND`.",
                confirmed.join(", ")
            );
        }
    }

    let password = keys.password_if_needed(lbx_name)?;
    let log_path = files::daemon_log_path(lbx_name)?;
    let log_file_out = files::daemon_log_file(lbx_name)?;
    let log_file_err = log_file_out.try_clone()?;
    let ready = ReadyListener::bind()?;

    let mut cmd = Command::new(env::litterbox_binary_path());
    cmd.args(["daemon", lbx_name]);
    cmd.env(DAEMON_READY_SOCK_ENV, ready.path());
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(log_file_out));
    cmd.stderr(Stdio::from(log_file_err));

    let mut child = cmd.spawn().context("Failed to run Litterbox daemon")?;

    // Always close the child's stdin pipe before waiting for readiness so the
    // daemon's `stdin().read_to_string()` reaches EOF even when no password is needed.
    if let Some(mut stdin) = child.stdin.take()
        && let Some(pwd) = password
    {
        stdin
            .write_all(pwd.as_bytes())
            .context("Failed to write password to daemon")?;
    }

    // Wait until the daemon has bound its SSH socket and locked the agent so
    // `podman start` always bind-mounts the live socket inode.
    ready.wait_for_child(&mut child, &log_path)?;

    Ok(())
}

fn acquire_daemon_lock(lock_path: &Path) -> Result<Option<Flock<File>>> {
    files::ensure_parent_dir(lock_path)?;

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .with_context(|| format!("Failed to open daemon lock file {lock_path:?}"))?;

    let mut locked = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(locked) => locked,
        Err((_, Errno::EWOULDBLOCK)) => return Ok(None),
        Err((_, cause)) => {
            return Err(anyhow!(
                "Failed to lock daemon lock file {lock_path:?}: {cause}"
            ));
        }
    };

    let pid = std::process::id().to_string();
    locked.seek(SeekFrom::Start(0))?;
    locked.write_all(pid.as_bytes())?;
    locked.set_len(pid.len() as u64)?;
    locked.flush()?;

    Ok(Some(locked))
}

async fn run_inner(
    lbx_name: &str,
    password: &str,
    daemon_lock_path: &Path,
) -> Result<(
    Option<Flock<File>>,
    Option<agent::AgentServer>,
    Option<dbus_proxy::DbusProxy>,
)> {
    let Some(daemon_lock) = acquire_daemon_lock(daemon_lock_path)? else {
        info!("Daemon already running for {}", lbx_name);
        return Ok((None, None, None));
    };

    let settings = LitterboxSettings::load(lbx_name)?;
    let confirmer = agent::resolve_confirmer(
        LitterboxSettings::effective_confirm_command(settings.as_ref()).as_deref(),
    )?;

    let agent_keys = match Keys::load_existing()? {
        Some(keys) => keys.decrypt_attached_keys(lbx_name, password)?,
        None => Vec::new(),
    };
    let agent_server = agent::start_ssh_agent(lbx_name, &agent_keys, confirmer).await?;

    let dbus_proxy = if settings.as_ref().is_some_and(|s| s.expose_dbus_open_uri) {
        let started = if settings
            .as_ref()
            .is_some_and(LitterboxSettings::dbus_url_opening_enabled)
        {
            match dbus_proxy::DbusProxy::start(lbx_name).await {
                Ok(proxy) => Some(proxy),
                Err(err) => {
                    log::warn!(
                        "Failed to start D-Bus URL opening proxy for '{lbx_name}'; URL opening will be unavailable: {err:#}"
                    );
                    None
                }
            }
        } else {
            log::warn!(
                "D-Bus URL opening is enabled for '{lbx_name}' but is unavailable in headless builds/hosts; ignoring it."
            );
            None
        };

        // Ensure a placeholder file exists at the bind-mount source path so
        // `podman start` still succeeds and fails closed when the proxy is
        // disabled (e.g. headless host/build) or failed to start.
        if started.is_none()
            && let Err(err) = files::ensure_dbus_sock_placeholder(lbx_name)
        {
            log::warn!("Failed to ensure D-Bus placeholder socket for '{lbx_name}': {err:#}");
        }

        started
    } else {
        None
    };

    Ok((Some(daemon_lock), Some(agent_server), dbus_proxy))
}

pub async fn run(lbx_name: &str, password: &str) -> Result<()> {
    let daemon_lock_path = files::daemon_lock_path(lbx_name)?;

    let (daemon_lock, agent_server, dbus_proxy) =
        match run_inner(lbx_name, password, &daemon_lock_path).await {
            Ok(started) => {
                notify_ready(Ok(()));
                started
            }
            Err(err) => {
                notify_ready(Err(&err));
                return Err(err);
            }
        };

    let (Some(_daemon_lock), Some(agent_server), dbus_proxy) =
        (daemon_lock, agent_server, dbus_proxy)
    else {
        return Ok(());
    };

    let session_lock = files::SessionLockFile::for_litterbox(lbx_name)?;

    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;

        session_lock.cleanup_dead_pids()?;

        if !is_container_running(lbx_name)? {
            // Re-check under the per-Litterbox mount lock so we never tear down
            // the lockfile or SSH socket while a new `enter` is starting up.
            let _mount_lock = mounts::lock(lbx_name)?;
            session_lock.cleanup_dead_pids()?;

            if !is_container_running(lbx_name)? && !session_lock.has_active_sessions()? {
                info!("Container no longer running, daemon will stop.");
                if files::remove_file_if_exists(session_lock.path())
                    .context("Failed to remove session lock file")?
                {
                    info!("Cleaning up session lockfile.");
                }
                agent_server.shutdown().await;
                if let Some(proxy) = dbus_proxy {
                    proxy.shutdown().await;
                }
                let _ = files::remove_file_if_exists(&daemon_lock_path);
                break;
            }
        }
    }

    info!("Daemon exiting for {}", lbx_name);
    Ok(())
}

pub fn is_running(lbx_name: &str) -> Result<bool> {
    let daemon_lock = files::daemon_lock_path(lbx_name)?;
    let file = match OpenOptions::new().read(true).write(true).open(&daemon_lock) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };

    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Err((_, Errno::EWOULDBLOCK)) => Ok(true),
        Ok(_guard) => {
            // Compatibility fallback for daemons started by an older binary
            // that wrote its PID without holding an flock.
            Ok(read_live_pid(&daemon_lock).is_some())
        }
        Err((_, cause)) => Err(anyhow!(
            "Failed to inspect daemon lock file {daemon_lock:?}: {cause}"
        )),
    }
}

fn read_live_pid(lock_path: &Path) -> Option<Pid> {
    std::fs::read_to_string(lock_path)
        .ok()
        .and_then(|pid| pid.trim().parse().map(Pid::from_raw).ok())
        .filter(|&pid| files::is_pid_alive(pid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-daemon-test-{}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn acquire_daemon_lock_is_exclusive_and_writes_pid() {
        let dir = test_dir("lock");
        let lock_path = dir.join("daemon-dev.lock");

        let guard = acquire_daemon_lock(&lock_path)
            .unwrap()
            .expect("first lock should succeed");
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap(),
            std::process::id().to_string()
        );

        // Second acquisition while held returns None without clobbering the file.
        assert!(acquire_daemon_lock(&lock_path).unwrap().is_none());

        drop(guard);

        // After dropping, the lock can be acquired again.
        assert!(acquire_daemon_lock(&lock_path).unwrap().is_some());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ready_listener_handles_ok_error_and_early_exit() {
        let dir = test_dir("ready");
        let log_path = dir.join("daemon.log");

        // 1. Daemon signals "ok"
        let ready = ReadyListener::bind_in(&dir).unwrap();
        let sock_path = ready.path().to_path_buf();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let notifier = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            stream.write_all(b"ok").unwrap();
        });
        ready.wait_for_child(&mut child, &log_path).unwrap();
        notifier.join().unwrap();
        let _ = child.kill();
        let _ = child.wait();

        // 2. Daemon signals an initialization error
        let ready = ReadyListener::bind_in(&dir).unwrap();
        let sock_path = ready.path().to_path_buf();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let notifier = std::thread::spawn(move || {
            let mut stream = UnixStream::connect(&sock_path).unwrap();
            stream.write_all(b"wrong password").unwrap();
        });
        let err = ready.wait_for_child(&mut child, &log_path).unwrap_err();
        assert!(err.to_string().contains("wrong password"));
        notifier.join().unwrap();
        let _ = child.kill();
        let _ = child.wait();

        // 3. Daemon crashes before signaling
        let ready = ReadyListener::bind_in(&dir).unwrap();
        let mut child = Command::new("false").spawn().unwrap();
        let err = ready.wait_for_child(&mut child, &log_path).unwrap_err();
        assert!(err.to_string().contains("exited before becoming ready"));
        assert!(err.to_string().contains(&log_path.display().to_string()));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_inner_keeps_dbus_placeholder_when_proxy_disabled_or_unavailable() {
        use crate::env::test_env::EnvGuard;
        use crate::utils::block_on;

        let dir = test_dir("dbus-placeholder");
        let config_dir = dir.join("config");
        let data_dir = dir.join("data");
        let runtime_dir = dir.join("runtime");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let _env = EnvGuard::set(&[
            ("XDG_CONFIG_HOME", Some(config_dir.to_str().unwrap())),
            ("XDG_DATA_HOME", Some(data_dir.to_str().unwrap())),
            ("XDG_RUNTIME_DIR", Some(runtime_dir.to_str().unwrap())),
            ("WAYLAND_DISPLAY", None),
            ("DISPLAY", None),
        ]);

        let settings: LitterboxSettings = ron::from_str(
            "(version: 2, support_ping: false, support_tuntap: false, packet_forwarding: false, expose_pipewire: false, expose_wayland: false, expose_dbus_open_uri: true)",
        )
        .unwrap();
        settings.save_to_file("dev").unwrap();

        let lock_path = files::daemon_lock_path("dev").unwrap();
        let sock_path = files::dbus_sock_path("dev").unwrap();
        assert!(!sock_path.exists());

        block_on(async {
            let (daemon_lock, agent_server, dbus_proxy) =
                run_inner("dev", "", &lock_path).await.unwrap();
            assert!(daemon_lock.is_some());
            assert!(agent_server.is_some());
            assert!(dbus_proxy.is_none());
            assert!(
                sock_path.is_file(),
                "placeholder bind-mount source must exist when proxy is unavailable"
            );

            agent_server.unwrap().shutdown().await;
            drop(daemon_lock);
        });

        fs::remove_dir_all(&dir).unwrap();
    }
}
