use anyhow::{Context as _, Result, anyhow, bail};
use clap::Args;
use log::{debug, info, warn};
use nix::{
    errno::Errno,
    fcntl::{Flock, FlockArg},
    poll::{PollFd, PollFlags, poll},
    sys::{
        inotify::{AddWatchFlags, InitFlags, Inotify},
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, sigaction},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use shared::entrypoint::SESSION_LOCK_PATH;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{ErrorKind, Read},
    os::fd::AsFd,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(5);
const REAP_POLL_INTERVAL_MS: u16 = 100;
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(REAP_POLL_INTERVAL_MS as u64);
const LOCK_POLL_TIMEOUT_MS: u16 = 500;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Wait for the Litterbox to finish (for internal use)
#[derive(Args, Debug)]
pub struct Command {}

impl Command {
    pub fn run(self) -> Result<()> {
        crate::sandbox::apply_landlock(&[])?;

        let session_lock_path = Path::new(SESSION_LOCK_PATH);
        let inotify = Inotify::init(InitFlags::empty())?;
        inotify.add_watch(
            session_lock_path,
            AddWatchFlags::IN_MODIFY
                | AddWatchFlags::IN_CLOSE_WRITE
                | AddWatchFlags::IN_DELETE_SELF,
        )?;

        info!("Litterbox has started");

        let mut satellite_pid = start_xwayland_satellite();
        // Install handlers after spawning xwayland-satellite so it keeps the
        // default signal disposition.
        install_shutdown_signal_handlers()?;

        debug!("Waiting for sessions and background processes to end");
        // Keep the shared lock on `/session.lock` while shutting down so any
        // concurrent `litterbox enter` waits for PID 1 to exit before reading
        // container state and registering a new session.
        let shutdown_lock = wait_for_sessions_and_background_processes(
            session_lock_path,
            &inotify,
            &mut satellite_pid,
        )?;

        debug!("Terminating remaining child processes");
        terminate_remaining_processes(SHUTDOWN_GRACE_PERIOD)?;

        info!("Litterbox has finished");

        // Intentionally leak the shared flock fd so the kernel holds the lock
        // until PID 1 actually exits, eliminating the drop-to-exit gap.
        std::mem::forget(shutdown_lock);

        Ok(())
    }
}

extern "C" fn handle_shutdown_signal(_signal: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

fn install_shutdown_signal_handlers() -> Result<()> {
    SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);
    let action = SigAction::new(
        SigHandler::Handler(handle_shutdown_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );

    for signal in [Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP] {
        // SAFETY: handler only stores to an AtomicBool.
        unsafe { sigaction(signal, &action) }
            .with_context(|| format!("Failed to install handler for {signal}"))?;
    }

    Ok(())
}

fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Relaxed)
}

enum SessionLockState {
    Empty(Option<Flock<File>>),
    Active,
    Interrupted,
}

fn inspect_session_lock(
    session_lock_path: &Path,
    is_shutdown_requested: &mut impl FnMut() -> bool,
) -> Result<SessionLockState> {
    let mut file = match File::open(session_lock_path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(SessionLockState::Empty(None)),
        Err(e) => return Err(e).context("Failed to open session lock file"),
    };

    let mut locked = loop {
        if is_shutdown_requested() {
            return Ok(SessionLockState::Interrupted);
        }

        match Flock::lock(file, FlockArg::LockShared) {
            Ok(locked) => break locked,
            Err((returned, Errno::EINTR)) => {
                file = returned;
                continue;
            }
            Err((_, cause)) => {
                return Err(anyhow!("Failed to lock session lock file: {cause}"));
            }
        }
    };

    let mut content = String::new();
    locked
        .read_to_string(&mut content)
        .context("Failed to read session lock file")?;

    if content.trim().is_empty() {
        Ok(SessionLockState::Empty(Some(locked)))
    } else {
        Ok(SessionLockState::Active)
    }
}

fn wait_for_sessions_and_background_processes(
    session_lock_path: &Path,
    inotify: &Inotify,
    satellite_pid: &mut Option<i32>,
) -> Result<Option<Flock<File>>> {
    wait_for_sessions_and_background_processes_with(
        session_lock_path,
        inotify,
        satellite_pid,
        shutdown_requested,
        reap_available_children,
        has_other_live_children,
    )
}

fn wait_for_sessions_and_background_processes_with<FShutdown, FReap, FHasChildren>(
    session_lock_path: &Path,
    inotify: &Inotify,
    satellite_pid: &mut Option<i32>,
    mut is_shutdown_requested: FShutdown,
    mut reap_children: FReap,
    mut has_background_children: FHasChildren,
) -> Result<Option<Flock<File>>>
where
    FShutdown: FnMut() -> bool,
    FReap: FnMut(&mut Option<i32>) -> Result<()>,
    FHasChildren: FnMut(Option<i32>) -> bool,
{
    let mut logged_background_wait = false;

    loop {
        reap_children(satellite_pid)?;

        if is_shutdown_requested() {
            debug!("Shutdown requested while waiting");
            return Ok(None);
        }

        let lock_empty = match inspect_session_lock(session_lock_path, &mut is_shutdown_requested) {
            Ok(SessionLockState::Empty(guard)) => {
                let has_background = has_background_children(*satellite_pid);
                if !has_background {
                    if satellite_pid.is_some() {
                        debug!("All sessions ended and only xwayland-satellite remains");
                    } else {
                        debug!("All sessions and background processes ended");
                    }
                    return Ok(guard);
                }
                // Background processes are still alive; release the shared lock
                // immediately so new sessions can register.
                drop(guard);
                if !logged_background_wait {
                    debug!("All sessions ended; waiting for remaining background processes");
                    logged_background_wait = true;
                }
                true
            }
            Ok(SessionLockState::Active) => {
                logged_background_wait = false;
                false
            }
            Ok(SessionLockState::Interrupted) => {
                debug!("Shutdown requested while waiting for session lock");
                return Ok(None);
            }
            Err(err) => {
                // Never assume all sessions have ended when reading the lockfile
                // fails; log the error and retry on the next poll cycle.
                log::error!("Failed to inspect session lock file: {err:#}");
                logged_background_wait = false;
                false
            }
        };

        let poll_timeout_ms = if lock_empty {
            REAP_POLL_INTERVAL_MS
        } else {
            LOCK_POLL_TIMEOUT_MS
        };

        let mut fds = [PollFd::new(inotify.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, poll_timeout_ms) {
            Ok(0) => {}
            Ok(_) => {
                let readable = fds[0]
                    .revents()
                    .is_some_and(|events| events.contains(PollFlags::POLLIN));
                if readable {
                    match inotify.read_events() {
                        Ok(_) => {}
                        Err(Errno::EINTR) => continue,
                        Err(cause) => return Err(cause.into()),
                    }
                }
            }
            Err(Errno::EINTR) => continue,
            Err(cause) => return Err(cause.into()),
        }
    }
}

fn clear_reaped_satellite_pid(satellite_pid: &mut Option<i32>, reaped_pid: Pid) {
    if *satellite_pid == Some(reaped_pid.as_raw()) {
        *satellite_pid = None;
    }
}

fn reap_available_children(satellite_pid: &mut Option<i32>) -> Result<()> {
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, status)) => {
                debug!("Child process {pid} exited: {status}");
                clear_reaped_satellite_pid(satellite_pid, pid);
            }

            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                debug!("Child process {pid} was killed with signal {signal}");
                clear_reaped_satellite_pid(satellite_pid, pid);
            }

            Ok(WaitStatus::StillAlive) => break,

            Ok(status) => {
                warn!("Child signaled with unhandled status: {status:?}");
            }

            Err(Errno::EINTR) => continue,

            Err(Errno::ECHILD) => {
                debug!("Received ECHILD: No remaining unwaited-for child processes");
                break;
            }

            Err(cause) => bail!(cause),
        }
    }

    Ok(())
}

fn send_signal_to_other_processes(signal: Signal) -> Result<()> {
    match kill(Pid::from_raw(-1), signal) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(cause) => bail!("Failed to send {signal} to remaining processes: {cause}"),
    }
}

fn terminate_remaining_processes(grace_period: Duration) -> Result<()> {
    reap_available_children(&mut None)?;
    if !has_other_live_children(None) {
        debug!("No remaining child processes");
        return Ok(());
    }

    // Ask any remaining processes (such as xwayland-satellite, or live
    // processes during an explicit shutdown) to exit cleanly, then force-kill
    // them if they do not within the grace period.
    debug!("Sending SIGTERM to remaining processes");
    send_signal_to_other_processes(Signal::SIGTERM)?;

    let deadline = Instant::now() + grace_period;
    loop {
        reap_available_children(&mut None)?;
        if !has_other_live_children(None) {
            debug!("All remaining processes exited after SIGTERM");
            return Ok(());
        }

        if Instant::now() >= deadline {
            warn!(
                "SIGTERM failed to terminate remaining processes within {} seconds, resorting to SIGKILL",
                grace_period.as_secs()
            );
            break;
        }

        thread::sleep(REAP_POLL_INTERVAL);
    }

    send_signal_to_other_processes(Signal::SIGKILL)?;

    // Reap what we can before exiting. Exiting PID 1 also tears down the PID
    // namespace if any process somehow survives SIGKILL.
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        reap_available_children(&mut None)?;
        if !has_other_live_children(None) {
            debug!("All remaining processes exited after SIGKILL");
            return Ok(());
        }
        thread::sleep(REAP_POLL_INTERVAL);
    }

    warn!("Some processes survived SIGKILL; exiting anyway");
    Ok(())
}

fn parse_child_pids(proc_children: &str) -> impl Iterator<Item = i32> + '_ {
    proc_children
        .split_whitespace()
        .filter_map(|s| s.parse::<i32>().ok())
}

fn has_other_children(proc_children: &str, ignored_pid: Option<i32>) -> bool {
    parse_child_pids(proc_children).any(|pid| ignored_pid != Some(pid))
}

fn has_other_live_children(ignored_pid: Option<i32>) -> bool {
    let Ok(tasks) = fs::read_dir("/proc/self/task") else {
        return false;
    };

    tasks.flatten().any(|entry| {
        fs::read_to_string(entry.path().join("children"))
            .ok()
            .is_some_and(|content| has_other_children(&content, ignored_pid))
    })
}

fn should_start_xwayland_satellite(wayland_display: Option<&OsStr>) -> bool {
    wayland_display.is_some_and(|v| !v.is_empty())
}

fn start_xwayland_satellite() -> Option<i32> {
    use std::process::Command as ProcessCommand;

    if !should_start_xwayland_satellite(std::env::var_os("WAYLAND_DISPLAY").as_deref()) {
        debug!("WAYLAND_DISPLAY not set, skipping xwayland-satellite");
        return None;
    }

    let mut cmd = ProcessCommand::new("xwayland-satellite");
    if let Ok(display) = std::env::var("DISPLAY") {
        cmd.arg(display);
    }

    match cmd.spawn() {
        Ok(child) => {
            info!("Started xwayland-satellite");
            Some(child.id() as i32)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            debug!("xwayland-satellite not found in PATH");
            None
        }
        Err(e) => {
            warn!("Failed to start xwayland-satellite: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_non_xwayland_children() {
        assert!(!has_other_children("", Some(42)));
        assert!(!has_other_children("42", Some(42)));
        assert!(has_other_children("42 99", Some(42)));
        assert!(has_other_children("42", None));
        assert!(!has_other_children("not-a-pid", Some(42)));
    }

    #[test]
    fn reads_live_child_pid_from_proc_task_children() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep should spawn");
        let child_pid = child.id() as i32;

        let detected = has_other_live_children(None);
        let ignored = fs::read_dir("/proc/self/task")
            .unwrap()
            .flatten()
            .filter_map(|entry| fs::read_to_string(entry.path().join("children")).ok())
            .flat_map(|content| parse_child_pids(&content).collect::<Vec<_>>())
            .any(|pid| pid == child_pid);

        let _ = child.kill();
        let _ = child.wait();

        assert!(detected);
        assert!(
            ignored,
            "expected {child_pid} in /proc/self/task/*/children"
        );
    }

    #[test]
    fn xwayland_satellite_requires_wayland_display() {
        assert!(!should_start_xwayland_satellite(None));
        assert!(!should_start_xwayland_satellite(Some(OsStr::new(""))));
        assert!(should_start_xwayland_satellite(Some(OsStr::new(
            "wayland-0"
        ))));
    }

    fn create_test_lock(label: &str, content: &str) -> (std::path::PathBuf, Inotify) {
        let dir =
            std::env::temp_dir().join(format!("lbx-init-wait-test-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join("session.lock");
        fs::write(&lock_path, content).unwrap();

        let inotify = Inotify::init(InitFlags::empty()).unwrap();
        inotify
            .add_watch(
                &lock_path,
                AddWatchFlags::IN_MODIFY
                    | AddWatchFlags::IN_CLOSE_WRITE
                    | AddWatchFlags::IN_DELETE_SELF,
            )
            .unwrap();

        (lock_path, inotify)
    }

    #[test]
    fn waits_for_background_processes_after_session_lock_empties() {
        let (lock_path, inotify) = create_test_lock("bg-wait", "");
        let background_alive = std::sync::Arc::new(AtomicBool::new(true));
        let bg_flag = std::sync::Arc::clone(&background_alive);

        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            bg_flag.store(false, Ordering::SeqCst);
        });

        let mut satellite_pid = None;
        wait_for_sessions_and_background_processes_with(
            &lock_path,
            &inotify,
            &mut satellite_pid,
            || false,
            |_| Ok(()),
            |_| background_alive.load(Ordering::SeqCst),
        )
        .unwrap();

        assert!(
            !background_alive.load(Ordering::SeqCst),
            "wait should not exit while a background process is still running"
        );

        stopper.join().unwrap();
        let _ = fs::remove_dir_all(lock_path.parent().unwrap());
    }

    #[test]
    fn exits_when_only_xwayland_satellite_remains() {
        let (lock_path, inotify) = create_test_lock("only-satellite", "");
        let mut satellite_pid = Some(42);

        let started = Instant::now();
        wait_for_sessions_and_background_processes_with(
            &lock_path,
            &inotify,
            &mut satellite_pid,
            || false,
            |_| Ok(()),
            |ignored| has_other_children("42", ignored),
        )
        .unwrap();

        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(satellite_pid, Some(42));
        let _ = fs::remove_dir_all(lock_path.parent().unwrap());
    }

    #[test]
    fn keeps_waiting_when_new_session_joins_before_background_process_exits() {
        let (lock_path, inotify) = create_test_lock("rejoin-session", "");
        let background_alive = std::sync::Arc::new(AtomicBool::new(true));
        let wait_exited = std::sync::Arc::new(AtomicBool::new(false));

        let bg_flag = std::sync::Arc::clone(&background_alive);
        let exited_flag = std::sync::Arc::clone(&wait_exited);
        let thread_lock_path = lock_path.clone();

        let driver = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            fs::write(&thread_lock_path, "12345\n").unwrap();

            thread::sleep(Duration::from_millis(120));
            bg_flag.store(false, Ordering::SeqCst);

            thread::sleep(Duration::from_millis(200));
            assert!(
                !exited_flag.load(Ordering::SeqCst),
                "wait must stay running while the new session is active"
            );

            fs::write(&thread_lock_path, "").unwrap();
        });

        let mut satellite_pid = None;
        wait_for_sessions_and_background_processes_with(
            &lock_path,
            &inotify,
            &mut satellite_pid,
            || false,
            |_| Ok(()),
            |_| background_alive.load(Ordering::SeqCst),
        )
        .unwrap();
        wait_exited.store(true, Ordering::SeqCst);

        driver.join().unwrap();
        assert!(matches!(
            inspect_session_lock(&lock_path, &mut || false).unwrap(),
            SessionLockState::Empty(_)
        ));
        let _ = fs::remove_dir_all(lock_path.parent().unwrap());
    }

    #[test]
    fn read_error_on_session_lock_does_not_trigger_shutdown() {
        let dir =
            std::env::temp_dir().join(format!("lbx-init-wait-read-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // A directory at the lock path causes `read_to_string` to fail with EISDIR
        // even when running as root.
        let lock_dir = dir.join("session.lock");
        fs::create_dir(&lock_dir).unwrap();

        let inotify = Inotify::init(InitFlags::empty()).unwrap();
        inotify
            .add_watch(
                &lock_dir,
                AddWatchFlags::IN_MODIFY
                    | AddWatchFlags::IN_CLOSE_WRITE
                    | AddWatchFlags::IN_DELETE_SELF,
            )
            .unwrap();

        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let shutdown_flag = std::sync::Arc::clone(&shutdown);
        let signaler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(180));
            shutdown_flag.store(true, Ordering::SeqCst);
        });

        let started = Instant::now();
        let mut satellite_pid = None;
        let guard = wait_for_sessions_and_background_processes_with(
            &lock_dir,
            &inotify,
            &mut satellite_pid,
            || shutdown.load(Ordering::SeqCst),
            |_| Ok(()),
            |_| false,
        )
        .unwrap();

        assert!(guard.is_none());
        assert!(
            shutdown.load(Ordering::SeqCst),
            "wait must not exit on lockfile read error before shutdown is requested"
        );
        assert!(started.elapsed() >= Duration::from_millis(150));

        signaler.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_holds_shared_lock_on_shutdown_and_observes_flocked_writer() {
        use std::io::{Seek, SeekFrom, Write};

        let (lock_path, inotify) = create_test_lock("flock-shutdown", "");

        // Hold an exclusive lock and write a PID before releasing it; wait must
        // block on LOCK_SH, see the new PID, and keep running until cleared.
        let writer_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let mut writer_lock = Flock::lock(writer_file, FlockArg::LockExclusive).unwrap();

        let wait_exited = std::sync::Arc::new(AtomicBool::new(false));
        let exited_flag = std::sync::Arc::clone(&wait_exited);
        let thread_lock_path = lock_path.clone();

        let driver = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            writer_lock.seek(SeekFrom::Start(0)).unwrap();
            writer_lock.write_all(b"99999\n").unwrap();
            writer_lock.flush().unwrap();
            drop(writer_lock);

            thread::sleep(Duration::from_millis(150));
            assert!(
                !exited_flag.load(Ordering::SeqCst),
                "wait must stay running after flocked writer registered a session"
            );

            fs::write(&thread_lock_path, "").unwrap();
        });

        let mut satellite_pid = None;
        let shutdown_lock = wait_for_sessions_and_background_processes_with(
            &lock_path,
            &inotify,
            &mut satellite_pid,
            || false,
            |_| Ok(()),
            |_| false,
        )
        .unwrap();
        wait_exited.store(true, Ordering::SeqCst);

        driver.join().unwrap();

        let guard = shutdown_lock.expect("shutdown should retain shared lock guard");
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(
            matches!(
                Flock::lock(probe, FlockArg::LockExclusiveNonblock),
                Err((_, Errno::EWOULDBLOCK))
            ),
            "exclusive lock must block while wait holds shutdown lock"
        );
        drop(guard);

        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        assert!(Flock::lock(probe, FlockArg::LockExclusiveNonblock).is_ok());

        let _ = fs::remove_dir_all(lock_path.parent().unwrap());
    }

    #[test]
    fn exits_promptly_on_shutdown_signal_even_with_background_processes() {
        let (lock_path, inotify) = create_test_lock("shutdown-signal", "");
        let shutdown = std::sync::Arc::new(AtomicBool::new(false));
        let shutdown_flag = std::sync::Arc::clone(&shutdown);

        let signaler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            shutdown_flag.store(true, Ordering::SeqCst);
        });

        let mut satellite_pid = None;
        let started = Instant::now();
        wait_for_sessions_and_background_processes_with(
            &lock_path,
            &inotify,
            &mut satellite_pid,
            || shutdown.load(Ordering::SeqCst),
            |_| Ok(()),
            |_| true,
        )
        .unwrap();

        assert!(shutdown.load(Ordering::SeqCst));
        assert!(started.elapsed() < Duration::from_secs(1));

        signaler.join().unwrap();
        let _ = fs::remove_dir_all(lock_path.parent().unwrap());
    }

    #[test]
    fn clears_satellite_pid_when_satellite_is_reaped() {
        let mut satellite_pid = Some(42);
        clear_reaped_satellite_pid(&mut satellite_pid, Pid::from_raw(99));
        assert_eq!(satellite_pid, Some(42));

        clear_reaped_satellite_pid(&mut satellite_pid, Pid::from_raw(42));
        assert_eq!(satellite_pid, None);
    }
}
