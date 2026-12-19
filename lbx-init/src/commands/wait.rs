use anyhow::{Context as _, Result, bail};
use clap::Args;
use log::{debug, info, warn};
use nix::{
    errno::Errno,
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
    fs,
    io::ErrorKind,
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
        wait_for_sessions_and_background_processes(
            session_lock_path,
            &inotify,
            &mut satellite_pid,
        )?;

        debug!("Terminating remaining child processes");
        terminate_remaining_processes(SHUTDOWN_GRACE_PERIOD)?;

        info!("Litterbox has finished");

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

fn session_lock_is_empty(session_lock_path: &Path) -> bool {
    match fs::read_to_string(session_lock_path) {
        Ok(content) => content.trim().is_empty(),
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(e) => {
            log::error!("Failed to read session lock file: {e}");
            true
        }
    }
}

fn wait_for_sessions_and_background_processes(
    session_lock_path: &Path,
    inotify: &Inotify,
    satellite_pid: &mut Option<i32>,
) -> Result<()> {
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
) -> Result<()>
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
            break;
        }

        let lock_empty = session_lock_is_empty(session_lock_path);
        let has_background = has_background_children(*satellite_pid);

        if lock_empty && !has_background {
            if satellite_pid.is_some() {
                debug!("All sessions ended and only xwayland-satellite remains");
            } else {
                debug!("All sessions and background processes ended");
            }
            break;
        }

        if lock_empty && has_background && !logged_background_wait {
            debug!("All sessions ended; waiting for remaining background processes");
            logged_background_wait = true;
        } else if !lock_empty {
            logged_background_wait = false;
        }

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

    Ok(())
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
        assert!(session_lock_is_empty(&lock_path));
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
