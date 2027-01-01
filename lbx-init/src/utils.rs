use anyhow::{Context, Result, bail};
use log::{debug, warn};
use nix::{
    errno::Errno,
    sys::{
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use std::{
    fs, thread,
    time::{Duration, Instant},
};

/// Binaries that can be used to gain temporarily root privileges.
///
/// `lbx-init` symlinks them to itself inside the container to inform users to
/// use the "--root" argument if one wants to gain root access.
pub const SU_BINARIES: &[&str] = &["run0", "sudo", "doas"];

pub const REAP_POLL_INTERVAL_MS: u16 = 100;
pub const REAP_POLL_INTERVAL: Duration = Duration::from_millis(REAP_POLL_INTERVAL_MS as u64);

/// Install `handler` for `SIGINT`, `SIGTERM`, and `SIGHUP`.
///
/// # Safety
/// `handler` must be async-signal-safe.
pub unsafe fn install_termination_signal_handlers(handler: extern "C" fn(i32)) -> Result<()> {
    let action = SigAction::new(
        SigHandler::Handler(handler),
        SaFlags::empty(),
        SigSet::empty(),
    );

    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        // SAFETY: Caller guarantees `handler` is async-signal-safe.
        unsafe { sigaction(signal, &action) }
            .with_context(|| format!("Failed to install handler for {signal}"))?;
    }

    Ok(())
}

/// Parse whitespace-separated PIDs from a `/proc/<pid>/task/<tid>/children` file.
pub fn parse_child_pids(proc_children: &str) -> impl Iterator<Item = i32> + '_ {
    proc_children
        .split_whitespace()
        .filter_map(|s| s.parse::<i32>().ok())
}

/// Read direct child PIDs of `pid` (or `self` when `None`) from `/proc/*/task/*/children`.
pub fn read_direct_child_pids(pid: Option<i32>) -> Vec<i32> {
    let task_dir = match pid {
        Some(pid) => format!("/proc/{pid}/task"),
        None => "/proc/self/task".to_owned(),
    };
    let Ok(tasks) = fs::read_dir(task_dir) else {
        return Vec::new();
    };

    tasks
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path().join("children")).ok())
        .flat_map(|content| parse_child_pids(&content).collect::<Vec<_>>())
        .collect()
}

/// Reap all exited children without blocking, invoking `on_reaped` for each
/// reaped PID. Returns `Ok(true)` when no child processes remain (`ECHILD`).
pub fn reap_children_nohang(mut on_reaped: impl FnMut(Pid)) -> Result<bool> {
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, status)) => {
                debug!("Child process {pid} exited with status {status}");
                on_reaped(pid);
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                debug!("Child process {pid} was killed with signal {signal}");
                on_reaped(pid);
            }
            Ok(WaitStatus::StillAlive) => return Ok(false),
            Ok(status) => {
                warn!("Child signaled with unhandled status: {status:?}");
            }
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => {
                debug!("Received ECHILD: No remaining unwaited-for child processes");
                return Ok(true);
            }
            Err(cause) => bail!(cause),
        }
    }
}

/// Send `SIGTERM` to target processes, wait up to `grace_period` (or until
/// `force_kill_requested` returns `true`), then escalate to `SIGKILL` and wait
/// up to 1 second for remaining processes to exit.
pub fn terminate_with_grace(
    grace_period: Duration,
    poll_interval: Duration,
    label: &str,
    mut send_signal: impl FnMut(Signal) -> Result<()>,
    mut all_exited: impl FnMut() -> Result<bool>,
    mut force_kill_requested: impl FnMut() -> bool,
) -> Result<()> {
    terminate_with_grace_inner(
        grace_period,
        Duration::from_secs(1),
        poll_interval,
        label,
        &mut send_signal,
        &mut all_exited,
        &mut force_kill_requested,
    )
}

fn terminate_with_grace_inner(
    grace_period: Duration,
    kill_grace_period: Duration,
    poll_interval: Duration,
    label: &str,
    send_signal: &mut impl FnMut(Signal) -> Result<()>,
    all_exited: &mut impl FnMut() -> Result<bool>,
    force_kill_requested: &mut impl FnMut() -> bool,
) -> Result<()> {
    if all_exited()? {
        return Ok(());
    }

    send_signal(Signal::SIGTERM)?;

    let deadline = Instant::now() + grace_period;
    loop {
        if all_exited()? {
            debug!("All {label} exited after SIGTERM");
            return Ok(());
        }

        if force_kill_requested() {
            warn!("Second interrupt received; sending SIGKILL to remaining {label}");
            break;
        }

        if Instant::now() >= deadline {
            warn!(
                "SIGTERM failed to terminate {label} within {} seconds, resorting to SIGKILL",
                grace_period.as_secs()
            );
            break;
        }

        thread::sleep(poll_interval);
    }

    let kill_deadline = Instant::now() + kill_grace_period;
    loop {
        send_signal(Signal::SIGKILL)?;

        if all_exited()? {
            debug!("All {label} exited after SIGKILL");
            return Ok(());
        }

        if Instant::now() >= kill_deadline {
            warn!("Some {label} survived SIGKILL; exiting anyway");
            break;
        }

        thread::sleep(poll_interval);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_child_pids_ignores_whitespace_and_invalid_tokens() {
        let parsed: Vec<_> = parse_child_pids(" 12\t34\nnot-a-pid 56 ").collect();
        assert_eq!(parsed, vec![12, 34, 56]);
        assert!(parse_child_pids("").next().is_none());
    }

    #[test]
    fn terminate_with_grace_skips_signals_when_already_exited() {
        let mut signals = Vec::new();
        terminate_with_grace_inner(
            Duration::from_millis(20),
            Duration::from_millis(20),
            Duration::from_millis(1),
            "children",
            &mut |sig| {
                signals.push(sig);
                Ok(())
            },
            &mut || Ok(true),
            &mut || false,
        )
        .unwrap();
        assert!(signals.is_empty());
    }

    #[test]
    fn terminate_with_grace_stops_after_sigterm_when_children_exit() {
        let mut signals = Vec::new();
        let mut checks = 0;
        terminate_with_grace_inner(
            Duration::from_millis(100),
            Duration::from_millis(20),
            Duration::from_millis(1),
            "children",
            &mut |sig| {
                signals.push(sig);
                Ok(())
            },
            &mut || {
                checks += 1;
                Ok(checks >= 3)
            },
            &mut || false,
        )
        .unwrap();
        assert_eq!(signals, vec![Signal::SIGTERM]);
    }

    #[test]
    fn terminate_with_grace_escalates_on_force_kill_or_timeout() {
        // Immediate force-kill escalation after SIGTERM.
        let mut signals = Vec::new();
        let saw_sigkill = std::cell::Cell::new(false);
        terminate_with_grace_inner(
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(1),
            "children",
            &mut |sig| {
                signals.push(sig);
                if sig == Signal::SIGKILL {
                    saw_sigkill.set(true);
                }
                Ok(())
            },
            &mut || Ok(saw_sigkill.get()),
            &mut || true,
        )
        .unwrap();
        assert_eq!(signals, vec![Signal::SIGTERM, Signal::SIGKILL]);

        // Grace-period timeout escalates to SIGKILL and gives up after kill grace.
        let mut timeout_signals = Vec::new();
        terminate_with_grace_inner(
            Duration::from_millis(0),
            Duration::from_millis(0),
            Duration::from_millis(1),
            "children",
            &mut |sig| {
                timeout_signals.push(sig);
                Ok(())
            },
            &mut || Ok(false),
            &mut || false,
        )
        .unwrap();
        assert_eq!(timeout_signals, vec![Signal::SIGTERM, Signal::SIGKILL]);
    }
}
