use anyhow::{Result, bail};
use clap::Args;
use log::{debug, info, warn};
use nix::sys::{
    inotify::{AddWatchFlags, InitFlags, Inotify},
    wait::{WaitPidFlag, WaitStatus, waitpid},
};
use shared::entrypoint::SESSION_LOCK_PATH;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;
use std::{fs, thread};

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

        let satellite_pid = start_xwayland_satellite();

        debug!("Waiting for sessions to end");
        wait_for_sessions_to_end(session_lock_path, &inotify)?;

        debug!("Waiting on unwaited-for child processes");
        reap_remaining_children(satellite_pid)?;

        info!("Litterbox has finished");

        Ok(())
    }
}

fn wait_for_sessions_to_end(session_lock_path: &Path, inotify: &Inotify) -> Result<()> {
    loop {
        match fs::read_to_string(session_lock_path) {
            Ok(content) if content.trim().is_empty() => break,
            Ok(_) => {}

            Err(e) if e.kind() == ErrorKind::NotFound => break,

            Err(e) => {
                log::error!("Failed to read session lock file: {e}");
                break;
            }
        }

        match inotify.read_events() {
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(cause) => return Err(cause.into()),
        }
    }

    Ok(())
}

fn reap_remaining_children(satellite_pid: Option<i32>) -> Result<()> {
    // `lbx-init entrypoint` sends them over here.
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, status)) => {
                debug!("Child process {pid} exited: {status}");
            }

            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                debug!("Child process {pid} was killed with signal {signal}");
            }

            Ok(WaitStatus::StillAlive) => {
                // No more zombies ready to reap. Check if any non-xwayland children remain.
                if has_other_live_children(satellite_pid) {
                    thread::sleep(Duration::from_secs(1));
                } else {
                    debug!("Only xwayland daemon left, quitting");
                    break;
                }
            }

            Ok(status) => {
                warn!("Child signaled with unhandled status: {status:?}");
            }

            Err(nix::errno::Errno::EINTR) => continue,

            Err(nix::errno::Errno::ECHILD) => {
                debug!("Received ECHILD: No remaining unwaited-for child processes");
                break;
            }

            Err(cause) => bail!(cause),
        }
    }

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
}
