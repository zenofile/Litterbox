use anyhow::{Context, Result};
use log::info;
use nix::unistd::Pid;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::{
    agent, env, files, keys::Keys, podman::is_container_running, settings::LitterboxSettings,
};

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
    let log_file_out = files::daemon_log_file(lbx_name)?;
    let log_file_err = log_file_out.try_clone()?;

    let mut cmd = Command::new(env::litterbox_binary_path());
    cmd.args(["daemon", lbx_name]);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::from(log_file_out));
    cmd.stderr(Stdio::from(log_file_err));

    let mut child = cmd.spawn().context("Failed to run Litterbox daemon")?;

    if let Some(pwd) = password
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(pwd.as_bytes())
            .context("Failed to write password to daemon")?;
    }

    Ok(())
}

pub async fn run(lbx_name: &str, password: &str) -> Result<()> {
    let daemon_lock = files::daemon_lock_path(lbx_name)?;

    if daemon_lock.exists() {
        if read_live_pid(&daemon_lock).is_some() {
            info!("Daemon already running for {}", lbx_name);
            return Ok(());
        }

        info!("Stale daemon lock file found, removing");
        std::fs::remove_file(&daemon_lock).context("Failed to remove stale daemon lock file")?;
    }

    let my_pid = std::process::id();
    files::write_file(&daemon_lock, &my_pid.to_string())
        .context("Failed to write daemon lock file")?;

    let settings = LitterboxSettings::load(lbx_name)?;
    let confirmer = agent::resolve_confirmer(
        LitterboxSettings::effective_confirm_command(settings.as_ref()).as_deref(),
    )?;

    let keys = Keys::load()?;
    let agent_keys = keys.decrypt_attached_keys(lbx_name, password);
    agent::start_ssh_agent(lbx_name, &agent_keys, confirmer).await?;

    let session_lock = files::SessionLockFile::for_litterbox(lbx_name)?;

    loop {
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;

        session_lock.cleanup_dead_pids()?;

        if !is_container_running(lbx_name)? {
            info!("Container no longer running, daemon will stop.");
            break;
        }
    }

    if files::remove_file_if_exists(session_lock.path())
        .context("Failed to remove session lock file")?
    {
        info!("Cleaning up session lockfile.");
    }

    std::fs::remove_file(&daemon_lock).context("Failed to remove daemon lock file")?;
    info!("Daemon exiting for {}", lbx_name);
    Ok(())
}

pub fn is_running(lbx_name: &str) -> Result<bool> {
    let daemon_lock = files::daemon_lock_path(lbx_name)?;
    Ok(read_live_pid(&daemon_lock).is_some())
}

fn read_live_pid(lock_path: &Path) -> Option<Pid> {
    std::fs::read_to_string(lock_path)
        .ok()
        .and_then(|pid| pid.trim().parse().map(Pid::from_raw).ok())
        .filter(|&pid| files::is_pid_alive(pid))
}
