use crate::files;
use crate::sandbox;
use crate::utils::SU_BINARIES;

use anyhow::{Context as _, Result, bail};
use clap::Args;
use log::{debug, info, warn};
use nix::{
    sys::{
        prctl::set_child_subreaper,
        signal::{Signal, kill},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{Gid, Pid, Uid, chown, setgid, setuid},
};
use shared::entrypoint::{
    CONTAINER_HOME, CONTAINER_ROOT_HOME, CommonEntrypointOptions, EntrypointArgs, LBX_INIT_PATH,
    WaitBehaviour,
};
use shared::env;
use std::{
    ffi::OsStr,
    os::unix::fs::symlink,
    process::{Command as ProcessCommand, Stdio},
    sync::mpsc::RecvTimeoutError,
    time::Duration,
};

/// Container entrypoint (for internal use)
#[derive(Args, Debug)]
pub struct Command {
    #[clap(flatten)]
    args: EntrypointArgs,
}

impl Command {
    pub fn run(self) -> Result<()> {
        let uid = Uid::from_raw(self.args.uid);
        let gid = Gid::from_raw(self.args.gid);

        prepare_privileges(uid, gid, self.args.opts.root)?;

        if env::unconfine_landlock() {
            warn!("Landlock confinement is disabled; internal files are not protected!");
        } else {
            sandbox::apply_landlock(&self.args.allow)?;
        }

        if !self.args.opts.root {
            files::setup_home()?;
        }

        let shell = env::shell()?;
        let current_home = std::env::var("HOME").ok();
        let mut cmd = build_shell_command(&shell, &self.args.opts, current_home.as_deref());

        // Set subreaper before spawning so fast-exiting commands cannot orphan
        // background children before we are ready to reap them.
        set_child_subreaper(true).context("failed to make process child subreaper")?;

        let shell_child = cmd.spawn().context("Failed to launch shell")?;
        let shell_pid = Pid::from_raw(shell_child.id() as i32);

        reap_children(shell_pid, cmd.get_program(), self.args.opts.wait)
    }
}

fn prepare_privileges(uid: Uid, gid: Gid, keep_root: bool) -> Result<()> {
    let xdg_runtime_dir = env::xdg_runtime_dir().context("$XDG_RUNTIME_DIR is not set")?;
    chown(&xdg_runtime_dir, Some(uid), Some(gid))
        .context("Failed to set owner of $XDG_RUNTIME_DIR")?;

    if !keep_root {
        for su_bin in SU_BINARIES {
            let _ = symlink(LBX_INIT_PATH, format!("/usr/bin/{su_bin}"));
        }

        setgid(gid)?;
        setuid(uid)?;
        debug!("Dropped from root to {uid}:{gid}");
    } else {
        debug!("Will keep root privileges!");
    }

    Ok(())
}

fn should_override_root_home(keep_root: bool, current_home: Option<&str>) -> bool {
    keep_root && matches!(current_home, None | Some(CONTAINER_HOME))
}

fn build_shell_command(
    shell: &str,
    opts: &CommonEntrypointOptions,
    current_home: Option<&str>,
) -> ProcessCommand {
    let mut cmd = ProcessCommand::new(shell);
    cmd.stderr(Stdio::inherit());
    cmd.stdout(Stdio::inherit());
    cmd.stdin(Stdio::inherit());
    // $RUST_LOG can be passed from `litterbox build` for development and
    // debugging purposes. We don't want child processes to inherit it.
    cmd.env_remove("RUST_LOG");

    if should_override_root_home(opts.root, current_home) {
        cmd.env("HOME", CONTAINER_ROOT_HOME);
    }

    // Have the shell assume it's a login shell.
    cmd.arg("-l");

    if let Some(command) = &opts.command {
        // We can't use Command::args for "command" because shells generally
        // expect a single argument for the "-c" option.
        let mut exec_args = command.clone();
        for arg in &opts.args {
            exec_args.push(" ");
            exec_args.push(arg);
        }

        // Have the shell execute just `exec_args` and then exit.
        cmd.arg("-c");
        cmd.arg(exec_args);
    }

    cmd
}

fn reap_children(shell_pid: Pid, program: &OsStr, wait_behaviour: WaitBehaviour) -> Result<()> {
    let mut waitpid_flags = WaitPidFlag::empty();

    loop {
        match waitpid(None, Some(waitpid_flags)) {
            Ok(WaitStatus::Exited(pid, exit_code)) => {
                if pid == shell_pid {
                    debug!("Login shell {program:?} (PID: {pid}) exited with status {exit_code}");

                    if exit_code != 0 {
                        bail!("Failed to execute {program:?} (exit status {exit_code})");
                    }

                    // Activate the `WaitStatus::StillAlive` arm.
                    waitpid_flags |= WaitPidFlag::WNOHANG;
                } else {
                    debug!("Child process {pid} exited with status {exit_code}");
                }
            }

            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                if pid == shell_pid {
                    warn!("Login shell {program:?} (PID: {pid}) was killed with signal {signal}");

                    // Activate the `WaitStatus::StillAlive` arm.
                    waitpid_flags |= WaitPidFlag::WNOHANG;
                } else {
                    debug!("Child process {pid} was killed with signal {signal}");
                }
            }

            Ok(WaitStatus::StillAlive) => {
                // Disable this arm.
                waitpid_flags -= WaitPidFlag::WNOHANG;

                debug!("Wait behavior has been set to \"{wait_behaviour}\"");

                match wait_behaviour {
                    WaitBehaviour::Foreground => {
                        // The default SIGINT behavior is to terminate the
                        // process.
                        info!("Press CTRL+C to exit.");
                    }

                    WaitBehaviour::Background => {
                        // Exit just this process to pass its descendants to
                        // the next child subreaper, `lbx-init wait` (the entrypoint).
                        info!("Continuing background processes in the background.");
                        break;
                    }

                    WaitBehaviour::Kill => {
                        terminate_background_processes()?;
                        break;
                    }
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

fn terminate_background_processes() -> Result<()> {
    // Explicitly kill the process and its children. Pid of 0 wouldn't work
    // because orphaned processes have different group IDs.
    kill(Pid::from_raw(-1), Signal::SIGTERM).context("Kill child processes")?;

    let (tx, rx) = std::sync::mpsc::sync_channel(1);

    std::thread::spawn(move || {
        loop {
            match waitpid(None, None) {
                Ok(_) | Err(nix::errno::Errno::EINTR) => {}
                Err(nix::errno::Errno::ECHILD) => {
                    debug!("All orphaned processes exited within 10 seconds");
                    break;
                }
                Err(cause) => {
                    warn!("waitpid failed while terminating background processes: {cause}");
                    break;
                }
            }
        }

        let _ = tx.try_send(());
    });

    if let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(10)) {
        warn!("SIGTERM failed to kill background processes in 10 seconds, resorting to SIGKILL");

        kill(Pid::from_raw(-1), Signal::SIGKILL).context("Kill child processes")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn root_home_override_respects_custom_home() {
        assert!(!should_override_root_home(false, Some(CONTAINER_HOME)));
        assert!(!should_override_root_home(false, None));
        assert!(should_override_root_home(true, None));
        assert!(should_override_root_home(true, Some(CONTAINER_HOME)));
        assert!(!should_override_root_home(true, Some("/custom/home")));
    }

    #[test]
    fn build_shell_command_interactive_vs_exec() {
        let interactive_opts = CommonEntrypointOptions {
            root: false,
            wait: WaitBehaviour::Foreground,
            command: None,
            args: Vec::new(),
        };
        let cmd = build_shell_command("/bin/bash", &interactive_opts, Some(CONTAINER_HOME));
        assert_eq!(cmd.get_program(), OsStr::new("/bin/bash"));
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), vec![OsStr::new("-l")]);

        let exec_opts = CommonEntrypointOptions {
            root: true,
            wait: WaitBehaviour::Background,
            command: Some(OsString::from("echo")),
            args: vec![OsString::from("hello"), OsString::from("world")],
        };
        let cmd = build_shell_command("/bin/zsh", &exec_opts, Some(CONTAINER_HOME));
        assert_eq!(cmd.get_program(), OsStr::new("/bin/zsh"));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("-l"),
                OsStr::new("-c"),
                OsStr::new("echo hello world")
            ]
        );
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new("RUST_LOG"), None)));
        assert!(envs.contains(&(OsStr::new("HOME"), Some(OsStr::new(CONTAINER_ROOT_HOME)))));
    }
}
