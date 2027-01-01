use crate::files;
use crate::sandbox;
use crate::utils::SU_BINARIES;

use anyhow::{Context as _, Result, bail};
use clap::Args;
use log::{debug, info, warn};
use nix::{
    errno::Errno,
    fcntl::{OFlag, open, openat},
    sys::{
        prctl::set_child_subreaper,
        signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, kill, sigaction},
        stat::{Mode, fchmod},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::{Gid, Pid, Uid, fchown, setgid, setuid},
};
use shared::entrypoint::{
    CONTAINER_HOME, CONTAINER_ROOT_HOME, CommonEntrypointOptions, EntrypointArgs, LBX_INIT_PATH,
    WaitBehaviour,
};
use shared::env;
use std::{
    collections::{HashSet, VecDeque},
    ffi::OsStr,
    fs,
    io::ErrorKind,
    os::unix::fs::symlink,
    path::Path,
    process::{Command as ProcessCommand, ExitCode, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const TERMINATE_GRACE_PERIOD: Duration = Duration::from_secs(10);
const REAP_POLL_INTERVAL: Duration = Duration::from_millis(100);

static INTERRUPT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Container entrypoint (for internal use)
#[derive(Args, Debug)]
pub struct Command {
    #[clap(flatten)]
    args: EntrypointArgs,
}

impl Command {
    pub fn run(self) -> Result<ExitCode> {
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

const PRIMARY_SU_BIN_DIR: &str = "/usr/bin";
const EXTRA_SU_BIN_DIRS: &[&str] = &["/usr/local/bin", "/bin", "/usr/sbin", "/sbin"];

fn shadow_su_binary(
    bin_dir: &Path,
    su_bin: &str,
    target: &Path,
    create_if_missing: bool,
) -> Result<()> {
    let link_path = bin_dir.join(su_bin);
    if let Ok(existing_target) = fs::read_link(&link_path)
        && existing_target == target
    {
        return Ok(());
    }

    let target_exists = match fs::symlink_metadata(&link_path) {
        Ok(meta) => {
            if meta.is_dir() {
                bail!("Refusing to replace directory {}", link_path.display());
            }
            true
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create_if_missing {
                return Ok(());
            }
            false
        }
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to inspect {}", link_path.display()));
        }
    };

    let tmp_path = bin_dir.join(format!(".{su_bin}.lbx-tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let replace_result = symlink(target, &tmp_path)
        .with_context(|| format!("Failed to create temporary symlink {}", tmp_path.display()))
        .and_then(|()| {
            fs::rename(&tmp_path, &link_path).map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                anyhow::Error::new(err)
                    .context(format!("Failed to replace {}", link_path.display()))
            })
        });

    if let Err(err) = replace_result {
        // Only tolerate missing/read-only bin dirs when no pre-existing su
        // binary is present. If a real binary exists and cannot be shadowed,
        // fail closed so it is never left exposed silently.
        if !target_exists {
            let io_kind = err
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                .map(std::io::Error::kind);
            if matches!(
                io_kind,
                Some(ErrorKind::NotFound | ErrorKind::ReadOnlyFilesystem)
            ) {
                warn!("Could not install shim at {}: {err:#}", link_path.display());
                return Ok(());
            }
        }
        return Err(err);
    }

    Ok(())
}

fn shadow_su_binaries_in(primary_dir: &Path, extra_dirs: &[&Path], target: &Path) -> Result<()> {
    let mut visited_dirs = HashSet::new();
    if let Ok(canonical) = fs::canonicalize(primary_dir) {
        visited_dirs.insert(canonical);
    }

    for su_bin in SU_BINARIES {
        shadow_su_binary(primary_dir, su_bin, target, true)?;
    }

    for &dir in extra_dirs {
        let Ok(canonical) = fs::canonicalize(dir) else {
            continue;
        };
        if !visited_dirs.insert(canonical) {
            continue;
        }
        for su_bin in SU_BINARIES {
            shadow_su_binary(dir, su_bin, target, false)?;
        }
    }

    Ok(())
}

/// Set ownership (`uid:gid`) on `$XDG_RUNTIME_DIR` and, when present, on its
/// `pulse` subdirectory (`0700`) without following symlinks.
///
/// Podman creates `$XDG_RUNTIME_DIR` and intermediate mount-point directories
/// (such as `$XDG_RUNTIME_DIR/pulse` for `pulse/native`) owned by `root:root`
/// with mode `0755`, which `libpulse` rejects when locating its runtime dir.
fn prepare_runtime_dir(xdg_runtime_dir: &Path, uid: Uid, gid: Gid) -> Result<()> {
    let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let rt_fd = open(xdg_runtime_dir, dir_flags, Mode::empty())
        .with_context(|| format!("Failed to open {}", xdg_runtime_dir.display()))?;
    fchown(&rt_fd, Some(uid), Some(gid)).context("Failed to set owner of $XDG_RUNTIME_DIR")?;

    match openat(&rt_fd, "pulse", dir_flags, Mode::empty()) {
        Ok(pulse_fd) => {
            fchown(&pulse_fd, Some(uid), Some(gid))
                .context("Failed to set owner of $XDG_RUNTIME_DIR/pulse")?;
            fchmod(&pulse_fd, Mode::S_IRWXU)
                .context("Failed to set permissions of $XDG_RUNTIME_DIR/pulse")?;
            Ok(())
        }
        Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP) => Ok(()),
        Err(err) => Err(err).context("Failed to open $XDG_RUNTIME_DIR/pulse"),
    }
}

fn prepare_privileges(uid: Uid, gid: Gid, keep_root: bool) -> Result<()> {
    let xdg_runtime_dir = env::xdg_runtime_dir().context("$XDG_RUNTIME_DIR is not set")?;
    prepare_runtime_dir(&xdg_runtime_dir, uid, gid)?;

    if !keep_root {
        let extra_dirs: Vec<&Path> = EXTRA_SU_BIN_DIRS.iter().map(Path::new).collect();
        shadow_su_binaries_in(
            Path::new(PRIMARY_SU_BIN_DIR),
            &extra_dirs,
            Path::new(LBX_INIT_PATH),
        )?;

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

fn is_fish_shell(shell: &str) -> bool {
    Path::new(shell)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "fish")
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
        // Pass the command and arguments as positional parameters so spaces,
        // quotes, and shell metacharacters are preserved verbatim.
        cmd.arg("-c");
        if is_fish_shell(shell) {
            cmd.arg("exec $argv");
            cmd.arg("--");
        } else {
            cmd.arg(r#"exec "$@""#);
            cmd.arg("_");
        }
        cmd.arg(command);
        cmd.args(&opts.args);
    }

    cmd
}

extern "C" fn handle_interrupt_signal(_signal: i32) {
    INTERRUPT_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn install_interrupt_handlers() -> Result<()> {
    INTERRUPT_COUNT.store(0, Ordering::Relaxed);
    let action = SigAction::new(
        SigHandler::Handler(handle_interrupt_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );

    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        // SAFETY: handler only increments an AtomicUsize.
        unsafe { sigaction(signal, &action) }
            .with_context(|| format!("Failed to install handler for {signal}"))?;
    }

    Ok(())
}

fn interrupt_count() -> usize {
    INTERRUPT_COUNT.load(Ordering::Relaxed)
}

fn reap_children(
    shell_pid: Pid,
    program: &OsStr,
    wait_behaviour: WaitBehaviour,
) -> Result<ExitCode> {
    reap_children_with(
        shell_pid,
        program,
        wait_behaviour,
        |flags| waitpid(None, Some(flags)),
        install_interrupt_handlers,
        || interrupt_count() > 0,
        || terminate_background_processes(TERMINATE_GRACE_PERIOD, || interrupt_count() >= 2),
    )
    .map(ExitCode::from)
}

fn reap_children_with<FWait, FInstall, FInterrupted, FTerminate>(
    shell_pid: Pid,
    program: &OsStr,
    wait_behaviour: WaitBehaviour,
    mut wait_for_child: FWait,
    mut install_interrupt_handler: FInstall,
    mut is_interrupted: FInterrupted,
    mut terminate_children: FTerminate,
) -> Result<u8>
where
    FWait: FnMut(WaitPidFlag) -> nix::Result<WaitStatus>,
    FInstall: FnMut() -> Result<()>,
    FInterrupted: FnMut() -> bool,
    FTerminate: FnMut() -> Result<()>,
{
    let mut waitpid_flags = WaitPidFlag::empty();
    let mut waiting_in_foreground = false;
    let mut exit_code: u8 = 0;

    loop {
        if waiting_in_foreground && is_interrupted() {
            info!("Interrupt received; terminating background processes...");
            terminate_children()?;
            if exit_code == 0 {
                exit_code = 130;
            }
            break;
        }

        match wait_for_child(waitpid_flags) {
            Ok(WaitStatus::Exited(pid, status)) => {
                if pid == shell_pid {
                    debug!("Login shell {program:?} (PID: {pid}) exited with status {status}");
                    exit_code = (status & 0xff) as u8;

                    // Activate the `WaitStatus::StillAlive` arm.
                    waitpid_flags |= WaitPidFlag::WNOHANG;
                } else {
                    debug!("Child process {pid} exited with status {status}");
                }
            }

            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                if pid == shell_pid {
                    warn!("Login shell {program:?} (PID: {pid}) was killed with signal {signal}");
                    exit_code = ((128 + signal as i32) & 0xff) as u8;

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
                        install_interrupt_handler()?;
                        waiting_in_foreground = true;
                        info!("Press CTRL+C to terminate background processes and exit.");
                    }

                    WaitBehaviour::Background => {
                        // Exit just this process to pass its descendants to
                        // the next child subreaper, `lbx-init wait` (the entrypoint).
                        info!("Continuing background processes in the background.");
                        break;
                    }

                    WaitBehaviour::Kill => {
                        terminate_children()?;
                        break;
                    }
                }
            }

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

    Ok(exit_code)
}

fn read_direct_child_pids(pid: i32) -> Vec<i32> {
    let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };

    tasks
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path().join("children")).ok())
        .flat_map(|content| {
            content
                .split_whitespace()
                .filter_map(|s| s.parse::<i32>().ok())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn collect_descendant_pids(root_pid: i32) -> Vec<i32> {
    let mut descendants = Vec::new();
    let mut visited = HashSet::from([root_pid]);
    let mut queue = VecDeque::from([root_pid]);

    while let Some(pid) = queue.pop_front() {
        for child_pid in read_direct_child_pids(pid) {
            if visited.insert(child_pid) {
                descendants.push(child_pid);
                queue.push_back(child_pid);
            }
        }
    }

    descendants
}

fn signal_pids(pids: &[i32], signal: Signal) -> Result<()> {
    for &pid in pids {
        match kill(Pid::from_raw(pid), signal) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(cause) => {
                bail!("Failed to send {signal} to child process {pid}: {cause}");
            }
        }
    }

    Ok(())
}

/// Reap all exited children without blocking. Returns `Ok(true)` when no
/// child processes remain (`ECHILD`).
fn reap_available_children() -> Result<bool> {
    loop {
        match waitpid(None, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, exit_code)) => {
                debug!("Child process {pid} exited with status {exit_code}");
            }
            Ok(WaitStatus::Signaled(pid, signal, _)) => {
                debug!("Child process {pid} was killed with signal {signal}");
            }
            Ok(WaitStatus::StillAlive) => return Ok(false),
            Ok(status) => {
                warn!("Child signaled with unhandled status: {status:?}");
            }
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => return Ok(true),
            Err(cause) => bail!(cause),
        }
    }
}

fn terminate_background_processes(
    grace_period: Duration,
    mut force_kill_requested: impl FnMut() -> bool,
) -> Result<()> {
    if reap_available_children()? {
        return Ok(());
    }

    // Signal only descendants of this entrypoint session so other concurrent
    // sessions or backgrounded tasks in the same container are left untouched.
    let self_pid = std::process::id() as i32;
    let descendants = collect_descendant_pids(self_pid);
    signal_pids(&descendants, Signal::SIGTERM)?;

    let deadline = Instant::now() + grace_period;
    loop {
        if reap_available_children()? {
            debug!("All background processes exited after SIGTERM");
            return Ok(());
        }

        if force_kill_requested() {
            warn!("Second interrupt received; sending SIGKILL to remaining background processes");
            break;
        }

        if Instant::now() >= deadline {
            warn!(
                "SIGTERM failed to kill background processes in {} seconds, resorting to SIGKILL",
                grace_period.as_secs()
            );
            break;
        }

        std::thread::sleep(REAP_POLL_INTERVAL);
    }

    let kill_deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let remaining = collect_descendant_pids(self_pid);
        signal_pids(&remaining, Signal::SIGKILL)?;

        if reap_available_children()? {
            debug!("All background processes exited after SIGKILL");
            return Ok(());
        }

        if Instant::now() >= kill_deadline {
            warn!("Some background processes survived SIGKILL; exiting anyway");
            break;
        }

        std::thread::sleep(REAP_POLL_INTERVAL);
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
            args: vec![OsString::from("hello world"), OsString::from("$HOME")],
        };
        let cmd = build_shell_command("/bin/zsh", &exec_opts, Some(CONTAINER_HOME));
        assert_eq!(cmd.get_program(), OsStr::new("/bin/zsh"));
        assert_eq!(
            cmd.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("-l"),
                OsStr::new("-c"),
                OsStr::new(r#"exec "$@""#),
                OsStr::new("_"),
                OsStr::new("echo"),
                OsStr::new("hello world"),
                OsStr::new("$HOME"),
            ]
        );
        let envs: Vec<_> = cmd.get_envs().collect();
        assert!(envs.contains(&(OsStr::new("RUST_LOG"), None)));
        assert!(envs.contains(&(OsStr::new("HOME"), Some(OsStr::new(CONTAINER_ROOT_HOME)))));

        let fish_cmd = build_shell_command("/usr/bin/fish", &exec_opts, Some(CONTAINER_HOME));
        assert_eq!(
            fish_cmd.get_args().collect::<Vec<_>>(),
            vec![
                OsStr::new("-l"),
                OsStr::new("-c"),
                OsStr::new("exec $argv"),
                OsStr::new("--"),
                OsStr::new("echo"),
                OsStr::new("hello world"),
                OsStr::new("$HOME"),
            ]
        );
    }

    #[test]
    fn build_shell_command_preserves_spaces_quotes_and_metacharacters() {
        let opts = CommonEntrypointOptions {
            root: false,
            wait: WaitBehaviour::Foreground,
            command: Some(OsString::from("printf")),
            args: vec![
                OsString::from("%s|"),
                OsString::from("a b"),
                OsString::from("$HOME"),
                OsString::from("it's"),
                OsString::from(r"back\slash\"),
                OsString::from("semi;colon"),
            ],
        };

        for shell in ["/bin/sh", "fish"] {
            let mut cmd = build_shell_command(shell, &opts, Some(CONTAINER_HOME));
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let output = match cmd.output() {
                Ok(output) => output,
                Err(err) if err.kind() == ErrorKind::NotFound && shell == "fish" => continue,
                Err(err) => panic!("failed to run {shell}: {err}"),
            };
            assert!(
                output.status.success(),
                "{shell} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                r"a b|$HOME|it's|back\slash\|semi;colon|",
                "unexpected output for shell {shell}"
            );
        }
    }

    #[test]
    fn reap_children_preserves_nonzero_exit_code_and_signal_status() {
        let shell_pid = Pid::from_raw(100);

        let mut exited_events =
            VecDeque::from([Ok(WaitStatus::Exited(shell_pid, 42)), Err(Errno::ECHILD)]);
        let code = reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Foreground,
            |_| exited_events.pop_front().unwrap(),
            || Ok(()),
            || false,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(code, 42);

        let mut signaled_events = VecDeque::from([
            Ok(WaitStatus::Signaled(shell_pid, Signal::SIGKILL, false)),
            Err(Errno::ECHILD),
        ]);
        let code = reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Foreground,
            |_| signaled_events.pop_front().unwrap(),
            || Ok(()),
            || false,
            || Ok(()),
        )
        .unwrap();
        assert_eq!(code, 128 + Signal::SIGKILL as u8);
    }

    #[test]
    fn shadow_su_binary_creates_and_replaces_existing_binaries() {
        let dir = std::env::temp_dir().join(format!("lbx-init-shadow-su-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let primary = dir.join("usr/bin");
        let extra = dir.join("usr/local/bin");
        let merged_bin = dir.join("bin");
        fs::create_dir_all(&primary).unwrap();
        fs::create_dir_all(&extra).unwrap();
        symlink(&primary, &merged_bin).unwrap();
        let target = Path::new(LBX_INIT_PATH);

        // Pre-existing regular binaries in both primary and extra dirs are replaced.
        fs::write(primary.join("sudo"), b"real sudo").unwrap();
        fs::write(extra.join("doas"), b"real doas").unwrap();

        shadow_su_binaries_in(&primary, &[extra.as_path(), merged_bin.as_path()], target).unwrap();

        // Primary dir gets shims for all SU_BINARIES (creating missing ones too).
        for su_bin in SU_BINARIES {
            assert_eq!(fs::read_link(primary.join(su_bin)).unwrap(), target);
        }
        // Extra dir replaces pre-existing `doas` without creating missing shims.
        assert_eq!(fs::read_link(extra.join("doas")).unwrap(), target);
        assert!(!extra.join("sudo").exists());
        assert!(!extra.join("run0").exists());

        // Idempotent re-run succeeds.
        shadow_su_binaries_in(&primary, &[extra.as_path()], target).unwrap();

        // Missing primary directory when no binary exists warns and succeeds.
        shadow_su_binary(&dir.join("missing-dir"), "sudo", target, true).unwrap();

        // Pre-existing directory is refused safely.
        let bad_dir = dir.join("bad");
        fs::create_dir_all(bad_dir.join("run0")).unwrap();
        assert!(shadow_su_binary(&bad_dir, "run0", target, true).is_err());

        // Existing binary in an unwritable directory fails closed (when non-root).
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.join("ro");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::write(ro_dir.join("sudo"), b"real sudo").unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            assert!(
                shadow_su_binary(&ro_dir, "sudo", target, true).is_err(),
                "existing su binary in unwritable dir must fail closed"
            );
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn foreground_wait_terminates_background_processes_on_interrupt() {
        let shell_pid = Pid::from_raw(100);
        let mut events = std::collections::VecDeque::from([
            Ok(WaitStatus::Exited(shell_pid, 0)),
            Ok(WaitStatus::StillAlive),
            Err(nix::errno::Errno::EINTR),
            Err(nix::errno::Errno::ECHILD),
        ]);
        let mut handler_installed = false;
        let interrupted = std::cell::Cell::new(false);
        let mut terminated = false;

        let code = reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Foreground,
            |_flags| {
                let next = events.pop_front().unwrap();
                if matches!(next, Err(nix::errno::Errno::EINTR)) {
                    interrupted.set(true);
                }
                next
            },
            || {
                handler_installed = true;
                Ok(())
            },
            || interrupted.get(),
            || {
                terminated = true;
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(code, 130);

        assert!(
            handler_installed,
            "foreground wait must install an interrupt handler once the shell exits"
        );
        assert!(
            terminated,
            "foreground wait must terminate background processes when interrupted"
        );
    }

    #[test]
    fn foreground_wait_exits_without_terminating_when_children_finish_normally() {
        let shell_pid = Pid::from_raw(100);
        let child_pid = Pid::from_raw(101);
        let mut events = VecDeque::from([
            Ok(WaitStatus::Exited(shell_pid, 0)),
            Ok(WaitStatus::StillAlive),
            Ok(WaitStatus::Exited(child_pid, 0)),
            Err(Errno::ECHILD),
        ]);
        let mut handler_installed = false;
        let mut terminated = false;

        reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Foreground,
            |_| events.pop_front().unwrap(),
            || {
                handler_installed = true;
                Ok(())
            },
            || false,
            || {
                terminated = true;
                Ok(())
            },
        )
        .unwrap();

        assert!(handler_installed);
        assert!(!terminated);
    }

    #[test]
    fn background_and_kill_wait_behaviours_handle_remaining_children() {
        let shell_pid = Pid::from_raw(100);

        // Background leaves processes running without installing interrupt handlers.
        let mut bg_events = VecDeque::from([
            Ok(WaitStatus::Exited(shell_pid, 0)),
            Ok(WaitStatus::StillAlive),
        ]);
        let mut bg_handler = false;
        let mut bg_terminated = false;
        reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Background,
            |_| bg_events.pop_front().unwrap(),
            || {
                bg_handler = true;
                Ok(())
            },
            || false,
            || {
                bg_terminated = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(!bg_handler);
        assert!(!bg_terminated);

        // Kill terminates immediately without installing interrupt handlers.
        let mut kill_events = VecDeque::from([
            Ok(WaitStatus::Exited(shell_pid, 0)),
            Ok(WaitStatus::StillAlive),
        ]);
        let mut kill_handler = false;
        let mut kill_terminated = false;
        reap_children_with(
            shell_pid,
            OsStr::new("/bin/bash"),
            WaitBehaviour::Kill,
            |_| kill_events.pop_front().unwrap(),
            || {
                kill_handler = true;
                Ok(())
            },
            || false,
            || {
                kill_terminated = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(!kill_handler);
        assert!(kill_terminated);
    }

    #[test]
    fn collect_descendant_pids_finds_nested_children_and_signal_pids_stops_them() {
        let mut parent = ProcessCommand::new("sh")
            .args(["-c", "sleep 30 & wait"])
            .spawn()
            .expect("sh should spawn");
        let parent_pid = parent.id() as i32;

        // Wait briefly for `sh` to fork `sleep`.
        let deadline = Instant::now() + Duration::from_secs(2);
        let descendants = loop {
            let pids = collect_descendant_pids(parent_pid);
            if !pids.is_empty() || Instant::now() >= deadline {
                break pids;
            }
            std::thread::sleep(Duration::from_millis(20));
        };

        assert!(
            !descendants.is_empty(),
            "expected at least one descendant of sh (PID {parent_pid})"
        );
        assert!(!descendants.contains(&parent_pid));

        let mut all_to_stop = vec![parent_pid];
        all_to_stop.extend_from_slice(&descendants);
        signal_pids(&all_to_stop, Signal::SIGTERM).unwrap();

        let status = parent.wait().expect("parent should exit after SIGTERM");
        assert!(!status.success());
    }

    #[test]
    fn prepare_runtime_dir_updates_pulse_dir_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "lbx-init-runtime-subdir-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let rt_dir = dir.join("rt");
        fs::create_dir_all(&rt_dir).unwrap();

        let uid = nix::unistd::getuid();
        let gid = nix::unistd::getgid();

        // Missing `pulse` directory is a no-op.
        prepare_runtime_dir(&rt_dir, uid, gid).unwrap();

        // Regular file at `pulse` is skipped.
        let pulse_path = rt_dir.join("pulse");
        fs::write(&pulse_path, b"x").unwrap();
        prepare_runtime_dir(&rt_dir, uid, gid).unwrap();
        fs::remove_file(&pulse_path).unwrap();

        // Symlink at `pulse` is never followed.
        let outside = dir.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&outside, &pulse_path).unwrap();
        prepare_runtime_dir(&rt_dir, uid, gid).unwrap();
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_file(&pulse_path).unwrap();

        // Real `pulse` directory gets 0700 permissions.
        fs::create_dir(&pulse_path).unwrap();
        fs::set_permissions(&pulse_path, fs::Permissions::from_mode(0o755)).unwrap();
        prepare_runtime_dir(&rt_dir, uid, gid).unwrap();
        assert_eq!(
            fs::metadata(&pulse_path).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Symlinked $XDG_RUNTIME_DIR itself is rejected.
        let rt_link = dir.join("rt-link");
        symlink(&rt_dir, &rt_link).unwrap();
        assert!(prepare_runtime_dir(&rt_link, uid, gid).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
