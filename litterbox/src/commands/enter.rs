use crate::{
    daemon, env,
    files::{self, SessionLockFile},
    mounts,
    podman::{self, Container, ExecOptions},
    settings::LitterboxSettings,
    utils::{self, podman_name},
    wayland,
};
use anyhow::{Result, anyhow, bail, ensure};
use clap::Args;
use log::{debug, info, warn};
use nix::unistd::Pid;
use shared::entrypoint::{CONTAINER_ROOT_HOME, CommonEntrypointOptions};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

const STOPPING_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const STOPPING_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Enter an existing Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox to enter
    name: String,

    /// Make STDIN available to the contained process. Defaults to "true" if
    /// COMMAND is not supplied
    #[arg(long, short, action = clap::ArgAction::Set)]
    interactive: Option<bool>,

    /// Allocate a pseudo-TTY. Defaults to "true" if COMMAND is not supplied
    #[arg(long, short, action = clap::ArgAction::Set)]
    tty: Option<bool>,

    /// Working directory inside the container
    #[arg(long, short)]
    workdir: Option<PathBuf>,

    /// Mount a host directory into the Litterbox at ~/shared/NAME, defaulting
    /// to the current directory. May be repeated. Requires root privileges on
    /// the host.
    #[arg(
        long,
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = ".",
        action = clap::ArgAction::Append
    )]
    mount: Vec<PathBuf>,

    /// Forward a preset group of environment variables from the host
    #[arg(long = "env-preset", value_enum, action = clap::ArgAction::Append, value_delimiter = ',')]
    env_preset: Vec<env::EnvPreset>,

    /// Set an environment variable in the container (KEY=VALUE) or forward it from the host (KEY)
    #[arg(short = 'e', long = "env", value_name = "ENV", action = clap::ArgAction::Append)]
    env: Vec<String>,

    /// Additional flags to pass directly to podman exec
    #[arg(
        long = "additional-flags",
        value_name = "FLAGS",
        allow_hyphen_values = true,
        action = clap::ArgAction::Append
    )]
    additional_flags: Vec<String>,

    #[clap(flatten)]
    opts: CommonEntrypointOptions,
}

/// Removes the current session PID from the session lockfile on drop so early
/// errors still clean up cleanly.
struct SessionGuard<'a> {
    lock: &'a SessionLockFile,
    pid: Pid,
}

impl<'a> SessionGuard<'a> {
    fn register(lock: &'a SessionLockFile, pid: Pid) -> Result<Self> {
        lock.add_pid(pid)?;
        Ok(Self { lock, pid })
    }

    fn finish(self) -> Result<()> {
        let lock = self.lock;
        let pid = self.pid;
        std::mem::forget(self);
        lock.remove_pid(pid)
    }
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if let Err(cause) = self.lock.remove_pid(self.pid) {
            warn!("Failed to remove session PID from lockfile: {cause:#}");
        }
    }
}

impl Command {
    pub fn run(self) -> Result<ExitCode> {
        let requested_mounts = mounts::resolve(&self.mount)?;

        // Serialise container reconciliation, session registration, daemon
        // startup, and mount changes across concurrent `enter` invocations.
        let mount_lock = mounts::lock(&self.name)?;
        let container = ensure_container(&self.name)?;
        let container = reconcile_container(&self.name, container, &requested_mounts)?;

        let shared_configured = container.labels.is_shared_configured();
        let supports_dynamic_mounts = container.labels.is_shared_ready();
        ensure!(
            requested_mounts.is_empty() || supports_dynamic_mounts,
            "Internal error: dynamic mount support was not enabled for '{}'",
            self.name
        );

        let container_id = container.id;
        let session_lock = SessionLockFile::for_litterbox(&self.name)?;
        let my_pid = Pid::this();

        session_lock.cleanup_dead_pids()?;

        // Register our session PID before inspecting container running state.
        // If `lbx-init wait` is shutting down, it holds a shared flock on the
        // session lockfile until PID 1 exits, so taking the exclusive lock here
        // waits for shutdown to finish before we decide whether to start it.
        let session_guard = SessionGuard::register(&session_lock, my_pid)?;
        let container_running = wait_for_stable_container_running(&self.name)?;
        let other_sessions = session_lock
            .read_pids()?
            .into_iter()
            .any(|pid| pid != my_pid);

        // A stopped container gets a clean mount set. While the container is
        // running, mounts are shared by all of its sessions and are kept.
        if !container_running && !other_sessions {
            mounts::cleanup_stale(&self.name)?;
        }

        if !daemon::is_running(&self.name)? {
            if container_running {
                warn!("Daemon was not running but container was. Restarting daemon...");
            }

            daemon::start(&self.name)?;
        }

        if !container_running {
            info!("Container is not running yet; starting now...");
            podman::start_container(&container_id)?;
        } else {
            debug!("Container {container_id:?} is already running; just attaching...")
        }

        // Mount the projects after the container has started so that the
        // mounts propagate into its mount namespace. Landlock rules are added
        // by the entrypoint below, once the paths are visible in the
        // container.
        let mut allow_paths = if supports_dynamic_mounts {
            mounts::apply(&self.name, &requested_mounts)?
        } else {
            Vec::new()
        };

        if shared_configured {
            allow_paths.insert(0, PathBuf::from(mounts::CONTAINER_SHARED_DIR));
        }

        drop(mount_lock);

        let workdir = resolve_workdir(
            self.workdir,
            requested_mounts
                .first()
                .map(|mount| mount.container_path.clone()),
            self.opts.root,
        );

        let env_vars = resolve_enter_env_vars(&self.env_preset, &self.env, self.opts.root);
        let additional_flags = parse_additional_flags(&self.additional_flags)?;

        let exit_code = utils::block_on(podman::exec_entrypoint(
            &container_id,
            ExecOptions {
                interactive: self.interactive,
                tty: self.tty,
                workdir,
                allow_paths,
                env_vars,
                additional_flags,
                opts: self.opts,
            },
        ))?;

        session_guard.finish()?;

        Ok(exit_code)
    }
}

/// Inspect the container's state after session registration, waiting briefly if
/// Podman is still transitioning out of `stopping` or if the container's PID 1
/// has already exited (or become a zombie) while `conmon` updates Podman's state.
fn wait_for_stable_container_running(lbx_name: &str) -> Result<bool> {
    wait_for_stable_container_running_with(
        || podman::get_container(lbx_name),
        is_pid_running_non_zombie,
        STOPPING_WAIT_TIMEOUT,
        STOPPING_POLL_INTERVAL,
    )
}

fn is_proc_stat_running(stat_content: &str) -> bool {
    let Some((_, rest)) = stat_content.rsplit_once(')') else {
        return false;
    };
    let Some(state) = rest.trim_start().chars().next() else {
        return false;
    };
    !matches!(state, 'Z' | 'X' | 'x')
}

fn is_pid_running_non_zombie(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => is_proc_stat_running(&stat),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        // Fall back to `kill(pid, 0)` if `/proc` cannot be read.
        Err(_) => crate::files::is_pid_alive(Pid::from_raw(pid)),
    }
}

fn wait_for_stable_container_running_with<FGet, FAlive>(
    mut get_container: FGet,
    mut is_init_alive: FAlive,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<bool>
where
    FGet: FnMut() -> Result<Option<Container>>,
    FAlive: FnMut(i32) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let Some(container) = get_container()? else {
            return Ok(false);
        };
        match container.state {
            podman::ContainerState::Stopping if Instant::now() < deadline => {
                std::thread::sleep(poll_interval);
            }
            podman::ContainerState::Running => {
                if let Some(pid) = container.pid
                    && pid > 0
                    && !is_init_alive(pid)
                    && Instant::now() < deadline
                {
                    debug!(
                        "Container '{}' still reports Running but init PID {pid} has exited; \
                         waiting for Podman state transition",
                        container.labels.name
                    );
                    std::thread::sleep(poll_interval);
                    continue;
                }
                return Ok(true);
            }
            _ => return Ok(false),
        }
    }
}

/// Find the container for `lbx_name`, recreating it from its existing image and
/// saved settings if a previous re-creation left it missing.
fn ensure_container(lbx_name: &str) -> Result<Container> {
    if let Some(container) = podman::get_container(lbx_name)? {
        return Ok(container);
    }

    let image = podman::get_image(lbx_name)?.ok_or_else(|| {
        anyhow!("No container found for '{lbx_name}'. Run `litterbox build {lbx_name}` first.")
    })?;
    let image_name = image.primary_name()?.to_owned();
    let settings = LitterboxSettings::load(lbx_name)?.ok_or_else(|| {
        anyhow!(
            "No container found for '{lbx_name}' and no settings file to recreate it from. \
             Run `litterbox build {lbx_name}` first."
        )
    })?;

    info!("No container found for '{lbx_name}'; recreating it from the existing image...");
    podman::create_container(lbx_name, &podman_name(lbx_name), &image_name, &settings)?;

    podman::get_container(lbx_name)?
        .ok_or_else(|| anyhow!("Failed to recreate container for '{lbx_name}'"))
}

struct ReconcileChecks {
    needs_shared_setup: bool,
    lbx_init_matches: bool,
    wayland_action: wayland::Action,
    wayland_env_error: Option<String>,
    pulse_socket_matches: bool,
}

/// Returns `true` when Wayland socket reconciliation applies to `container`.
///
/// Saved settings are authoritative when present; if the settings file is
/// missing, only containers that already carry a `work.litterbox.wayland_socket`
/// label are checked.
fn should_check_wayland(settings: Option<&LitterboxSettings>, container: &Container) -> bool {
    match settings {
        Some(settings) => settings.expose_wayland,
        None => container.labels.wayland_socket.is_some(),
    }
}

/// Ensure host mount propagation and recreate a stopped container if its saved
/// settings, `lbx-init` binary path, Wayland socket, or dynamic mount support
/// need to be updated.
fn reconcile_container(
    lbx_name: &str,
    container: Container,
    requested_mounts: &[mounts::ResolvedMount],
) -> Result<Container> {
    let shared_setup = if requested_mounts.is_empty() {
        None
    } else {
        let shared = mounts::shared_dir(lbx_name)?;
        (!container.labels.is_shared_ready() || !mounts::propagation_ready(&shared)?)
            .then_some(shared)
    };

    if shared_setup.is_some() {
        ensure!(
            !container.is_running(),
            "This Litterbox does not currently have working dynamic mount support. Exit all \
             of its sessions and run `litterbox enter {lbx_name} --mount` again to recreate it."
        );
    }

    // Container configuration (network mode, capabilities, etc.) is baked into
    // the podman container at creation time. Reload the settings on every enter
    // so that edits to the RON file take effect without having to run
    // `litterbox build` again.
    let settings = LitterboxSettings::load(lbx_name)?;
    let lbx_init_matches =
        podman::lbx_init_mount_matches(&container, &env::lbx_init_binary_path())?;

    let (wayland_action, wayland_env_error) =
        if !should_check_wayland(settings.as_ref(), &container) {
            (wayland::Action::Nothing, None)
        } else {
            let (current_wayland, env_err) = match wayland::WaylandSocket::from_env() {
                Ok(socket) => (socket.map(|s| s.host_path), None),
                Err(err) => {
                    let message = format!("{err:#}");
                    warn!("Ignoring invalid WAYLAND_DISPLAY in current session: {message}");
                    (None, Some(message))
                }
            };
            let action = wayland::decide(
                container.labels.wayland_socket_path(),
                current_wayland.as_deref(),
                container.is_running(),
                files::is_unix_socket,
            );
            (action, env_err)
        };

    let pulse_socket_matches = if settings.as_ref().is_some_and(|s| s.expose_pipewire) {
        let current_pulse = podman::resolve_pulse_socket();
        container
            .labels
            .matches_pulse_socket(current_pulse.as_deref())
    } else {
        true
    };

    reconcile_container_with(
        lbx_name,
        container,
        settings.as_ref(),
        ReconcileChecks {
            needs_shared_setup: shared_setup.is_some(),
            lbx_init_matches,
            wayland_action,
            wayland_env_error,
            pulse_socket_matches,
        },
        |current, settings| {
            // Defer `sudo mount --make-rshared` until we know recreation will
            // proceed so missing sockets or settings fail fast without prompting.
            if let Some(shared) = shared_setup.as_deref() {
                mounts::ensure_propagation(shared)?;
            }
            podman::recreate_container(
                lbx_name,
                current,
                settings,
                current.labels.wayland_socket_path(),
            )
        },
    )
}

fn reconcile_container_with<F>(
    lbx_name: &str,
    container: Container,
    settings: Option<&LitterboxSettings>,
    checks: ReconcileChecks,
    mut recreate: F,
) -> Result<Container>
where
    F: FnMut(&Container, &LitterboxSettings) -> Result<Container>,
{
    let settings_changed = settings.is_some_and(|s| !container.labels.matches_settings(s));
    let lbx_init_changed = !checks.lbx_init_matches;
    let pulse_socket_changed =
        settings.is_some_and(|s| s.expose_pipewire) && !checks.pulse_socket_matches;
    let wayland_action = if should_check_wayland(settings, &container) {
        checks.wayland_action
    } else {
        wayland::Action::Nothing
    };

    if container.is_running() {
        if settings_changed {
            warn!(
                "The settings for '{lbx_name}' changed, but the container is running. The new \
                 settings will be applied the next time the container is stopped."
            );
        }
        if lbx_init_changed {
            warn!(
                "The lbx-init binary path for '{lbx_name}' changed, but the container is running. \
                 It will be recreated with the new binary path the next time the container is \
                 stopped."
            );
        }
        if matches!(wayland_action, wayland::Action::WarnRunning) {
            warn!(
                "The Wayland socket for '{lbx_name}' changed, but the container is running. \
                 Graphical applications will only be able to connect once the container is \
                 stopped and entered again."
            );
        }
        if pulse_socket_changed {
            warn!(
                "The PulseAudio socket for '{lbx_name}' changed, but the container is running. \
                 PulseAudio applications will only pick up the change once the container is \
                 stopped and entered again."
            );
        }
        return Ok(container);
    }

    if let wayland::Action::MissingSocket(path) = wayland_action {
        if let Some(env_err) = checks.wayland_env_error {
            bail!(
                "WAYLAND_DISPLAY is invalid ({env_err}) and the previous Wayland socket {} is \
                 not available, so '{lbx_name}' cannot be started. Fix WAYLAND_DISPLAY or disable \
                 Wayland with `litterbox settings {lbx_name}`.",
                path.display()
            );
        }
        bail!(
            "The Wayland socket {} does not exist or is not a Unix socket, so '{lbx_name}' \
             cannot be started. Start a Wayland session, fix WAYLAND_DISPLAY, or disable Wayland \
             with `litterbox settings {lbx_name}`.",
            path.display()
        );
    }

    let mut reasons = Vec::new();
    if settings_changed {
        reasons.push("settings changed");
    }
    if lbx_init_changed {
        reasons.push("lbx-init binary path changed");
    }
    if checks.needs_shared_setup {
        reasons.push("dynamic mount support needed");
    }
    if matches!(wayland_action, wayland::Action::Recreate) {
        reasons.push(if container.labels.wayland_socket.is_some() {
            "Wayland socket changed"
        } else {
            "Wayland socket not recorded"
        });
    }
    if pulse_socket_changed {
        reasons.push(if container.labels.pulse_socket.is_some() {
            "PulseAudio socket changed"
        } else {
            "PulseAudio socket available"
        });
    }

    if reasons.is_empty() {
        return Ok(container);
    }

    let reason_summary = reasons.join(", ");
    let settings = settings.ok_or_else(|| {
        anyhow!(
            "Cannot recreate '{lbx_name}' ({reason_summary}) because its settings file is \
             missing. Run `litterbox build {lbx_name}` first."
        )
    })?;

    info!("Recreating '{lbx_name}' ({reason_summary})...");
    let container = recreate(&container, settings)?;
    info!("Container recreated.");

    Ok(container)
}

fn parse_additional_flags(raw_flags: &[String]) -> Result<Vec<String>> {
    let mut parsed = Vec::new();
    for flags_str in raw_flags {
        let split_flags = shlex::split(flags_str).ok_or_else(|| {
            anyhow!("Failed to parse --additional-flags: unmatched quote in '{flags_str}'")
        })?;
        parsed.extend(split_flags);
    }
    Ok(parsed)
}

fn resolve_workdir(
    explicit_workdir: Option<PathBuf>,
    first_mount_path: Option<PathBuf>,
    is_root: bool,
) -> Option<PathBuf> {
    explicit_workdir
        .or(first_mount_path)
        .or_else(|| is_root.then(|| PathBuf::from(CONTAINER_ROOT_HOME)))
}

fn resolve_enter_env_vars(
    presets: &[env::EnvPreset],
    custom_envs: &[String],
    is_root: bool,
) -> Vec<String> {
    let mut env_vars = Vec::new();
    for preset in presets {
        env_vars.extend(preset.resolve_env_vars());
    }
    for entry in custom_envs {
        if let Some(resolved) = env::resolve_env_arg(entry) {
            env_vars.push(resolved);
        } else {
            debug!("Environment variable '{entry}' is not set on the host; skipping forwarding");
        }
    }
    if is_root && !env_vars.iter().any(|v| v.starts_with("HOME=")) {
        env_vars.push(format!("HOME={CONTAINER_ROOT_HOME}"));
    }
    env_vars
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Command {
        crate::commands::parse_args_for_test("enter", args)
    }

    #[test]
    fn tty_and_interactive_accept_boolean_values() {
        let default_cmd = parse(&["enter", "dev"]);
        assert_eq!(default_cmd.interactive, None);
        assert_eq!(default_cmd.tty, None);

        let explicit = parse(&["enter", "dev", "-i", "true", "--tty", "true"]);
        assert_eq!(explicit.interactive, Some(true));
        assert_eq!(explicit.tty, Some(true));

        let explicit_false = parse(&["enter", "dev", "--interactive=false", "-t", "false"]);
        assert_eq!(explicit_false.interactive, Some(false));
        assert_eq!(explicit_false.tty, Some(false));
    }

    #[test]
    fn mount_defaults_to_current_directory() {
        let command = parse(&["enter", "dev", "--mount"]);

        assert_eq!(command.mount, vec![PathBuf::from(".")]);
    }

    #[test]
    fn mount_followed_by_an_option_uses_the_default() {
        let command = parse(&["enter", "dev", "--mount", "--root"]);

        assert_eq!(command.mount, vec![PathBuf::from(".")]);
        assert!(command.opts.root);
    }

    #[test]
    fn mount_accepts_values_and_repeats() {
        let command = parse(&[
            "enter",
            "dev",
            "--mount",
            "/host/one",
            "--mount",
            "/host/two",
        ]);

        assert_eq!(
            command.mount,
            vec![PathBuf::from("/host/one"), PathBuf::from("/host/two")]
        );
    }

    #[test]
    fn mount_is_optional() {
        let command = parse(&["enter", "dev"]);

        assert!(command.mount.is_empty());
    }

    #[test]
    fn env_flags_parse_and_repeat() {
        let command = parse(&["enter", "dev", "-e", "FOO=BAR", "--env", "BAZ"]);

        assert_eq!(command.env, vec!["FOO=BAR", "BAZ"]);
    }

    #[test]
    fn env_presets_parse_and_repeat() {
        let command = parse(&[
            "enter",
            "dev",
            "--env-preset",
            "term",
            "--env-preset",
            "locale",
            "--env-preset",
            "time",
        ]);

        assert_eq!(
            command.env_preset,
            vec![
                env::EnvPreset::Term,
                env::EnvPreset::Locale,
                env::EnvPreset::Time
            ]
        );
    }

    #[test]
    fn env_preset_timezone_alias() {
        let command = parse(&["enter", "dev", "--env-preset", "timezone"]);

        assert_eq!(command.env_preset, vec![env::EnvPreset::Time]);
    }

    #[test]
    fn env_presets_comma_separated() {
        let command = parse(&["enter", "dev", "--env-preset", "term,locale,time"]);

        assert_eq!(
            command.env_preset,
            vec![
                env::EnvPreset::Term,
                env::EnvPreset::Locale,
                env::EnvPreset::Time
            ]
        );
    }

    #[test]
    fn additional_flags_parse_and_repeat() {
        let command = parse(&[
            "enter",
            "dev",
            "--additional-flags",
            "--privileged --cap-add=NET_ADMIN",
            "--additional-flags",
            "-e EXTRA=1",
        ]);

        assert_eq!(
            command.additional_flags,
            vec!["--privileged --cap-add=NET_ADMIN", "-e EXTRA=1"]
        );
    }

    #[test]
    fn parse_additional_flags_splits_and_rejects_unmatched_quotes() {
        let flags = parse_additional_flags(&[
            "--privileged --cap-add=NET_ADMIN".to_string(),
            "-e 'EXTRA=hello world'".to_string(),
        ])
        .unwrap();
        assert_eq!(
            flags,
            vec![
                "--privileged",
                "--cap-add=NET_ADMIN",
                "-e",
                "EXTRA=hello world"
            ]
        );

        assert!(parse_additional_flags(&["--env 'unclosed".to_string()]).is_err());
    }

    #[test]
    fn resolve_workdir_precedence() {
        // Without root, no default workdir
        assert_eq!(resolve_workdir(None, None, false), None);

        // With root, defaults to /root
        assert_eq!(
            resolve_workdir(None, None, true),
            Some(PathBuf::from("/root"))
        );

        // Mount overrides root default
        assert_eq!(
            resolve_workdir(None, Some(PathBuf::from("/home/user/shared/myproj")), true),
            Some(PathBuf::from("/home/user/shared/myproj"))
        );

        // Explicit workdir overrides both mount and root default
        assert_eq!(
            resolve_workdir(
                Some(PathBuf::from("/custom")),
                Some(PathBuf::from("/home/user/shared/myproj")),
                true
            ),
            Some(PathBuf::from("/custom"))
        );
    }

    #[test]
    fn resolve_enter_env_vars_root_handling() {
        // Non-root does not inject HOME=/root
        let vars = resolve_enter_env_vars(&[], &[], false);
        assert!(!vars.iter().any(|v| v.starts_with("HOME=")));

        // Root injects HOME=/root by default
        let vars = resolve_enter_env_vars(&[], &[], true);
        assert_eq!(vars, vec!["HOME=/root"]);

        // Explicit HOME argument is preserved and not overridden
        let vars = resolve_enter_env_vars(&[], &["HOME=/custom/dir".to_string()], true);
        assert_eq!(vars, vec!["HOME=/custom/dir"]);
    }

    fn test_settings() -> LitterboxSettings {
        ron::from_str(
            "(version: 2, support_ping: false, support_tuntap: false, packet_forwarding: false, expose_pipewire: false)",
        )
        .unwrap()
    }

    fn test_container(
        state: podman::ContainerState,
        settings: Option<&LitterboxSettings>,
    ) -> Container {
        Container {
            id: "old-id".into(),
            image: "img".into(),
            image_id: "img-id".into(),
            names: vec!["litterbox-agent".into()],
            labels: podman::ContainerLabels {
                name: "agent".into(),
                settings: settings.map(LitterboxSettings::fingerprint),
                shared: None,
                lbx_init: None,
                wayland_socket: None,
                pulse_socket: None,
            },
            state,
            pid: None,
        }
    }

    fn checks(
        needs_shared_setup: bool,
        lbx_init_matches: bool,
        wayland_action: wayland::Action,
    ) -> ReconcileChecks {
        ReconcileChecks {
            needs_shared_setup,
            lbx_init_matches,
            wayland_action,
            wayland_env_error: None,
            pulse_socket_matches: true,
        }
    }

    #[test]
    fn reconcile_recreates_stopped_container_when_lbx_init_moved() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(false, false, wayland::Action::Nothing),
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "new-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "new-id");
    }

    #[test]
    fn reconcile_recreates_once_when_multiple_reasons_apply() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, None);
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(true, false, wayland::Action::Nothing),
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "new-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "new-id");
    }

    #[test]
    fn reconcile_skips_recreate_when_running_and_lbx_init_moved() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Running, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(false, false, wayland::Action::Nothing),
            |current, _| {
                recreate_calls += 1;
                Ok(current.clone())
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 0);
        assert_eq!(result.id, "old-id");
    }

    #[test]
    fn reconcile_errors_when_lbx_init_moved_and_settings_missing() {
        let container = test_container(podman::ContainerState::Exited, None);
        let err = reconcile_container_with(
            "agent",
            container,
            None,
            checks(false, false, wayland::Action::Nothing),
            |_, _| panic!("should not recreate without settings"),
        )
        .unwrap_err();

        assert!(err.to_string().contains("litterbox build agent"));
    }

    #[test]
    fn reconcile_recreates_stopped_container_when_wayland_socket_changed() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(false, true, wayland::Action::Recreate),
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "new-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "new-id");
    }

    #[test]
    fn reconcile_errors_when_wayland_socket_missing() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, Some(&settings));

        let err = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(
                false,
                true,
                wayland::Action::MissingSocket(PathBuf::from("/run/user/1000/wayland-0")),
            ),
            |_, _| panic!("should not recreate when Wayland socket is missing"),
        )
        .unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("/run/user/1000/wayland-0"), "msg: {msg}");
        assert!(msg.contains("litterbox settings agent"), "msg: {msg}");
    }

    #[test]
    fn reconcile_surfaces_invalid_wayland_display_when_previous_socket_missing() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, Some(&settings));

        let err = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            ReconcileChecks {
                needs_shared_setup: false,
                lbx_init_matches: true,
                wayland_action: wayland::Action::MissingSocket(PathBuf::from(
                    "/run/user/1000/wayland-0",
                )),
                wayland_env_error: Some("'bus' is reserved".into()),
                pulse_socket_matches: true,
            },
            |_, _| panic!("should not recreate when WAYLAND_DISPLAY is invalid"),
        )
        .unwrap_err();

        let msg = err.to_string();
        assert!(msg.contains("'bus' is reserved"), "msg: {msg}");
        assert!(msg.contains("litterbox settings agent"), "msg: {msg}");
    }

    #[test]
    fn reconcile_skips_recreate_when_running_and_wayland_socket_changed() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Running, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(false, true, wayland::Action::WarnRunning),
            |current, _| {
                recreate_calls += 1;
                Ok(current.clone())
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 0);
        assert_eq!(result.id, "old-id");
    }

    #[test]
    fn reconcile_allows_disabling_wayland_even_when_old_socket_missing() {
        let mut settings = test_settings();
        settings.expose_wayland = false;
        let container = test_container(podman::ContainerState::Exited, None);
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(
                false,
                true,
                wayland::Action::MissingSocket(PathBuf::from("/run/user/1000/wayland-0")),
            ),
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "headless-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "headless-id");
    }

    #[test]
    fn should_check_wayland_handles_settings_and_missing_label() {
        let mut wayland_on = test_settings();
        wayland_on.expose_wayland = true;
        let mut wayland_off = test_settings();
        wayland_off.expose_wayland = false;

        let unlabeled = test_container(podman::ContainerState::Exited, Some(&wayland_on));
        let mut labeled = test_container(podman::ContainerState::Exited, Some(&wayland_on));
        labeled.labels.wayland_socket = Some("/run/user/1000/wayland-0".into());

        assert!(should_check_wayland(Some(&wayland_on), &unlabeled));
        assert!(should_check_wayland(Some(&wayland_on), &labeled));
        assert!(!should_check_wayland(Some(&wayland_off), &unlabeled));
        assert!(!should_check_wayland(Some(&wayland_off), &labeled));
        assert!(!should_check_wayland(None, &unlabeled));
        assert!(should_check_wayland(None, &labeled));
    }

    #[test]
    fn reconcile_ignores_wayland_when_settings_and_label_both_missing() {
        let container = test_container(podman::ContainerState::Exited, None);
        let result = reconcile_container_with(
            "agent",
            container,
            None,
            checks(false, true, wayland::Action::Recreate),
            |_, _| panic!("should not recreate without settings or Wayland label"),
        )
        .unwrap();

        assert_eq!(result.id, "old-id");
    }

    #[test]
    fn reconcile_recreates_once_when_wayland_and_settings_both_changed() {
        let settings = test_settings();
        let container = test_container(podman::ContainerState::Exited, None);
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            checks(false, true, wayland::Action::Recreate),
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "new-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "new-id");
    }

    #[test]
    fn reconcile_recreates_stopped_container_when_pulse_socket_changed() {
        let mut settings = test_settings();
        settings.expose_pipewire = true;
        let container = test_container(podman::ContainerState::Exited, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            ReconcileChecks {
                pulse_socket_matches: false,
                ..checks(false, true, wayland::Action::Nothing)
            },
            |current, _| {
                recreate_calls += 1;
                let mut updated = current.clone();
                updated.id = "pulse-id".into();
                Ok(updated)
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 1);
        assert_eq!(result.id, "pulse-id");
    }

    #[test]
    fn reconcile_skips_recreate_when_running_and_pulse_socket_changed() {
        let mut settings = test_settings();
        settings.expose_pipewire = true;
        let container = test_container(podman::ContainerState::Running, Some(&settings));
        let mut recreate_calls = 0;

        let result = reconcile_container_with(
            "agent",
            container,
            Some(&settings),
            ReconcileChecks {
                pulse_socket_matches: false,
                ..checks(false, true, wayland::Action::Nothing)
            },
            |current, _| {
                recreate_calls += 1;
                Ok(current.clone())
            },
        )
        .unwrap();

        assert_eq!(recreate_calls, 0);
        assert_eq!(result.id, "old-id");
    }

    #[test]
    fn reconcile_ignores_pulse_socket_when_pipewire_disabled_or_settings_missing() {
        let disabled = test_settings();
        let container = test_container(podman::ContainerState::Exited, Some(&disabled));
        let result = reconcile_container_with(
            "agent",
            container,
            Some(&disabled),
            ReconcileChecks {
                pulse_socket_matches: false,
                ..checks(false, true, wayland::Action::Nothing)
            },
            |_, _| panic!("should not recreate for PulseAudio when expose_pipewire is false"),
        )
        .unwrap();
        assert_eq!(result.id, "old-id");

        let unlabeled = test_container(podman::ContainerState::Exited, None);
        let result = reconcile_container_with(
            "agent",
            unlabeled,
            None,
            ReconcileChecks {
                pulse_socket_matches: false,
                ..checks(false, true, wayland::Action::Nothing)
            },
            |_, _| panic!("should not recreate for PulseAudio when settings are missing"),
        )
        .unwrap();
        assert_eq!(result.id, "old-id");
    }

    #[test]
    fn proc_stat_distinguishes_live_and_zombie_processes() {
        assert!(is_proc_stat_running("1234 (lbx-init) S 1 1 1 0 -1"));
        assert!(is_proc_stat_running("1234 (a (b) c) R 1 1 1 0 -1"));
        assert!(!is_proc_stat_running("1234 (lbx-init) Z 1 1 1 0 -1"));
        assert!(!is_proc_stat_running("1234 (lbx-init) X 1 1 1 0 -1"));
        assert!(!is_proc_stat_running("malformed"));
        assert!(is_pid_running_non_zombie(std::process::id() as i32));
        assert!(!is_pid_running_non_zombie(i32::MAX - 1));
    }

    #[test]
    fn wait_for_stable_container_running_waits_out_dead_init_and_stopping() {
        let mut states = std::collections::VecDeque::from([
            {
                let mut c = test_container(podman::ContainerState::Running, None);
                c.pid = Some(99999);
                Some(c)
            },
            Some(test_container(podman::ContainerState::Stopping, None)),
            Some(test_container(podman::ContainerState::Exited, None)),
        ]);

        let running = wait_for_stable_container_running_with(
            || Ok(states.pop_front().unwrap()),
            |_| false,
            Duration::from_secs(1),
            Duration::from_millis(5),
        )
        .unwrap();
        assert!(!running);
        assert!(states.is_empty());

        // Live init PID returns running immediately without extra polling.
        let mut polls = 0;
        let running = wait_for_stable_container_running_with(
            || {
                polls += 1;
                let mut c = test_container(podman::ContainerState::Running, None);
                c.pid = Some(4242);
                Ok(Some(c))
            },
            |_| true,
            Duration::from_secs(1),
            Duration::from_millis(5),
        )
        .unwrap();
        assert!(running);
        assert_eq!(polls, 1);
    }
}
