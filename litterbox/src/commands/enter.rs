use crate::{
    daemon, env,
    files::SessionLockFile,
    mounts,
    podman::{self, Container, ExecOptions},
    settings::LitterboxSettings,
    utils::podman_name,
};
use anyhow::{Result, anyhow, ensure};
use clap::Args;
use log::{debug, info, warn};
use nix::unistd::Pid;
use shared::entrypoint::CommonEntrypointOptions;
use std::path::PathBuf;

/// Enter an existing Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox to enter
    name: String,

    /// Make STDIN available to the contained process. Defaults to "true" if
    /// COMMAND is not supplied
    #[arg(long, short, default_value_t = false, action = clap::ArgAction::Set)]
    interactive: bool,

    /// Allocate a pseudo-TTY. Defaults to "true" if COMMAND is not supplied
    #[arg(long, short, default_value_t = false, action = clap::ArgAction::Set)]
    tty: bool,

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
    pub fn run(self) -> Result<()> {
        let container = ensure_container(&self.name)?;
        let requested_mounts = mounts::resolve(&self.mount)?;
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

        // Serialise session registration and mount changes. This prevents two
        // concurrent `enter` calls from removing each other's mounts while the
        // container is stopped.
        let mount_lock = mounts::lock(&self.name)?;
        session_lock.cleanup_dead_pids()?;

        let other_sessions = session_lock.has_active_sessions()?;
        let container_running = podman::is_container_running(&self.name)?;

        // A stopped container gets a clean mount set. While the container is
        // running, mounts are shared by all of its sessions and are kept.
        if !container_running && !other_sessions {
            mounts::cleanup_stale(&self.name)?;
        }

        let session_guard = SessionGuard::register(&session_lock, my_pid)?;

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

        if shared_configured || !requested_mounts.is_empty() {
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

        tokio::runtime::Runtime::new()
            .expect("Tokio runtime should start")
            .block_on(podman::exec_entrypoint(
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

        Ok(())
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

/// Ensure host mount propagation and recreate a stopped container if its saved
/// settings or dynamic mount support need to be updated.
fn reconcile_container(
    lbx_name: &str,
    mut container: Container,
    requested_mounts: &[mounts::ResolvedMount],
) -> Result<Container> {
    let shared_host_dir = mounts::shared_dir(lbx_name)?;
    let propagation_ready =
        !requested_mounts.is_empty() && mounts::propagation_ready(&shared_host_dir)?;
    let needs_shared_setup =
        !requested_mounts.is_empty() && (!container.labels.is_shared_ready() || !propagation_ready);

    if needs_shared_setup {
        ensure!(
            !container.is_running(),
            "This Litterbox does not currently have working dynamic mount support. Exit all \
             of its sessions and run `litterbox enter {lbx_name} --mount` again to recreate it."
        );

        mounts::ensure_propagation(&shared_host_dir)?;
    }

    // Container configuration (network mode, capabilities, etc.) is baked into
    // the podman container at creation time. Reload the settings on every enter
    // so that edits to the RON file take effect without having to run
    // `litterbox build` again.
    let settings = LitterboxSettings::load(lbx_name)?;
    let mut recreated = false;

    if let Some(settings) = settings.as_ref()
        && !container.labels.matches_settings(settings)
    {
        if container.is_running() {
            warn!(
                "The settings for '{lbx_name}' changed, but the container is running. The new \
                 settings will be applied the next time the container is stopped."
            );
        } else {
            info!("Settings for '{lbx_name}' changed; recreating container...");
            container = podman::recreate_container(lbx_name, &container, settings)?;
            recreated = true;
            info!("Container recreated with the new settings.");
        }
    }

    if needs_shared_setup && !recreated {
        let settings = settings.as_ref().ok_or_else(|| {
            anyhow!(
                "Cannot recreate '{lbx_name}' to enable dynamic mounts because its settings file \
                 is missing. Run `litterbox build {lbx_name}` first."
            )
        })?;

        info!("Recreating '{lbx_name}' to enable dynamic mounts...");
        container = podman::recreate_container(lbx_name, &container, settings)?;
        info!("Container recreated with dynamic mount support.");
    }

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
        .or_else(|| is_root.then(|| PathBuf::from("/root")))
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
        env_vars.push("HOME=/root".to_string());
    }
    env_vars
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::FromArgMatches;

    fn parse(args: &[&str]) -> Command {
        let mut command = clap::Command::new("enter");
        command = <Command as clap::Args>::augment_args(command);
        let matches = command
            .try_get_matches_from(args)
            .expect("arguments should parse");

        Command::from_arg_matches(&matches).expect("arguments should convert")
    }

    #[test]
    fn tty_and_interactive_accept_boolean_values() {
        let default_cmd = parse(&["enter", "dev"]);
        assert!(!default_cmd.interactive);
        assert!(!default_cmd.tty);

        let explicit = parse(&["enter", "dev", "-i", "true", "--tty", "true"]);
        assert!(explicit.interactive);
        assert!(explicit.tty);

        let explicit_false = parse(&["enter", "dev", "--interactive=false", "-t", "false"]);
        assert!(!explicit_false.interactive);
        assert!(!explicit_false.tty);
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
}
