use std::path::Path;

use anyhow::{Result, bail};
use clap::Args;
use log::{info, warn};

use crate::{
    env, files, mounts,
    podman::{self, Container},
    settings::LitterboxSettings,
    wayland,
};

/// View or update the settings for an existing Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox to configure
    name: String,

    /// Print the current settings without modifying them
    #[arg(long)]
    show: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum ApplyOutcome {
    SavedWithoutContainer,
    UnchangedContainer,
    DeferredWhileRunning,
    DeferredWithoutWayland,
    Recreated,
}

struct SocketEnv<'a> {
    wayland_current: Option<&'a Path>,
    wayland_is_available: fn(&Path) -> bool,
    wayland_has_usable: fn(Option<&Path>) -> bool,
    pulse_current: Option<&'a Path>,
}

impl Command {
    pub fn run(self) -> Result<()> {
        let lbx_name = files::validate_lbx_name(&self.name)?;
        let existing = LitterboxSettings::load(lbx_name)?;

        if self.show {
            let settings = existing.ok_or_else(|| {
                anyhow::anyhow!(
                    "No settings found for '{lbx_name}'. Run `litterbox build {lbx_name}` first."
                )
            })?;
            println!("{}", settings.to_pretty_ron()?);
            return Ok(());
        }

        let exists = existing.is_some()
            || files::dockerfile_path(lbx_name)?.exists()
            || podman::get_container(lbx_name)?.is_some();

        if !exists {
            bail!(
                "No Litterbox found for '{lbx_name}'. Run `litterbox define {lbx_name}` or \
                 `litterbox build {lbx_name}` first."
            );
        }

        let updated = LitterboxSettings::prompt(existing.as_ref())?;
        updated.save_to_file(lbx_name)?;

        // Lock and re-fetch container state after prompting so concurrent
        // `enter` invocations or state changes during the prompt cannot race
        // with container recreation.
        let _mount_lock = mounts::lock(lbx_name)?;
        let container = podman::get_container(lbx_name)?;
        let expected_lbx_init = env::lbx_init_binary_path();
        let current_wayland = if container.is_some() && updated.expose_wayland {
            match wayland::WaylandSocket::from_env() {
                Ok(socket) => socket.map(|s| s.host_path),
                Err(err) => {
                    warn!("Ignoring invalid WAYLAND_DISPLAY in current session: {err:#}");
                    None
                }
            }
        } else {
            None
        };

        let current_pulse = if container.is_some() && updated.expose_pipewire {
            podman::resolve_pulse_socket()
        } else {
            None
        };

        apply_updated_settings_with(
            lbx_name,
            existing.as_ref(),
            &updated,
            container.as_ref(),
            SocketEnv {
                wayland_current: current_wayland.as_deref(),
                wayland_is_available: files::is_unix_socket,
                wayland_has_usable: podman::has_usable_wayland_socket,
                pulse_current: current_pulse.as_deref(),
            },
            |container| podman::lbx_init_mount_matches(container, &expected_lbx_init),
            |container, settings, recorded_wayland| {
                podman::recreate_container(lbx_name, container, settings, recorded_wayland)?;
                Ok(())
            },
        )?;

        Ok(())
    }
}

fn apply_updated_settings_with<I, R>(
    lbx_name: &str,
    existing: Option<&LitterboxSettings>,
    updated: &LitterboxSettings,
    container: Option<&Container>,
    socket_env: SocketEnv<'_>,
    inspect_lbx_init: I,
    recreate: R,
) -> Result<ApplyOutcome>
where
    I: FnOnce(&Container) -> Result<bool>,
    R: FnOnce(&Container, &LitterboxSettings, Option<&Path>) -> Result<()>,
{
    let Some(container) = container else {
        info!("Settings saved for '{lbx_name}'. They will be used when the container is built.");
        return Ok(ApplyOutcome::SavedWithoutContainer);
    };

    let lbx_init_matches = inspect_lbx_init(container)?;
    let recorded_wayland = container.labels.wayland_socket_path();
    let wayland_changed = updated.expose_wayland
        && matches!(
            wayland::decide(
                recorded_wayland,
                socket_env.wayland_current,
                container.is_running(),
                socket_env.wayland_is_available,
            ),
            wayland::Action::Recreate | wayland::Action::WarnRunning
        );
    let pulse_changed = updated.expose_pipewire
        && !container
            .labels
            .matches_pulse_socket(socket_env.pulse_current);

    let needs_recreate = !container.labels.matches_settings(updated)
        || !lbx_init_matches
        || wayland_changed
        || pulse_changed;

    if !needs_recreate {
        if container.is_running()
            && existing.and_then(|s| s.confirm_command.as_deref())
                != updated.confirm_command.as_deref()
        {
            warn!(
                "Settings saved for '{lbx_name}', but the container is running. The updated \
                 confirm_command will take effect the next time the container starts."
            );
        } else {
            info!("Settings saved for '{lbx_name}'. No container recreation needed.");
        }
        return Ok(ApplyOutcome::UnchangedContainer);
    }

    if container.is_running() {
        warn!(
            "Settings saved for '{lbx_name}', but the container is running. The new settings will \
             be applied the next time you enter '{lbx_name}' after it stops."
        );
        return Ok(ApplyOutcome::DeferredWhileRunning);
    }

    if updated.expose_wayland && !(socket_env.wayland_has_usable)(recorded_wayland) {
        warn!(
            "Settings saved for '{lbx_name}', but no active Wayland socket is available in this \
             session. The container will be recreated with the new settings the next time you \
             enter '{lbx_name}' from a Wayland session."
        );
        return Ok(ApplyOutcome::DeferredWithoutWayland);
    }

    info!("Settings saved for '{lbx_name}'; recreating container...");
    recreate(container, updated, recorded_wayland)?;
    info!("Container recreated with the new settings.");
    Ok(ApplyOutcome::Recreated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::parse_args_for_test;
    use crate::podman::{ContainerLabels, ContainerState};

    fn test_settings(support_ping: bool) -> LitterboxSettings {
        ron::from_str(&format!(
            "(version: 2, support_ping: {support_ping}, support_tuntap: false, packet_forwarding: false, expose_pipewire: false, expose_wayland: false)"
        ))
        .unwrap()
    }

    fn test_container(state: ContainerState, settings: &LitterboxSettings) -> Container {
        Container {
            id: "cid123".into(),
            image: "img".into(),
            image_id: "img123".into(),
            names: vec!["litterbox-agent".into()],
            labels: ContainerLabels {
                name: "agent".into(),
                settings: Some(settings.fingerprint()),
                shared: None,
                lbx_init: Some("/usr/local/bin/lbx-init".into()),
                wayland_socket: None,
                pulse_socket: None,
            },
            state,
            pid: None,
        }
    }

    fn no_sockets() -> SocketEnv<'static> {
        SocketEnv {
            wayland_current: None,
            wayland_is_available: |_| false,
            wayland_has_usable: |_| false,
            pulse_current: None,
        }
    }

    #[test]
    fn parses_name_and_optional_show_flag() {
        let cmd: Command = parse_args_for_test("settings", &["settings", "agent"]);
        assert_eq!(cmd.name, "agent");
        assert!(!cmd.show);

        let cmd: Command = parse_args_for_test("settings", &["settings", "agent", "--show"]);
        assert_eq!(cmd.name, "agent");
        assert!(cmd.show);
    }

    #[test]
    fn apply_saves_without_container_when_none_exists() {
        let updated = test_settings(true);
        let outcome = apply_updated_settings_with(
            "agent",
            None,
            &updated,
            None,
            no_sockets(),
            |_| panic!("should not inspect mounts without container"),
            |_, _, _| panic!("should not recreate without container"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::SavedWithoutContainer);
    }

    #[test]
    fn apply_recreates_stopped_container_when_settings_changed() {
        let existing = test_settings(false);
        let updated = test_settings(true);
        let container = test_container(ContainerState::Exited, &existing);
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&existing),
            &updated,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, settings, _| {
                recreated = true;
                assert!(settings.support_ping);
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);
    }

    #[test]
    fn apply_recreates_stopped_container_when_lbx_init_moved() {
        let settings = test_settings(false);
        let container = test_container(ContainerState::Exited, &settings);
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&container),
            no_sockets(),
            |_| Ok(false),
            |_, _, _| {
                recreated = true;
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);
    }

    #[test]
    fn apply_defers_recreation_when_container_is_running() {
        let existing = test_settings(false);
        let updated = test_settings(true);
        let container = test_container(ContainerState::Running, &existing);

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&existing),
            &updated,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, _, _| panic!("should not recreate a running container"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::DeferredWhileRunning);
    }

    #[test]
    fn apply_skips_recreation_when_container_config_unchanged() {
        let existing = test_settings(false);
        let mut updated = existing.clone();
        updated.confirm_command = Some("/usr/local/bin/lbx-confirm".into());
        let container = test_container(ContainerState::Exited, &existing);

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&existing),
            &updated,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, _, _| panic!("confirm_command change should not trigger container recreation"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::UnchangedContainer);
    }

    #[test]
    fn apply_defers_recreation_when_wayland_enabled_but_unavailable() {
        let mut existing = test_settings(false);
        existing.expose_wayland = true;
        let mut updated = existing.clone();
        updated.support_ping = true;
        let mut container = test_container(ContainerState::Exited, &existing);
        container.labels.wayland_socket = Some("/run/user/1000/wayland-0".into());

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&existing),
            &updated,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, _, _| panic!("should defer recreation when Wayland socket is unavailable"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::DeferredWithoutWayland);
    }

    #[test]
    fn apply_recreates_stopped_container_when_wayland_socket_changed() {
        let mut settings = test_settings(false);
        settings.expose_wayland = true;
        let mut container = test_container(ContainerState::Exited, &settings);
        container.labels.wayland_socket = Some("/run/user/1000/wayland-0".into());
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&container),
            SocketEnv {
                wayland_current: Some(Path::new("/run/user/1000/wayland-1")),
                wayland_is_available: |p| p == Path::new("/run/user/1000/wayland-1"),
                wayland_has_usable: |_| true,
                pulse_current: None,
            },
            |_| Ok(true),
            |_, _, recorded| {
                recreated = true;
                assert_eq!(recorded, Some(Path::new("/run/user/1000/wayland-0")));
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);
    }

    #[test]
    fn apply_recreates_stopped_container_when_wayland_label_missing_in_session() {
        let mut settings = test_settings(false);
        settings.expose_wayland = true;
        let container = test_container(ContainerState::Exited, &settings);
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&container),
            SocketEnv {
                wayland_current: Some(Path::new("/run/user/1000/wayland-1")),
                wayland_is_available: |p| p == Path::new("/run/user/1000/wayland-1"),
                wayland_has_usable: |_| true,
                pulse_current: None,
            },
            |_| Ok(true),
            |_, _, recorded| {
                recreated = true;
                assert_eq!(recorded, None);
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);

        // Over SSH (no session socket) with unchanged settings and missing label:
        // leave container untouched.
        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, _, _| panic!("should not recreate without Wayland session"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::UnchangedContainer);
    }

    #[test]
    fn apply_recreates_immediately_when_disabling_wayland_without_session() {
        let mut existing = test_settings(false);
        existing.expose_wayland = true;
        let updated = test_settings(false);
        let container = test_container(ContainerState::Exited, &existing);
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&existing),
            &updated,
            Some(&container),
            no_sockets(),
            |_| Ok(true),
            |_, settings, _| {
                recreated = true;
                assert!(!settings.expose_wayland);
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);
    }

    #[test]
    fn apply_recreates_stopped_container_when_pulse_socket_changed() {
        let mut settings = test_settings(false);
        settings.expose_pipewire = true;
        let container = test_container(ContainerState::Exited, &settings);
        let mut recreated = false;

        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&container),
            SocketEnv {
                pulse_current: Some(Path::new("/run/user/1000/pulse/native")),
                ..no_sockets()
            },
            |_| Ok(true),
            |_, _, _| {
                recreated = true;
                Ok(())
            },
        )
        .unwrap();

        assert!(recreated);
        assert_eq!(outcome, ApplyOutcome::Recreated);

        // Disappearing PulseAudio socket also recreates a stopped container so
        // the stale bind mount is dropped.
        let mut mounted = test_container(ContainerState::Exited, &settings);
        mounted.labels.pulse_socket = Some("/run/user/1000/pulse/native".into());
        let mut recreated_removed = false;
        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&mounted),
            no_sockets(),
            |_| Ok(true),
            |_, _, _| {
                recreated_removed = true;
                Ok(())
            },
        )
        .unwrap();
        assert!(recreated_removed);
        assert_eq!(outcome, ApplyOutcome::Recreated);

        // Running container defers recreation when PulseAudio socket changed.
        let running = test_container(ContainerState::Running, &settings);
        let outcome = apply_updated_settings_with(
            "agent",
            Some(&settings),
            &settings,
            Some(&running),
            SocketEnv {
                pulse_current: Some(Path::new("/run/user/1000/pulse/native")),
                ..no_sockets()
            },
            |_| Ok(true),
            |_, _, _| panic!("should not recreate a running container"),
        )
        .unwrap();
        assert_eq!(outcome, ApplyOutcome::DeferredWhileRunning);
    }
}
