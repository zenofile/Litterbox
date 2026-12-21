use anyhow::{Result, bail};
use clap::Args;
use log::{info, warn};

use crate::{
    env, files,
    podman::{self, Container},
    settings::LitterboxSettings,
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
    Recreated,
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

        let container = podman::get_container(lbx_name)?;
        let has_dockerfile = files::dockerfile_path(lbx_name)?.exists();

        if existing.is_none() && container.is_none() && !has_dockerfile {
            bail!(
                "No Litterbox found for '{lbx_name}'. Run `litterbox define {lbx_name}` or \
                 `litterbox build {lbx_name}` first."
            );
        }

        let updated = LitterboxSettings::prompt(existing.as_ref())?;
        updated.save_to_file(lbx_name)?;

        let expected_lbx_init = env::lbx_init_binary_path();
        apply_updated_settings_with(
            lbx_name,
            existing.as_ref(),
            &updated,
            container.as_ref(),
            |container| podman::container_matches_lbx_init(container, &expected_lbx_init),
            |container, settings| {
                podman::recreate_container(lbx_name, container, settings)?;
                Ok(())
            },
        )?;

        Ok(())
    }
}

fn apply_updated_settings_with<M, R>(
    lbx_name: &str,
    existing: Option<&LitterboxSettings>,
    updated: &LitterboxSettings,
    container: Option<&Container>,
    lbx_init_matches: M,
    recreate: R,
) -> Result<ApplyOutcome>
where
    M: FnOnce(&Container) -> Result<bool>,
    R: FnOnce(&Container, &LitterboxSettings) -> Result<()>,
{
    let Some(container) = container else {
        info!("Settings saved for '{lbx_name}'. They will be used when the container is built.");
        return Ok(ApplyOutcome::SavedWithoutContainer);
    };

    let needs_recreate =
        !container.labels.matches_settings(updated) || !lbx_init_matches(container)?;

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

    info!("Settings saved for '{lbx_name}'; recreating container...");
    recreate(container, updated)?;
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
            "(version: 2, support_ping: {support_ping}, support_tuntap: false, packet_forwarding: false, expose_pipewire: false)"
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
            },
            state,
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
            |_| panic!("should not check lbx-init without container"),
            |_, _| panic!("should not recreate without container"),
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
            |_| Ok(true),
            |_, settings| {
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
            |_| Ok(false),
            |_, _| {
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
            |_| Ok(true),
            |_, _| panic!("should not recreate a running container"),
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
            |_| Ok(true),
            |_, _| panic!("confirm_command change should not trigger container recreation"),
        )
        .unwrap();

        assert_eq!(outcome, ApplyOutcome::UnchangedContainer);
    }
}
