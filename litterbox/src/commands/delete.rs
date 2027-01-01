use anyhow::{Result, anyhow, bail};
use clap::Args;
use inquire::Confirm;
use log::{info, warn};
use std::fs;

use crate::{files, mounts, podman};

/// Delete an existing Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox to delete
    name: String,
}

impl Command {
    pub fn run(self) -> Result<()> {
        let lbx_name = &self.name;
        let container = podman::get_container(lbx_name)?
            .ok_or_else(|| anyhow!("No container found for {lbx_name}"))?;
        ensure_container_stopped(&container, lbx_name)?;

        if !confirm_deletion(
            "Are you sure you want to delete this Litterbox?",
            "This operation cannot be undone and will delete all data/state outside the home directory.",
        ) {
            eprintln!("Okay, the Litterbox won't be deleted!");
            return Ok(());
        }

        // Keep the lock file in place: another `enter` may already be waiting on it.
        let mount_lock = mounts::lock(lbx_name)?;
        let container = podman::get_container(lbx_name)?
            .ok_or_else(|| anyhow!("No container found for {lbx_name}"))?;
        ensure_container_stopped(&container, lbx_name)?;
        podman::remove_container(&container.id)?;

        // The container is gone, so the project mounts can be removed. This is
        // best-effort: failing to clean up the host mounts must not prevent the
        // rest of the deletion from succeeding.
        if let Err(cause) =
            files::mounts_dir_path(lbx_name).and_then(|path| mounts::cleanup_all(&path))
        {
            warn!("Failed to clean up dynamic project mounts: {cause:#}");
        }

        let image =
            podman::get_image(lbx_name)?.ok_or_else(|| anyhow!("No image found for {lbx_name}"))?;
        podman::remove_image(&image.id)?;
        drop(mount_lock);

        let home_path = files::lbx_home_path(lbx_name)?;
        if home_path.exists() {
            if confirm_deletion(
                "Do you want to delete the home directory for this Litterbox?",
                &format!("This will delete {home_path:?}"),
            ) {
                fs::remove_dir_all(&home_path)?;
                info!("Home directory deleted!");
            } else {
                eprintln!("Skipping home directory deletion.");
            }
        }

        let dockerfile_path = files::dockerfile_path(lbx_name)?;
        let settings_path = files::settings_path(lbx_name)?;
        if dockerfile_path.exists() || settings_path.exists() {
            if confirm_deletion(
                "Do you want to delete the definition files for this Litterbox?",
                "This will delete the Dockerfile and settings file",
            ) {
                if files::remove_file_if_exists(&dockerfile_path)? {
                    info!("Dockerfile deleted!");
                }
                if files::remove_file_if_exists(&settings_path)? {
                    info!("Settings file deleted!");
                }
            } else {
                eprintln!("Skipping definition file deletion.");
            }
        }

        Ok(())
    }
}

fn ensure_container_stopped(container: &podman::Container, lbx_name: &str) -> Result<()> {
    match container.state {
        podman::ContainerState::Created
        | podman::ContainerState::Initialized
        | podman::ContainerState::Stopped
        | podman::ContainerState::Exited => Ok(()),
        podman::ContainerState::Running
        | podman::ContainerState::Paused
        | podman::ContainerState::Stopping => {
            bail!(
                "Litterbox '{lbx_name}' is currently running. Exit all of its sessions before deleting it."
            )
        }
        podman::ContainerState::Removing => {
            bail!(
                "Litterbox '{lbx_name}' is already being removed. Wait for the operation to finish and try again."
            )
        }
        ref other => {
            bail!(
                "Litterbox '{lbx_name}' is in an unexpected state ({other:?}) and cannot be deleted right now."
            )
        }
    }
}

fn confirm_deletion(message: &str, help: &str) -> bool {
    Confirm::new(message)
        .with_default(false)
        .with_help_message(help)
        .prompt()
        .is_ok_and(|confirmed| confirmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_container(state: podman::ContainerState) -> podman::Container {
        podman::Container {
            id: "cid123".into(),
            image: "img".into(),
            image_id: "img123".into(),
            names: vec!["lbx-dev".into()],
            labels: podman::ContainerLabels {
                name: "dev".into(),
                settings: None,
                shared: None,
                lbx_init: None,
                wayland_socket: None,
                pulse_socket: None,
            },
            state,
            pid: None,
        }
    }

    #[test]
    fn ensure_container_stopped_rejects_active_transient_and_unknown_states() {
        for active in [
            podman::ContainerState::Running,
            podman::ContainerState::Paused,
            podman::ContainerState::Stopping,
        ] {
            let err = ensure_container_stopped(&test_container(active), "dev").unwrap_err();
            assert!(
                err.to_string().contains("Exit all of its sessions"),
                "unexpected error: {err}"
            );
        }

        let err =
            ensure_container_stopped(&test_container(podman::ContainerState::Removing), "dev")
                .unwrap_err();
        assert!(err.to_string().contains("already being removed"));

        let err = ensure_container_stopped(&test_container(podman::ContainerState::Unknown), "dev")
            .unwrap_err();
        assert!(err.to_string().contains("unexpected state"));

        for inactive in [
            podman::ContainerState::Exited,
            podman::ContainerState::Stopped,
            podman::ContainerState::Created,
            podman::ContainerState::Initialized,
        ] {
            ensure_container_stopped(&test_container(inactive), "dev").unwrap();
        }
    }
}
