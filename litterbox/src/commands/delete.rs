use anyhow::{Result, anyhow};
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

        let should_delete = Confirm::new("Are you sure you want to delete this Litterbox?")
            .with_default(false)
            .with_help_message(
                "This operation cannot be undone and will delete all data/state outside the home directory.",
            )
            .prompt();

        if !should_delete.is_ok_and(|x| x) {
            eprintln!("Okay, the Litterbox won't be deleted!");
            return Ok(());
        }

        podman::remove_container(&container.id)?;

        let image =
            podman::get_image(lbx_name)?.ok_or_else(|| anyhow!("No image found for {lbx_name}"))?;
        podman::remove_image(&image.id)?;

        // The container is gone, so the project mounts can be removed. This is
        // best-effort: failing to clean up the host mounts must not prevent the
        // rest of the deletion from succeeding.
        let cleanup = mounts::lock(lbx_name).and_then(|_lock| mounts::cleanup_all(lbx_name));
        if let Err(cause) = cleanup {
            warn!("Failed to clean up dynamic project mounts: {cause:#}");
        }

        if let Ok(path) = files::mount_lock_path(lbx_name) {
            let _ = files::remove_file_if_exists(&path);
        }

        let home_path = files::lbx_home_path(lbx_name)?;
        if home_path.exists() {
            let should_delete_home =
                Confirm::new("Do you want to delete the home directory for this Litterbox?")
                    .with_default(false)
                    .with_help_message(&format!("This will delete {home_path:?}"))
                    .prompt();

            if should_delete_home.is_ok_and(|x| x) {
                fs::remove_dir_all(&home_path)?;
                info!("Home directory deleted!");
            } else {
                eprintln!("Skipping home directory deletion.");
            }
        }

        let dockerfile_path = files::dockerfile_path(lbx_name)?;
        let settings_path = files::settings_path(lbx_name)?;
        if dockerfile_path.exists() || settings_path.exists() {
            let should_delete_definition =
                Confirm::new("Do you want to delete the definition files for this Litterbox?")
                    .with_default(false)
                    .with_help_message("This will delete the Dockerfile and settings file")
                    .prompt();

            if should_delete_definition.is_ok_and(|x| x) {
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
