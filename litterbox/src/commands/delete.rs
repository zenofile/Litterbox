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
        let _ = podman::get_container(lbx_name)?
            .ok_or_else(|| anyhow!("No container found for {lbx_name}"))?;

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

fn confirm_deletion(message: &str, help: &str) -> bool {
    Confirm::new(message)
        .with_default(false)
        .with_help_message(help)
        .prompt()
        .is_ok_and(|confirmed| confirmed)
}
