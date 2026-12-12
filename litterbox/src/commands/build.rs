use anyhow::{Result, anyhow};
use clap::Args;
use inquire::Confirm;
use log::info;

use crate::{files, podman, settings::LitterboxSettings, utils::podman_name};

use super::define::define_litterbox;

/// Build a new Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox to build
    name: String,
}

impl Command {
    pub fn run(self) -> Result<()> {
        build_image(&self.name)?;
        build_container(&self.name)?;

        Ok(())
    }
}

fn build_image(lbx_name: &str) -> Result<()> {
    let image_name = match podman::get_image(lbx_name)? {
        Some(details) => {
            let name = details.primary_name()?.to_owned();

            eprintln!("An image for this Litterbox already exists.");
            if Confirm::new("Would you like to rebuild the image?")
                .with_default(true)
                .prompt()?
            {
                eprintln!("The image will now be rebuilt!");
            } else {
                eprintln!("The existing image will be re-used!");
                return Ok(());
            }

            name
        }

        None => podman_name(lbx_name),
    };

    let dockerfile_path = files::dockerfile_path(lbx_name)?;

    if !dockerfile_path.exists() {
        info!("{dockerfile_path:?} does not exist.");
        // Ask the user right away for convenience. They can always CTRL + C
        define_litterbox(lbx_name)?;
    }

    podman::build_image(lbx_name, &image_name, &dockerfile_path)
}

fn build_container(lbx_name: &str) -> Result<()> {
    let image = podman::get_image(lbx_name)?
        .ok_or_else(|| anyhow!("No image found for '{lbx_name}'. Run `litterbox build` first."))?;

    let container_name = match podman::get_container(lbx_name)? {
        Some(details) => {
            let name = details.primary_name()?.to_owned();

            eprintln!("A container for this Litterbox already exists.");
            if Confirm::new("Would you like to replace this container?")
                .with_default(true)
                .prompt()?
            {
                name
            } else {
                return Err(anyhow!("Cannot build without replacing container"));
            }
        }

        None => podman_name(lbx_name),
    };

    let settings = LitterboxSettings::load_or_prompt(lbx_name)?;
    podman::create_container(lbx_name, &container_name, &image.id, &settings)
}
