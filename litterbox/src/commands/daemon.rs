use anyhow::Result;
use clap::Args;
use std::io::{Read, stdin};

use crate::{daemon, utils};

/// Run daemon (for internal use)
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the Litterbox
    name: String,
}

impl Command {
    pub fn run(self) -> Result<()> {
        let mut password = String::new();
        stdin().read_to_string(&mut password)?;
        let password = password.trim_end_matches(['\r', '\n']);

        utils::block_on(daemon::run(&self.name, password))
    }
}
