use crate::keys::Keys;
use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

/// Export a private key in unencrypted OpenSSH format
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the key
    key_name: String,
    /// The destination file path
    path: PathBuf,
}

impl Command {
    pub fn run(self, keys: Keys) -> Result<()> {
        keys.export(&self.key_name, &self.path)?;
        Ok(())
    }
}
