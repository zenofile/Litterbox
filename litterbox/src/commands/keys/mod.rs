use crate::keys::Keys;
use anyhow::Result;
use clap::Subcommand;

mod attach;
mod change_password;
mod delete;
mod detach;
mod export;
mod generate;
mod import;
mod list;
mod print;

/// Manage SSH keys that can be exposed to Litterboxes
#[derive(Subcommand, Debug)]
pub enum Command {
    Attach(#[clap(flatten)] attach::Command),

    ChangePassword(#[clap(flatten)] change_password::Command),

    Delete(#[clap(flatten)] delete::Command),

    Detach(#[clap(flatten)] detach::Command),

    Export(#[clap(flatten)] export::Command),

    Generate(#[clap(flatten)] generate::Command),

    Import(#[clap(flatten)] import::Command),

    #[clap(visible_alias("ls"))]
    List(#[clap(flatten)] list::Command),

    Print(#[clap(flatten)] print::Command),
}

impl Command {
    pub fn run(self) -> Result<()> {
        match self {
            Command::List(command) => command.run(Keys::load()?),
            Command::Export(command) => command.run(Keys::load()?),
            Command::Print(command) => command.run(Keys::load()?),
            Command::Generate(command) => command.run(Keys::load_for_write()?),
            Command::Import(command) => command.run(Keys::load_for_write()?),
            Command::Delete(command) => command.run(Keys::load_for_write()?),
            Command::Attach(command) => command.run(Keys::load_for_write()?),
            Command::Detach(command) => command.run(Keys::load_for_write()?),
            Command::ChangePassword(command) => command.run(Keys::load_for_write()?),
        }
    }
}
