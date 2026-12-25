use clap::Subcommand;
use std::process::ExitCode;

mod build;
#[cfg(feature = "gui")]
pub(crate) mod confirm;
mod daemon;
mod define;
mod delete;
mod device;
mod enter;
mod keys;
mod list;
mod settings;

#[derive(Subcommand, Debug)]
pub enum Command {
    Build(#[clap(flatten)] build::Command),

    #[clap(visible_alias("def"))]
    Define(#[clap(flatten)] define::Command),

    #[clap(visible_alias("del"), visible_alias("rm"))]
    Delete(#[clap(flatten)] delete::Command),

    #[clap(visible_alias("dev"))]
    Device(#[clap(flatten)] device::Command),

    Enter(#[clap(flatten)] enter::Command),

    #[clap(visible_alias("ls"))]
    List(#[clap(flatten)] list::Command),

    Settings(#[clap(flatten)] settings::Command),

    #[command(subcommand)]
    Keys(keys::Command),

    #[cfg(feature = "gui")]
    #[clap(hide = true)]
    Confirm(#[clap(flatten)] confirm::Command),

    #[clap(hide = true)]
    Daemon(#[clap(flatten)] daemon::Command),
}

impl Command {
    pub fn run(self) -> anyhow::Result<ExitCode> {
        match self {
            Command::Define(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Build(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::List(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Settings(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Enter(command) => command.run(),
            Command::Delete(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Keys(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Device(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            #[cfg(feature = "gui")]
            Command::Confirm(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
            Command::Daemon(command) => {
                command.run()?;
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}

#[cfg(test)]
pub(super) fn parse_args_for_test<T: clap::Args>(name: &'static str, args: &[&str]) -> T {
    let cmd = T::augment_args(clap::Command::new(name));
    let matches = cmd
        .try_get_matches_from(args)
        .expect("arguments should parse");
    T::from_arg_matches(&matches).expect("arguments should convert")
}
