use clap::Parser;

mod agent;
mod commands;
mod daemon;
mod dbus_proxy;
mod devices;
mod env;
mod files;
mod keys;
mod mounts;
mod podman;
mod settings;
mod template;
mod utils;
mod wayland;

/// Simple sandbox utility aimed at software development
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: crate::commands::Command,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    shared::logging::init();
    args.command.run()
}
