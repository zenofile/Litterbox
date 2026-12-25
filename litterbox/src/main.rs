use clap::Parser;
use std::process::ExitCode;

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

fn main() -> ExitCode {
    let args = Args::parse();
    shared::logging::init();
    match args.command.run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::FAILURE
        }
    }
}
