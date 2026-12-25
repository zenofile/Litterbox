use clap::Parser;
use std::path::Path;
use std::process::ExitCode;

mod commands;
mod files;
mod sandbox;
mod utils;

/// Litterbox container entrypoint (for internal use)
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: commands::Command,
}

fn is_su_invocation(arg0: &str) -> bool {
    let bin_name = Path::new(arg0)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(arg0);
    utils::SU_BINARIES.contains(&bin_name)
}

fn main() -> ExitCode {
    let arg0 = std::env::args().next();

    if let Some(arg0) = arg0.as_deref()
        && is_su_invocation(arg0)
    {
        eprintln!(
            "{arg0:?} is not supported inside this session. Use 'litterbox enter --root NAME' to enter as root."
        );

        return ExitCode::from(1);
    }

    let args = Args::parse();
    shared::logging::init();
    match commands::run(args.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_su_invocations_by_name_or_path() {
        assert!(is_su_invocation("sudo"));
        assert!(is_su_invocation("/usr/bin/sudo"));
        assert!(is_su_invocation("doas"));
        assert!(is_su_invocation("run0"));
        assert!(!is_su_invocation("/lbx-init"));
        assert!(!is_su_invocation("lbx-init"));
    }
}
