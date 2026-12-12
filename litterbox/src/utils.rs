use anyhow::{Context, Result, bail, ensure};
use log::trace;
use std::ffi::OsStr;
use std::process::{Command, Output};

pub fn trace_arguments(cmd: &Command) {
    trace!(
        "Will run: {} {}",
        cmd.get_program().to_string_lossy(),
        cmd.get_args().fold(String::new(), |mut acc, arg| {
            acc.push_str(&arg.to_string_lossy());
            acc.push(' ');
            acc
        })
    );
}

pub fn extract_stdout(output: &Output) -> Result<&str> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);

        bail!("Command failed: {stderr}");
    }

    Ok(str::from_utf8(&output.stdout)?)
}

pub fn podman_name(lbx_name: &str) -> String {
    format!("lbx-{lbx_name}")
}

pub fn announce_sudo(reason: &str) {
    eprintln!("Root permissions are required to {reason}. Please enter your password if prompted.");
}

pub fn run_sudo<I, S>(args: I, description: &str) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new("sudo");
    cmd.args(args);
    trace_arguments(&cmd);

    let status = cmd
        .status()
        .with_context(|| format!("Failed to run `{description}`"))?;
    ensure!(status.success(), "`{description}` failed");

    Ok(())
}

/// Run an async future to completion on a dedicated Tokio runtime.
///
/// Only the `daemon` and `enter` commands need Tokio, so creating the runtime
/// on demand avoids startup overhead for other CLI subcommands.
pub fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Runtime::new()
        .expect("Tokio runtime should start")
        .block_on(future)
}
