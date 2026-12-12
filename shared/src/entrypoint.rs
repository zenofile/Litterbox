//! Common entrypoint types and container path constants shared between
//! `litterbox` and `lbx-init`.

use clap::{Args, ValueEnum};
use std::{ffi::OsString, fmt::Display, path::PathBuf};

/// Path where the `lbx-init` binary is mounted inside the container.
pub const LBX_INIT_PATH: &str = "/lbx-init";

/// Path where the host session lockfile is bind-mounted inside the container.
pub const SESSION_LOCK_PATH: &str = "/session.lock";

/// Default non-root user name inside Litterbox containers.
pub const CONTAINER_USER: &str = "user";

/// Default non-root home directory inside Litterbox containers.
pub const CONTAINER_HOME: &str = "/home/user";

/// Default root home directory inside Litterbox containers.
pub const CONTAINER_ROOT_HOME: &str = "/root";

/// Directory inside the container where dynamically mounted projects appear.
pub const CONTAINER_SHARED_DIR: &str = "/home/user/shared";

#[derive(Args, Debug, PartialEq, Eq)]
pub struct CommonEntrypointOptions {
    /// Run as root instead of dropping privileges.
    #[arg(long, default_value_t = false)]
    pub root: bool,

    /// Specify what to do with background processes.
    #[arg(long, value_enum, default_value_t = Default::default())]
    pub wait: WaitBehaviour,

    /// The command to execute with the login shell.
    pub command: Option<OsString>,

    /// Additional arguments to pass to COMMAND.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<OsString>,
}

/// Complete CLI contract for invoking `/lbx-init entrypoint` inside the container.
///
/// Shared by `litterbox` (which serializes it via [`Self::to_exec_args`]) and
/// `lbx-init` (which parses it via `clap`).
#[derive(Args, Debug, PartialEq, Eq)]
pub struct EntrypointArgs {
    /// The UID to drop to if dropping privileges
    #[arg(long)]
    pub uid: u32,

    /// The GID to drop to if dropping privileges
    #[arg(long)]
    pub gid: u32,

    /// Additional paths to allow access to (internal use)
    #[arg(long = "allow", value_name = "PATH")]
    pub allow: Vec<PathBuf>,

    #[clap(flatten)]
    pub opts: CommonEntrypointOptions,
}

impl EntrypointArgs {
    /// Serialize the full `/lbx-init entrypoint ...` command arguments for `podman exec`.
    pub fn to_exec_args(&self) -> Vec<OsString> {
        let mut args = vec![
            OsString::from(LBX_INIT_PATH),
            OsString::from("entrypoint"),
            OsString::from("--uid"),
            OsString::from(self.uid.to_string()),
            OsString::from("--gid"),
            OsString::from(self.gid.to_string()),
            OsString::from("--wait"),
            OsString::from(self.opts.wait.to_string()),
        ];

        for path in &self.allow {
            args.push(OsString::from("--allow"));
            args.push(path.as_os_str().to_os_string());
        }

        if self.opts.root {
            args.push(OsString::from("--root"));
        }

        if let Some(command) = &self.opts.command {
            args.push(OsString::from("--"));
            args.push(command.clone());
            args.extend(self.opts.args.iter().cloned());
        }

        args
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum WaitBehaviour {
    /// Wait for background processes to exit.
    #[default]
    Foreground,
    /// Background processes will continue in the background.
    Background,
    /// Request background processes to exit within 10 seconds, after which kill
    /// them.
    Kill,
}

impl Display for WaitBehaviour {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_possible_value()
            .expect("there are no skipped variants")
            .get_name()
            .fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::FromArgMatches;

    fn parse_entrypoint(args: &[OsString]) -> EntrypointArgs {
        assert_eq!(args[0], LBX_INIT_PATH);
        assert_eq!(args[1], "entrypoint");

        let cmd = <EntrypointArgs as clap::Args>::augment_args(clap::Command::new("entrypoint"));
        let matches = cmd
            .try_get_matches_from(&args[1..])
            .expect("serialized entrypoint args should parse");
        EntrypointArgs::from_arg_matches(&matches).expect("matches should convert")
    }

    #[test]
    fn entrypoint_args_round_trip_basic() {
        let original = EntrypointArgs {
            uid: 1000,
            gid: 1000,
            allow: Vec::new(),
            opts: CommonEntrypointOptions {
                root: false,
                wait: WaitBehaviour::Foreground,
                command: None,
                args: Vec::new(),
            },
        };

        let serialized = original.to_exec_args();
        assert_eq!(parse_entrypoint(&serialized), original);
    }

    #[test]
    fn entrypoint_args_round_trip_with_mounts_root_and_hyphen_command_args() {
        let original = EntrypointArgs {
            uid: 1001,
            gid: 1002,
            allow: vec![
                PathBuf::from(CONTAINER_SHARED_DIR),
                PathBuf::from("/home/user/shared/my project"),
            ],
            opts: CommonEntrypointOptions {
                root: true,
                wait: WaitBehaviour::Kill,
                command: Some(OsString::from("ls")),
                args: vec![OsString::from("-la"), OsString::from("--root")],
            },
        };

        let serialized = original.to_exec_args();
        assert_eq!(parse_entrypoint(&serialized), original);
    }
}
