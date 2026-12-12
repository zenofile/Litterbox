use crate::keys::Keys;
use anyhow::Result;
use clap::Args;

/// Attach an existing key to a Litterbox
#[derive(Args, Debug)]
pub struct Command {
    /// The name of the key
    key_name: String,

    /// The name of the Litterbox
    litterbox_name: String,

    /// Do not prompt for confirmation when this Litterbox uses this key
    #[arg(long)]
    no_confirm: bool,
}

impl Command {
    pub fn run(self, mut keys: Keys) -> Result<()> {
        keys.attach(&self.key_name, &self.litterbox_name, self.no_confirm)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::FromArgMatches;

    fn parse(args: &[&str]) -> Command {
        let mut command = clap::Command::new("attach");
        command = <Command as clap::Args>::augment_args(command);
        let matches = command
            .try_get_matches_from(args)
            .expect("arguments should parse");

        Command::from_arg_matches(&matches).expect("arguments should convert")
    }

    #[test]
    fn no_confirm_defaults_to_false() {
        let command = parse(&["attach", "mykey", "mybox"]);

        assert_eq!(command.key_name, "mykey");
        assert_eq!(command.litterbox_name, "mybox");
        assert!(!command.no_confirm);
    }

    #[test]
    fn no_confirm_flag_parses() {
        let command = parse(&["attach", "mykey", "mybox", "--no-confirm"]);

        assert_eq!(command.key_name, "mykey");
        assert_eq!(command.litterbox_name, "mybox");
        assert!(command.no_confirm);
    }
}
