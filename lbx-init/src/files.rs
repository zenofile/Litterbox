use anyhow::{Context, Result, ensure};
use log::{debug, info};
use std::env;
use std::fs::File;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

const PREP_HOME_SCRIPT: &str = "/prep-home.sh";

pub fn setup_home() -> Result<()> {
    let home = env::var("HOME")
        .map(PathBuf::from)
        .context("HOME environment variable is not set")?;

    setup_home_with(&home, Path::new(PREP_HOME_SCRIPT))
}

fn setup_home_with(home: &Path, prep_script: &Path) -> Result<()> {
    let marker = home.join(".home-built");

    if marker.exists() {
        debug!("Home already built; skipping.");
        return Ok(());
    }

    info!("Building home for the first time");

    match Command::new(prep_script).status() {
        Ok(status) => {
            ensure!(
                status.success(),
                "{} exited with {status}",
                prep_script.display()
            );
        }
        Err(cause) if cause.kind() == ErrorKind::NotFound => {
            // The script is optional.
        }
        Err(cause) => {
            return Err(cause).with_context(|| format!("Running {}", prep_script.display()));
        }
    }

    File::create(&marker).context("Creating .home-built marker")?;
    info!("Home built!");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("lbx-init-files-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn setup_home_succeeds_when_prep_script_is_missing() {
        let dir = temp_dir("missing");
        let home = dir.join("home");
        fs::create_dir_all(&home).unwrap();

        setup_home_with(&home, &dir.join("does-not-exist.sh")).unwrap();
        assert!(home.join(".home-built").exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn setup_home_runs_script_once_and_skips_when_marker_exists() {
        let dir = temp_dir("once");
        let home = dir.join("home");
        let ran = dir.join("ran");
        let script = dir.join("prep.sh");
        fs::create_dir_all(&home).unwrap();
        write_script(
            &script,
            &format!("#!/bin/sh\necho x >> '{}'\n", ran.display()),
        );

        setup_home_with(&home, &script).unwrap();
        assert!(home.join(".home-built").exists());
        assert_eq!(fs::read_to_string(&ran).unwrap(), "x\n");

        // Second invocation skips the script.
        setup_home_with(&home, &script).unwrap();
        assert_eq!(fs::read_to_string(&ran).unwrap(), "x\n");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn setup_home_fails_and_omits_marker_when_prep_script_fails() {
        let dir = temp_dir("fail");
        let home = dir.join("home");
        let script = dir.join("prep.sh");
        fs::create_dir_all(&home).unwrap();
        write_script(&script, "#!/bin/sh\nexit 1\n");

        let err = setup_home_with(&home, &script).unwrap_err();
        assert!(err.to_string().contains("exited with"));
        assert!(!home.join(".home-built").exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
