use anyhow::{Context, Result, anyhow, ensure};
use log::{debug, info};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use shared::entrypoint::CONTAINER_HOME;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

const PREP_HOME_SCRIPT: &str = "/prep-home.sh";
const HOME_BUILT_MARKER: &str = ".home-built";
const HOME_BUILT_LOCK: &str = ".home-built.lock";

pub fn setup_home() -> Result<()> {
    setup_home_with(Path::new(CONTAINER_HOME), Path::new(PREP_HOME_SCRIPT))
}

fn lock_exclusive(file: File, lock_path: &Path) -> Result<Flock<File>> {
    let mut file = file;
    loop {
        match Flock::lock(file, FlockArg::LockExclusive) {
            Ok(locked) => return Ok(locked),
            Err((returned, Errno::EINTR)) => file = returned,
            Err((_, cause)) => {
                return Err(anyhow!(
                    "Failed to lock home initialization file {}: {cause}",
                    lock_path.display()
                ));
            }
        }
    }
}

fn setup_home_with(home: &Path, prep_script: &Path) -> Result<()> {
    let marker = home.join(HOME_BUILT_MARKER);

    if marker.exists() {
        debug!("Home already built; skipping.");
        return Ok(());
    }

    let lock_path = home.join(HOME_BUILT_LOCK);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("Opening {}", lock_path.display()))?;
    let _lock_guard = lock_exclusive(lock_file, &lock_path)?;

    if marker.exists() {
        debug!("Home already built by another session; skipping.");
        let _ = fs::remove_file(&lock_path);
        return Ok(());
    }

    info!("Building home for the first time");

    match Command::new(prep_script).env("HOME", home).status() {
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
    let _ = fs::remove_file(&lock_path);
    info!("Home built!");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lbx-init-files-{}-{label}", std::process::id()));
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
        assert!(home.join(HOME_BUILT_MARKER).exists());
        assert!(!home.join(HOME_BUILT_LOCK).exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn setup_home_runs_script_once_with_fixed_home_and_skips_when_marker_exists() {
        let dir = temp_dir("once");
        let home = dir.join("home");
        let ran = dir.join("ran");
        let script = dir.join("prep.sh");
        fs::create_dir_all(&home).unwrap();
        write_script(
            &script,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$HOME\" >> '{}'\n",
                ran.display()
            ),
        );

        setup_home_with(&home, &script).unwrap();
        assert!(home.join(HOME_BUILT_MARKER).exists());
        assert_eq!(
            fs::read_to_string(&ran).unwrap(),
            format!("{}\n", home.display())
        );

        // Second invocation skips the script.
        setup_home_with(&home, &script).unwrap();
        assert_eq!(
            fs::read_to_string(&ran).unwrap(),
            format!("{}\n", home.display())
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn setup_home_serializes_concurrent_first_entries() {
        let dir = temp_dir("concurrent");
        let home = dir.join("home");
        let ran = dir.join("ran");
        let script = dir.join("prep.sh");
        fs::create_dir_all(&home).unwrap();
        write_script(
            &script,
            &format!("#!/bin/sh\nsleep 0.1\necho x >> '{}'\n", ran.display()),
        );

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let barrier = Arc::clone(&barrier);
            let home = home.clone();
            let script = script.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                setup_home_with(&home, &script).unwrap();
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }

        assert!(home.join(HOME_BUILT_MARKER).exists());
        assert_eq!(
            fs::read_to_string(&ran).unwrap(),
            "x\n",
            "prep script must only run once across concurrent first entries"
        );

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
        assert!(!home.join(HOME_BUILT_MARKER).exists());

        fs::remove_dir_all(&dir).unwrap();
    }
}
