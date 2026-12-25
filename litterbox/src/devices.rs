use anyhow::{Context, Result, anyhow, bail, ensure};
use log::{debug, info};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, RenameFlags, open, openat, renameat2};
use nix::sys::stat::{Mode, SFlag, fstat, fstatat, major, minor, mkdirat, stat};
use nix::unistd::{getgid, getuid};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    files::{lbx_home_path, validate_lbx_name},
    podman,
    utils::{announce_sudo, run_sudo},
};

static NEXT_STAGING_ID: AtomicU64 = AtomicU64::new(0);

fn device_node_type(mode: SFlag, device_path: &str) -> Result<&'static str> {
    match mode & SFlag::S_IFMT {
        SFlag::S_IFBLK => Ok("b"),
        SFlag::S_IFCHR => Ok("c"),
        _ => bail!("Path {device_path:?} is neither a block nor a character device"),
    }
}

fn resolve_device_rel(device_path: &str) -> Result<PathBuf> {
    let sub_path = device_path
        .strip_prefix("/dev/")
        .with_context(|| format!("Invalid device path: {device_path}"))?;
    let rel = Path::new(sub_path);

    ensure!(
        !sub_path.is_empty()
            && rel
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "Invalid device path: {device_path}"
    );

    Ok(rel.to_path_buf())
}

#[cfg(test)]
fn resolve_device_dest(lbx_home: &Path, device_path: &str) -> Result<PathBuf> {
    Ok(lbx_home.join("dev").join(resolve_device_rel(device_path)?))
}

struct VerifiedDeviceDest {
    parent_fd: OwnedFd,
    file_name: OsString,
    display_path: PathBuf,
}

/// Walk from `lbx_home` through `dev/` and any subdirectories using
/// `openat(..., O_DIRECTORY | O_NOFOLLOW)` so no symlink planted inside the
/// container-writable home directory can redirect device creation.
fn open_verified_dest_parent(lbx_home: &Path, rel: &Path) -> Result<VerifiedDeviceDest> {
    let canonical_home = fs::canonicalize(lbx_home)
        .with_context(|| format!("Failed to resolve Litterbox home {lbx_home:?}"))?;
    ensure!(
        canonical_home.is_dir(),
        "Litterbox home {canonical_home:?} is not a directory"
    );

    let mut current_fd = open(
        &canonical_home,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("Failed to open Litterbox home {canonical_home:?}"))?;
    let mut current_path = canonical_home;

    let file_name = rel
        .file_name()
        .ok_or_else(|| anyhow!("Invalid device path: {rel:?}"))?
        .to_owned();

    let dir_mode = Mode::from_bits_truncate(0o755);
    let parent_components = std::iter::once(OsStr::new("dev")).chain(
        rel.parent()
            .into_iter()
            .flat_map(|p| p.components())
            .filter_map(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            }),
    );

    for component in parent_components {
        current_path.push(component);
        match mkdirat(&current_fd, component, dir_mode) {
            Ok(()) | Err(Errno::EEXIST) => {}
            Err(cause) => {
                return Err(anyhow!(
                    "Failed to create directory {current_path:?}: {cause}"
                ));
            }
        }

        current_fd = match openat(
            &current_fd,
            component,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::ELOOP | Errno::ENOTDIR) => {
                bail!(
                    "Refusing to traverse symlink or non-directory component {current_path:?} \
                     inside Litterbox home"
                );
            }
            Err(cause) => {
                return Err(anyhow!(
                    "Failed to open directory {current_path:?}: {cause}"
                ));
            }
        };
    }

    let display_path = current_path.join(&file_name);
    match fstatat(
        &current_fd,
        file_name.as_os_str(),
        AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => bail!("Device destination {display_path:?} already exists"),
        Err(Errno::ENOENT) => {}
        Err(cause) => {
            return Err(anyhow!(
                "Failed to inspect device destination {display_path:?}: {cause}"
            ));
        }
    }

    Ok(VerifiedDeviceDest {
        parent_fd: current_fd,
        file_name,
        display_path,
    })
}

/// Private temporary directory outside the container's home directory, used to
/// stage device nodes before moving them atomically into the verified dirfd.
struct StagingDir {
    path: PathBuf,
    fd: OwnedFd,
}

impl StagingDir {
    fn create_in(base: &Path) -> Result<Self> {
        let seq = NEXT_STAGING_ID.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!(".lbx-dev-staging-{}-{seq}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .with_context(|| format!("Failed to create staging directory {path:?}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set permissions on {path:?}"))?;

        let fd = match open(
            &path,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(cause) => {
                let _ = fs::remove_dir_all(&path);
                return Err(anyhow!(
                    "Failed to open staging directory {path:?}: {cause}"
                ));
            }
        };

        Ok(Self { path, fd })
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn install_via_staging(
    staging: &StagingDir,
    dest: &VerifiedDeviceDest,
    create_node: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let staged_name = OsStr::new("node");
    let staged_path = staging.path.join(staged_name);

    create_node(&staged_path)?;

    renameat2(
        &staging.fd,
        staged_name,
        &dest.parent_fd,
        dest.file_name.as_os_str(),
        RenameFlags::RENAME_NOREPLACE,
    )
    .map_err(|cause| {
        anyhow!(
            "Failed to move staged device node into {:?}: {cause}",
            dest.display_path
        )
    })
}

fn create_privileged_device_node(
    major_num: u64,
    minor_num: u64,
    dev_type: &str,
    path: &Path,
) -> Result<()> {
    announce_sudo("create a device node");

    let major = major_num.to_string();
    let minor = minor_num.to_string();
    let owner = format!("{}:{}", getuid().as_raw(), getgid().as_raw());

    run_sudo(
        [
            OsStr::new("mknod"),
            OsStr::new("-m"),
            OsStr::new("0600"),
            OsStr::new("--"),
            path.as_os_str(),
            OsStr::new(dev_type),
            OsStr::new(&major),
            OsStr::new(&minor),
        ],
        &format!("sudo mknod {path:?}"),
    )?;

    if let Err(err) = run_sudo(
        [
            OsStr::new("chown"),
            OsStr::new("--no-dereference"),
            OsStr::new("--"),
            OsStr::new(&owner),
            path.as_os_str(),
        ],
        &format!("sudo chown {owner} {path:?}"),
    ) {
        let _ = fs::remove_file(path);
        return Err(err);
    }

    Ok(())
}

pub fn attach_device(lbx_name: &str, device_path: &str) -> Result<PathBuf> {
    let lbx_name = validate_lbx_name(lbx_name)?;
    let lbx_path = lbx_home_path(lbx_name)?;
    debug!("lbx_path: {lbx_path:#?}");
    let rel = resolve_device_rel(device_path)?;

    let metadata = stat(device_path).context("Failed to stat device")?;
    let rdev = metadata.st_rdev;
    let kind = SFlag::from_bits_truncate(metadata.st_mode);

    let major_num = major(rdev);
    let minor_num = minor(rdev);
    let dev_type = device_node_type(kind, device_path)?;

    debug!("Device Path: {device_path}");
    info!("Device Type: {dev_type}, Major: {major_num}, Minor: {minor_num}");

    let dest = open_verified_dest_parent(&lbx_path, &rel)?;
    debug!("Output dir ready: {:?}", dest.display_path);

    // Stage the privileged `mknod` + `chown` inside a private directory outside
    // the container's home (same filesystem) and move it atomically into the
    // verified dirfd. This prevents a running container from racing symlink
    // swaps during `sudo mknod`.
    let staging_base = lbx_path
        .parent()
        .ok_or_else(|| anyhow!("Litterbox home {lbx_path:?} has no parent directory"))?;
    let staging = StagingDir::create_in(staging_base)?;
    let same_fs = fstat(&staging.fd)?.st_dev == fstat(&dest.parent_fd)?.st_dev;

    if same_fs {
        install_via_staging(&staging, &dest, |staged_path| {
            create_privileged_device_node(major_num, minor_num, dev_type, staged_path)
        })?;
    } else {
        // Rare fallback when the Litterbox home is mounted on a separate
        // filesystem from its parent directory. Require the container to be
        // stopped so nothing inside it can race the path after verification.
        ensure!(
            !podman::is_container_running(lbx_name)?,
            "Cannot attach a device while '{lbx_name}' is running because its home directory \
             is on a separate filesystem. Stop the Litterbox and try again."
        );
        create_privileged_device_node(major_num, minor_num, dev_type, &dest.display_path)?;
    }

    Ok(dest.display_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-devices-test-{}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn maps_block_and_char_devices_and_rejects_regular_files() {
        assert_eq!(device_node_type(SFlag::S_IFBLK, "/dev/sda").unwrap(), "b");
        assert_eq!(device_node_type(SFlag::S_IFCHR, "/dev/null").unwrap(), "c");
        assert!(device_node_type(SFlag::S_IFREG, "/dev/regular").is_err());
    }

    #[test]
    fn resolve_device_dest_accepts_nested_dev_paths_and_blocks_traversal() {
        let home = Path::new("/tmp/lbx-home");
        assert_eq!(
            resolve_device_dest(home, "/dev/null").unwrap(),
            PathBuf::from("/tmp/lbx-home/dev/null")
        );
        assert_eq!(
            resolve_device_dest(home, "/dev/snd/pcmC0D0p").unwrap(),
            PathBuf::from("/tmp/lbx-home/dev/snd/pcmC0D0p")
        );

        for invalid in [
            "/etc/passwd",
            "/dev/",
            "/dev/.",
            "/dev/..",
            "/dev/../../etc/evil",
            "/dev/snd/../evil",
            "/dev//null",
        ] {
            assert!(
                resolve_device_dest(home, invalid).is_err(),
                "expected {invalid:?} to be rejected"
            );
        }
    }

    #[test]
    fn open_verified_dest_parent_rejects_symlink_escape_and_existing_targets() {
        let dir = test_dir("symlink");
        let outside = dir.join("outside");
        let home = dir.join("homes/dev");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&home).unwrap();

        // Top-level `dev` symlink pointing outside the Litterbox home is rejected.
        symlink(&outside, home.join("dev")).unwrap();
        let rel = resolve_device_rel("/dev/ttyUSB0").unwrap();
        let err = open_verified_dest_parent(&home, &rel)
            .err()
            .expect("symlink dev/ must be rejected");
        assert!(err.to_string().contains("symlink"), "err: {err}");

        // Replace with real `dev` dir, then plant a nested symlink `dev/snd -> outside`.
        fs::remove_file(home.join("dev")).unwrap();
        fs::create_dir(home.join("dev")).unwrap();
        symlink(&outside, home.join("dev/snd")).unwrap();
        let nested_rel = resolve_device_rel("/dev/snd/pcmC0D0p").unwrap();
        let err = open_verified_dest_parent(&home, &nested_rel)
            .err()
            .expect("nested symlink must be rejected");
        assert!(err.to_string().contains("symlink"), "err: {err}");

        // Existing dangling symlink at the final destination is rejected.
        symlink(outside.join("nonexistent"), home.join("dev/null")).unwrap();
        let null_rel = resolve_device_rel("/dev/null").unwrap();
        let err = open_verified_dest_parent(&home, &null_rel)
            .err()
            .expect("existing target symlink must be rejected");
        assert!(err.to_string().contains("already exists"), "err: {err}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn install_via_staging_moves_into_verified_dirfd_even_if_path_is_swapped() {
        let dir = test_dir("staging-toctou");
        let outside = dir.join("outside");
        let homes = dir.join("homes");
        let home = homes.join("dev");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&home).unwrap();

        let rel = resolve_device_rel("/dev/snd/pcmC0D0p").unwrap();
        let dest = open_verified_dest_parent(&home, &rel).unwrap();

        // Simulate a malicious container swapping `dev` for a symlink to `outside`
        // AFTER parent verification succeeded.
        let moved_dev = dir.join("moved-dev");
        fs::rename(home.join("dev"), &moved_dev).unwrap();
        symlink(&outside, home.join("dev")).unwrap();

        let staging = StagingDir::create_in(&homes).unwrap();
        let staging_path = staging.path.clone();
        install_via_staging(&staging, &dest, |staged| {
            fs::write(staged, b"node-data")?;
            Ok(())
        })
        .unwrap();
        drop(staging);

        // Staging dir is cleaned up, nothing landed in `outside`, and the file
        // landed inside the original verified directory inode.
        assert!(!staging_path.exists());
        assert!(!outside.join("snd/pcmC0D0p").exists());
        assert_eq!(
            fs::read(moved_dev.join("snd/pcmC0D0p")).unwrap(),
            b"node-data"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}
