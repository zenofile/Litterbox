use anyhow::{Context, Result, bail, ensure};
use log::{debug, info};
use nix::sys::stat::{SFlag, major, minor, stat};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use crate::{
    files::{ensure_parent_dir, lbx_home_path},
    utils::{announce_sudo, run_sudo},
};

fn device_node_type(mode: SFlag, device_path: &str) -> Result<&'static str> {
    match mode & SFlag::S_IFMT {
        SFlag::S_IFBLK => Ok("b"),
        SFlag::S_IFCHR => Ok("c"),
        _ => bail!("Path {device_path:?} is neither a block nor a character device"),
    }
}

fn resolve_device_dest(lbx_home: &Path, device_path: &str) -> Result<PathBuf> {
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

    Ok(lbx_home.join("dev").join(rel))
}

fn mknod(major_num: u64, minor_num: u64, dev_type: &str, path: &Path) -> Result<()> {
    announce_sudo("create a device node");

    let major = major_num.to_string();
    let minor = minor_num.to_string();
    run_sudo(
        [
            OsStr::new("mknod"),
            OsStr::new("--"),
            path.as_os_str(),
            OsStr::new(dev_type),
            OsStr::new(&major),
            OsStr::new(&minor),
        ],
        &format!("sudo mknod {path:?}"),
    )
}

pub fn attach_device(lbx_name: &str, device_path: &str) -> Result<PathBuf> {
    let lbx_path = lbx_home_path(lbx_name)?;
    debug!("lbx_path: {lbx_path:#?}");
    let dest_path = resolve_device_dest(&lbx_path, device_path)?;
    debug!("dest_path: {dest_path:#?}");

    let metadata = stat(device_path).context("Failed to stat device")?;
    let rdev = metadata.st_rdev;
    let kind = SFlag::from_bits_truncate(metadata.st_mode);

    let major_num = major(rdev);
    let minor_num = minor(rdev);
    let dev_type = device_node_type(kind, device_path)?;

    debug!("Device Path: {device_path}");
    info!("Device Type: {dev_type}, Major: {major_num}, Minor: {minor_num}");

    ensure_parent_dir(&dest_path)?;
    debug!("Output dir ready!");

    mknod(major_num, minor_num, dev_type, &dest_path)?;
    // TODO: maybe we also need to set the owner and permissions
    Ok(dest_path)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
