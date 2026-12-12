use anyhow::{Context, Result};
use log::{debug, info};
use nix::sys::stat::{SFlag, major, minor, stat};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{
    files::lbx_home_path,
    utils::{announce_sudo, run_sudo},
};

fn mknod(major_num: u64, minor_num: u64, dev_type: &str, path: &Path) -> Result<()> {
    announce_sudo("create a device node");

    let major = major_num.to_string();
    let minor = minor_num.to_string();
    run_sudo(
        [
            OsStr::new("mknod"),
            path.as_os_str(),
            OsStr::new(dev_type),
            OsStr::new(&major),
            OsStr::new(&minor),
        ],
        &format!("sudo mknod {path:?}"),
    )
}

pub fn attach_device(lbx_name: &str, device_path: &str) -> Result<PathBuf> {
    let sub_path = device_path
        .strip_prefix("/dev/")
        .with_context(|| format!("Invalid device path: {device_path}"))?;
    debug!("sub_path: {:#?}", sub_path);

    let lbx_path = lbx_home_path(lbx_name)?;
    debug!("lbx_path: {:#?}", lbx_path);
    let dest_path = lbx_path.join("dev").join(sub_path);
    debug!("dest_path: {:#?}", dest_path);

    let metadata = stat(device_path).context("Failed to stat device")?;
    let rdev = metadata.st_rdev;
    let kind = SFlag::from_bits_truncate(metadata.st_mode);

    let major_num = major(rdev);
    let minor_num = minor(rdev);
    let dev_type = match kind {
        t if t.contains(SFlag::S_IFBLK) => "b",
        t if t.contains(SFlag::S_IFCHR) => "c",
        _ => "unknown",
    };

    debug!("Device Path: {}", device_path);
    info!(
        "Device Type: {}, Major: {}, Minor: {}",
        dev_type, major_num, minor_num
    );

    // Ensure that the path for the destination file exists
    let output_dir = dest_path
        .parent()
        .expect("Destination path should have parent.");
    fs::create_dir_all(output_dir).context("Failed to create output directory")?;
    debug!("Output dir ready!");

    mknod(major_num, minor_num, dev_type, &dest_path)?;
    // TODO: maybe we also need to set the owner and permissions
    Ok(dest_path)
}
