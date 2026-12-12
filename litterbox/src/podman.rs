use anyhow::{Context, Result, anyhow, bail, ensure};
use log::{debug, info, warn};
use nix::unistd::{getgid, getuid};
use serde::{Deserialize, de::DeserializeOwned};
use shared::entrypoint::CommonEntrypointOptions;
use std::{
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use crate::{
    env, files, mounts,
    settings::LitterboxSettings,
    utils::{extract_stdout, trace_arguments},
};

const LBX_USER: &str = "user";
const LABEL_NAME: &str = "work.litterbox.name";
const LABEL_SETTINGS: &str = "work.litterbox.settings";
const LABEL_SHARED: &str = "work.litterbox.shared";

/// Represents the GPU device configuration for the container
enum GpuDevice {
    /// Standard Linux GPU device at /dev/dri
    Dri,
    /// WSL2 DirectX device at /dev/dxg
    Dxg,
}

impl GpuDevice {
    /// Detects the available GPU device based on what exists on the system
    fn try_detect() -> Option<Self> {
        if Path::new("/dev/dri").exists() {
            debug!("/dev/dri available");
            Some(Self::Dri)
        } else if Path::new("/dev/dxg").exists() {
            debug!("/dev/dxg available (WSL)");
            Some(Self::Dxg)
        } else {
            None
        }
    }

    fn device_path(&self) -> &'static str {
        match self {
            GpuDevice::Dri => "/dev/dri",
            GpuDevice::Dxg => "/dev/dxg",
        }
    }

    fn volume_mount(&self) -> &'static str {
        match self {
            GpuDevice::Dri => "/dev/dri:/dev/dri",
            GpuDevice::Dxg => "/dev/dxg:/dev/dxg",
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct ContainerLabels {
    #[serde(rename = "work.litterbox.name")]
    pub name: String,

    /// Fingerprint of the settings this container was created with.
    #[serde(rename = "work.litterbox.settings", default)]
    pub settings: Option<String>,

    /// Set when the container was created with the shared mount used for
    /// dynamically mounted project directories.
    #[serde(rename = "work.litterbox.shared", default)]
    pub shared: Option<String>,
}

impl ContainerLabels {
    pub fn matches_settings(&self, settings: &LitterboxSettings) -> bool {
        self.settings.as_deref() == Some(settings.fingerprint().as_str())
    }

    pub fn is_shared_ready(&self) -> bool {
        self.shared.as_deref() == Some(mounts::SHARED_MOUNT_LABEL)
    }

    pub fn is_shared_configured(&self) -> bool {
        self.shared.is_some()
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
// https://github.com/containers/podman/blob/0eeff22607b98f312b655f01a4f29b5da2553330/libpod/define/containerstate.go#L39-L70
pub enum ContainerState {
    Created,
    Initialized,
    Running,
    Stopped,
    Paused,
    Exited,
    Removing,
    Stopping,
    Unknown,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Container {
    #[serde(rename = "Id")]
    pub id: String,

    #[serde(rename = "Image")]
    pub image: String,

    #[serde(rename = "ImageID")]
    pub image_id: String,

    #[serde(rename = "Names")]
    pub names: Vec<String>,

    #[serde(rename = "Labels")]
    pub labels: ContainerLabels,

    #[serde(rename = "State")]
    pub state: ContainerState,
}

impl Container {
    pub fn is_running(&self) -> bool {
        self.state == ContainerState::Running
    }

    pub fn primary_name(&self) -> Result<&str> {
        if self.names.len() > 1 {
            warn!("Litterbox container has more than one name. The first one will be used.");
        }

        self.names
            .first()
            .map(String::as_str)
            .ok_or_else(|| anyhow!("Container for '{}' has no name", self.labels.name))
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Image {
    #[serde(rename = "Id")]
    pub id: String,

    #[serde(rename = "Names")]
    #[serde(default)]
    pub names: Vec<String>,
}

impl Image {
    pub fn primary_name(&self) -> Result<&str> {
        if self.names.len() > 1 {
            warn!("Image for Litterbox had more than one name. The first one will be used.");
        }

        self.names
            .first()
            .map(String::as_str)
            .ok_or_else(|| anyhow!("Image '{}' has no name", self.id))
    }
}

pub struct ExecOptions {
    pub interactive: bool,
    pub tty: bool,
    pub workdir: Option<PathBuf>,
    pub allow_paths: Vec<PathBuf>,
    pub env_vars: Vec<String>,
    pub additional_flags: Vec<String>,
    pub opts: CommonEntrypointOptions,
}

fn podman_json<T: DeserializeOwned>(args: &[&str]) -> Result<T> {
    let mut cmd = Command::new("podman");
    cmd.args(args);
    trace_arguments(&cmd);
    let output = cmd.output().context("Failed to run podman command")?;
    let stdout = extract_stdout(&output)?;
    Ok(serde_json::from_str(stdout)?)
}

fn run_podman(cmd: &mut Command) -> Result<()> {
    trace_arguments(cmd);
    let child = cmd.spawn().context("Failed to run podman command")?;
    wait_for_podman(child)
}

fn list_containers(filter: &str) -> Result<Vec<Container>> {
    podman_json(&["ps", "--all", "--format", "json", "--filter", filter])
}

fn push_volume(
    cmd: &mut Command,
    host: impl AsRef<OsStr>,
    container: impl AsRef<OsStr>,
    options: Option<&str>,
) {
    let mut spec = OsString::from(host.as_ref());
    spec.push(":");
    spec.push(container.as_ref());
    if let Some(opts) = options {
        spec.push(":");
        spec.push(opts);
    }

    cmd.arg("--volume").arg(spec);
}

pub fn get_containers() -> Result<Vec<Container>> {
    list_containers(&format!("label={LABEL_NAME}"))
}

pub fn get_container(lbx_name: &str) -> Result<Option<Container>> {
    let mut containers = list_containers(&format!("label={LABEL_NAME}={lbx_name}"))?;

    match containers.len() {
        0 => Ok(None),
        1 => Ok(Some(containers.swap_remove(0))),
        _ => bail!("Multiple containers found for \"{lbx_name}\""),
    }
}

pub fn is_container_running(lbx_name: &str) -> Result<bool> {
    let containers = list_containers(&format!("label={LABEL_NAME}={lbx_name}"))?;

    Ok(containers.first().is_some_and(Container::is_running))
}

pub fn get_image(lbx_name: &str) -> Result<Option<Image>> {
    let filter = format!("label={LABEL_NAME}={lbx_name}");
    let mut images: Vec<Image> = podman_json(&[
        "image",
        "ls",
        "--all",
        "--format",
        "json",
        "--filter",
        &filter,
        "--filter",
        // Avoid dangling images that are left behind when an image gets
        // rebuilt.
        "dangling=false",
    ])?;

    // `podman image ls --all` also reports untagged images, such as the
    // parents left behind by `podman commit`. They inherit the Litterbox label
    // but must not be mistaken for the image that belongs to this Litterbox.
    images.retain(|image| !image.names.is_empty());

    match images.len() {
        0 => Ok(None),
        1 => Ok(Some(images.swap_remove(0))),
        _ => bail!("Multiple images found for \"{lbx_name}\""),
    }
}

/// Ensure the host-side prerequisites for creating a container exist.
///
/// This runs before an existing container is committed or replaced so that a
/// failed re-creation leaves the old container untouched.
pub fn validate_container_prerequisites() -> Result<()> {
    let lbx_init = env::lbx_init_binary_path();
    ensure!(
        lbx_init.is_file(),
        "The lbx-init binary was not found at {}. Build lbx-init before running this command.",
        lbx_init.display()
    );

    Ok(())
}

pub fn build_image(lbx_name: &str, image_name: &str, dockerfile_path: &Path) -> Result<()> {
    let mut cmd = Command::new("podman");
    cmd.args([
        "build",
        "--build-arg",
        &format!("USER={LBX_USER}"),
        "--build-arg",
        &format!("UID={}", getuid().as_raw()),
        "--build-arg",
        &format!("GID={}", getgid().as_raw()),
        "--tag",
        image_name,
        "--label",
        &format!("{LABEL_NAME}={lbx_name}"),
        "--file",
    ]);
    cmd.arg(dockerfile_path);
    run_podman(&mut cmd)?;

    info!("Built image named {image_name}.");
    Ok(())
}

/// Commit the container's filesystem to `image_name` so that changes made
/// inside the container survive the re-creation needed to apply new settings.
pub fn commit_container(container_id: &str, image_name: &str) -> Result<()> {
    let mut cmd = Command::new("podman");
    cmd.args(["commit", container_id, image_name]);
    run_podman(&mut cmd)?;

    info!("Committed container state to '{image_name}'.");
    Ok(())
}

/// Create (or replace) the podman container for a Litterbox using the given
/// settings.
///
/// The caller is responsible for preserving anything that must survive the
/// replacement (e.g. by committing the container to its image first).
pub fn create_container(
    lbx_name: &str,
    container_name: &str,
    image: &str,
    settings: &LitterboxSettings,
) -> Result<()> {
    validate_container_prerequisites()?;
    // --userns=keep-id is used, so this is fine to be used in the container.
    let uid = getuid();

    let rt_dir = PathBuf::from(format!("/run/user/{uid}"));
    let wayland_display = env::wayland_display()?;
    let host_rt_dir = env::xdg_runtime_dir()?;

    let lbx_home_path = files::lbx_home_path(lbx_name)?;
    fs::create_dir_all(&lbx_home_path).context("Failed to create litterbox home directory")?;

    // The home directory is mounted over the image's home, so the target for
    // the shared mount must exist inside the home directory itself.
    fs::create_dir_all(lbx_home_path.join("shared"))
        .context("Failed to create shared directory in the Litterbox home")?;

    let lbx_shared_host_path = mounts::shared_dir(lbx_name)?;
    let shared_propagation_ready = mounts::propagation_ready(&lbx_shared_host_path)
        .context("Failed to inspect mount propagation for the Litterbox mount directory")?;

    // podman needs these bind-mount sources to exist before the container is
    // created. Existing files/sockets are left untouched.
    files::ensure_ssh_sock_placeholder(lbx_name)?;
    files::ensure_session_lock_file(lbx_name)?;

    let ssh_sock_path = files::ssh_sock_path(lbx_name)?;
    let session_lock_file_path = files::session_lock_path(lbx_name)?;

    let mut cmd = Command::new("podman");
    cmd.arg("create");

    cmd.arg("--replace");
    cmd.args(["--entrypoint", "[\"/lbx-init\", \"wait\"]"]);
    cmd.args(["--env", &format!("HOME=/home/{LBX_USER}")]);
    // Allow user to specify RUST_LOG to litterbox internal commands. Useful for
    // development and for debugging.
    cmd.args(["--env", "RUST_LOG"]);
    cmd.args([
        "--env",
        &format!("SSH_AUTH_SOCK={}/ssh-agent.sock", rt_dir.to_string_lossy()),
    ]);
    cmd.args([
        "--env",
        &format!("XDG_RUNTIME_DIR={}", rt_dir.to_string_lossy()),
    ]);
    cmd.args(["--env", "XDG_SESSION_TYPE=wayland"]);
    cmd.args(["--env", &format!("WAYLAND_DISPLAY={wayland_display}")]);
    cmd.args(["--hostname", &format!("lbx-{lbx_name}")]);
    cmd.args(["--label", &format!("{LABEL_NAME}={lbx_name}")]);
    cmd.args([
        "--label",
        &format!("{LABEL_SETTINGS}={}", settings.fingerprint()),
    ]);
    cmd.args([
        "--label",
        &format!(
            "{LABEL_SHARED}={}",
            if shared_propagation_ready {
                mounts::SHARED_MOUNT_LABEL
            } else {
                mounts::SHARED_MOUNT_CONFIGURED
            }
        ),
    ]);
    cmd.args(["--name", container_name]);
    cmd.args(["--network", settings.network_mode.podman_args()]);
    cmd.args(["--security-opt", "label=disable"]);
    cmd.args(["--userns", "keep-id"]);

    // The `wait` command uses it to know when it can exit.
    push_volume(
        &mut cmd,
        &session_lock_file_path,
        "/session.lock",
        Some("ro"),
    );
    push_volume(
        &mut cmd,
        env::lbx_init_binary_path(),
        "/lbx-init",
        Some("ro"),
    );
    push_volume(
        &mut cmd,
        &ssh_sock_path,
        rt_dir.join("ssh-agent.sock"),
        None,
    );
    push_volume(
        &mut cmd,
        host_rt_dir.join(&wayland_display),
        rt_dir.join(&wayland_display),
        None,
    );
    push_volume(&mut cmd, &lbx_home_path, format!("/home/{LBX_USER}"), None);

    // Project directories are bind mounted below this directory on the host
    // and propagate into the container.
    push_volume(
        &mut cmd,
        &lbx_shared_host_path,
        mounts::CONTAINER_SHARED_DIR,
        Some(if shared_propagation_ready {
            "ro,rslave"
        } else {
            "ro"
        }),
    );

    match GpuDevice::try_detect() {
        Some(dev) => {
            debug!("Appending GPU device args for '{}'", dev.device_path());
            cmd.args(["--volume", dev.volume_mount()]);
            cmd.args(["--device", dev.device_path()]);
        }

        None => {
            warn!("No GPU device found! GPU acceleration will not be available in the Litterbox.")
        }
    }

    if settings.expose_pipewire {
        debug!("Appending PipeWire socket args");
        push_volume(
            &mut cmd,
            files::pipewire_socket_path()?,
            rt_dir.join("pipewire-0"),
            None,
        );
    }

    if settings.support_tuntap {
        debug!("Appending TUN/TAP args");
        cmd.args(["--device", "/dev/net/tun"]);
        cmd.args(["--cap-add", "NET_ADMIN"]);
    }

    if settings.support_ping {
        debug!("Appending ping args");
        cmd.args(["--cap-add", "NET_RAW"]);
    }

    if settings.packet_forwarding {
        debug!("Appending packet forwarding args");
        cmd.args(["--sysctl", "net.ipv4.ip_forward=1"]);
        cmd.args(["--sysctl", "net.ipv6.conf.all.forwarding=1"]);
    }

    if settings.keep_groups {
        debug!("Appending keep groups args");
        cmd.args(["--group-add", "keep-groups"]);
    }

    if settings.unconfine_seccomp {
        debug!("Disabling seccomp confinement");
        cmd.args(["--security-opt", "seccomp=unconfined"]);
    }

    if settings.unconfine_landlock {
        cmd.args(["--env", "LBX_UNCONFINE_LANDLOCK=1"]);
    }

    if settings.enable_kvm {
        debug!("Appending KVM device args");
        cmd.args(["--device", "/dev/kvm"]);
    }

    if settings.expose_kfd {
        debug!("Appending KFD device args");
        cmd.args(["--device", "/dev/kfd"]);
    }

    if let Some(shm_size) = settings.shm_size_gb.map(|gb| format!("{gb}G")) {
        debug!("Appending shm-size args: {shm_size}");
        cmd.args(["--shm-size", &shm_size]);
    }

    if let Some(ref custom_args) = settings.custom_podman_args {
        debug!("Appending custom podman args: {custom_args}");
        for arg in custom_args.split_whitespace() {
            cmd.arg(arg);
        }
    }

    // It's best to have the image as the final argument
    cmd.arg(image);

    run_podman(&mut cmd)?;

    info!("Created container '{container_name}'.");
    Ok(())
}

/// Commit a stopped container's filesystem back to its image and recreate the
/// container with `settings`.
pub fn recreate_container(
    lbx_name: &str,
    container: &Container,
    settings: &LitterboxSettings,
) -> Result<Container> {
    let container_name = container.primary_name()?.to_owned();
    let image = get_image(lbx_name)?.ok_or_else(|| anyhow!("No image found for '{lbx_name}'"))?;
    let image_name = image.primary_name()?.to_owned();

    // Check before committing so that a missing build artifact does not retag
    // the image for nothing.
    validate_container_prerequisites()?;

    // Preserve changes made inside the container (outside the bind-mounted
    // home directory) before the container is replaced.
    commit_container(&container.id, &image_name)?;

    create_container(lbx_name, &container_name, &image_name, settings)?;

    get_container(lbx_name)?.ok_or_else(|| anyhow!("No container found for '{lbx_name}'"))
}

pub fn start_container(container_id: &str) -> Result<()> {
    let mut cmd = Command::new("podman");
    cmd.stdout(Stdio::null());
    cmd.args(["start", container_id]);
    run_podman(&mut cmd)
}

pub fn remove_container(container_id: &str) -> Result<()> {
    let mut cmd = Command::new("podman");
    cmd.args(["rm", container_id]);
    run_podman(&mut cmd)?;

    info!("Container for Litterbox deleted!");
    Ok(())
}

pub fn remove_image(image_id: &str) -> Result<()> {
    let mut cmd = Command::new("podman");
    cmd.args(["image", "rm", image_id]);
    run_podman(&mut cmd)?;

    info!("Image for Litterbox deleted!");
    Ok(())
}

pub async fn exec_entrypoint(container_id: &str, options: ExecOptions) -> Result<()> {
    use tokio::process::Command;

    let mut exec_cmd = Command::new("podman");
    exec_cmd.arg("exec");

    // Assume -t if we are launching the login shell
    if options.tty || options.opts.command.is_none() {
        exec_cmd.arg("--tty");
    }

    // Assume -i if we are launching the login shell
    if options.interactive || options.opts.command.is_none() {
        exec_cmd.arg("--interactive");
    }

    if let Some(workdir) = options.workdir {
        exec_cmd.arg("--workdir").arg(workdir);
    }

    // We always start as root but drop permissions later if needed
    exec_cmd.args(["--user", "root"]);

    for env_var in options.env_vars {
        exec_cmd.args(["--env", &env_var]);
    }

    for flag in options.additional_flags {
        exec_cmd.arg(flag);
    }

    exec_cmd.args([
        container_id,
        "/lbx-init",
        "entrypoint",
        "--uid",
        &getuid().to_string(),
        "--gid",
        &getgid().to_string(),
        "--wait",
        &options.opts.wait.to_string(),
    ]);

    // Mounted project directories live outside the container's home mount, so
    // Landlock needs an explicit rule for each one.
    for path in options.allow_paths {
        exec_cmd.arg("--allow").arg(path);
    }

    // The entrypoint is responsible for dropping root if needed
    if options.opts.root {
        exec_cmd.arg("--root");
    }

    if let Some(command) = options.opts.command {
        exec_cmd.arg("--").arg(command).args(options.opts.args);
    }

    trace_arguments(exec_cmd.as_std());
    let mut exec_child = exec_cmd.spawn().context("Failed to run podman command")?;
    debug!("Entering Litterbox...");

    tokio::select! {
        _ = wait_for_podman_async(&mut exec_child) => {}
        _ = tokio::signal::ctrl_c() => {
            let _ = exec_child.kill().await;
        }
    }

    debug!("Exited Litterbox");

    Ok(())
}

fn wait_for_podman(mut child: Child) -> Result<()> {
    let res = child.wait().context("Failed to run podman command")?;
    ensure!(res.success(), "Podman command failed");
    Ok(())
}

async fn wait_for_podman_async(child: &mut tokio::process::Child) -> Result<()> {
    let res = child.wait().await.context("Failed to run podman command")?;
    ensure!(res.success(), "Podman command failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_volume_formats_with_and_without_options() {
        let mut cmd = Command::new("podman");
        push_volume(&mut cmd, "/host/a", "/container/a", None);
        push_volume(&mut cmd, "/host/b", "/container/b", Some("ro,rslave"));

        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("--volume"),
                OsStr::new("/host/a:/container/a"),
                OsStr::new("--volume"),
                OsStr::new("/host/b:/container/b:ro,rslave"),
            ]
        );
    }

    #[test]
    fn container_labels_helpers_reflect_shared_state() {
        let legacy = ContainerLabels {
            name: "dev".into(),
            settings: None,
            shared: None,
        };
        assert!(!legacy.is_shared_configured());
        assert!(!legacy.is_shared_ready());

        let configured = ContainerLabels {
            name: "dev".into(),
            settings: None,
            shared: Some(mounts::SHARED_MOUNT_CONFIGURED.into()),
        };
        assert!(configured.is_shared_configured());
        assert!(!configured.is_shared_ready());

        let ready = ContainerLabels {
            name: "dev".into(),
            settings: None,
            shared: Some(mounts::SHARED_MOUNT_LABEL.into()),
        };
        assert!(ready.is_shared_configured());
        assert!(ready.is_shared_ready());
    }
}
