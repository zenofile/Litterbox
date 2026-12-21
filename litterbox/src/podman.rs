use anyhow::{Context, Result, anyhow, bail, ensure};
use log::{debug, info, warn};
use nix::unistd::{getgid, getuid};
use serde::{Deserialize, de::DeserializeOwned};
use shared::entrypoint::{
    CONTAINER_HOME, CONTAINER_SHARED_DIR, CONTAINER_USER, CommonEntrypointOptions, EntrypointArgs,
    LBX_INIT_PATH, SESSION_LOCK_PATH,
};
use shared::env::UNCONFINE_LANDLOCK_VAR;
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
    wayland::WaylandSocket,
};

const LABEL_NAME: &str = "work.litterbox.name";
const LABEL_SETTINGS: &str = "work.litterbox.settings";
const LABEL_SHARED: &str = "work.litterbox.shared";
const LABEL_LBX_INIT: &str = "work.litterbox.lbx_init";
const LABEL_WAYLAND_SOCKET: &str = "work.litterbox.wayland_socket";

/// Value of `work.litterbox.shared` when the shared mount has slave propagation enabled.
const SHARED_MOUNT_READY: &str = "ready";

/// Value of `work.litterbox.shared` when the shared mount exists without propagation yet.
const SHARED_MOUNT_CONFIGURED: &str = "configured";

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

    /// Host path of the `lbx-init` binary bind-mounted at `/lbx-init`.
    #[serde(rename = "work.litterbox.lbx_init", default)]
    pub lbx_init: Option<String>,

    /// Host path of the Wayland socket bind-mounted into the container.
    #[serde(rename = "work.litterbox.wayland_socket", default)]
    pub wayland_socket: Option<String>,
}

impl ContainerLabels {
    pub fn matches_settings(&self, settings: &LitterboxSettings) -> bool {
        self.settings.as_deref() == Some(settings.fingerprint().as_str())
    }

    /// Returns `Some(true)` if the recorded `lbx-init` label matches `expected`,
    /// `Some(false)` if it differs, or `None` for legacy containers created
    /// before this label existed.
    pub fn matches_lbx_init(&self, expected: &Path) -> Option<bool> {
        self.lbx_init
            .as_deref()
            .map(|recorded| paths_match(Path::new(recorded), expected))
    }

    pub fn is_shared_ready(&self) -> bool {
        self.shared.as_deref() == Some(SHARED_MOUNT_READY)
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
        first_name(
            &self.names,
            "Litterbox container has more than one name. The first one will be used.",
            || format!("Container for '{}' has no name", self.labels.name),
        )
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
        first_name(
            &self.names,
            "Image for Litterbox had more than one name. The first one will be used.",
            || format!("Image '{}' has no name", self.id),
        )
    }
}

fn first_name<'a>(
    names: &'a [String],
    multi_warn: &str,
    missing_err: impl FnOnce() -> String,
) -> Result<&'a str> {
    if names.len() > 1 {
        warn!("{multi_warn}");
    }

    names
        .first()
        .map(String::as_str)
        .ok_or_else(|| anyhow!(missing_err()))
}

fn take_unique<T>(mut items: Vec<T>, kind: &str, lbx_name: &str) -> Result<Option<T>> {
    match items.len() {
        0 => Ok(None),
        1 => Ok(Some(items.swap_remove(0))),
        _ => bail!("Multiple {kind} found for \"{lbx_name}\""),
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

fn run_podman_args<I, S>(args: I) -> Result<()>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut cmd = Command::new("podman");
    cmd.args(args);
    run_podman(&mut cmd)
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
    let lbx_name = files::validate_lbx_name(lbx_name)?;
    let containers = list_containers(&format!("label={LABEL_NAME}={lbx_name}"))?;
    take_unique(containers, "containers", lbx_name)
}

#[derive(Deserialize, Debug)]
struct InspectContainer {
    #[serde(rename = "Mounts", default)]
    mounts: Vec<InspectMount>,
}

#[derive(Deserialize, Debug)]
struct InspectMount {
    #[serde(rename = "Source", default)]
    source: String,

    #[serde(rename = "Destination", default)]
    destination: String,
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }

    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn parse_lbx_init_mount_source(json: &str) -> Result<Option<PathBuf>> {
    let containers: Vec<InspectContainer> = serde_json::from_str(json)?;
    let source = containers
        .into_iter()
        .next()
        .and_then(|container| {
            container
                .mounts
                .into_iter()
                .find(|mount| mount.destination == LBX_INIT_PATH && !mount.source.is_empty())
        })
        .map(|mount| PathBuf::from(mount.source));

    Ok(source)
}

fn get_container_lbx_init_mount(container_id: &str) -> Result<Option<PathBuf>> {
    let mut cmd = Command::new("podman");
    cmd.args(["inspect", "--format", "json", container_id]);
    trace_arguments(&cmd);
    let output = cmd.output().context("Failed to run podman command")?;
    let stdout = extract_stdout(&output)?;
    parse_lbx_init_mount_source(stdout)
}

/// Returns `true` when `container` is configured to bind-mount `expected` at
/// `/lbx-init`. Uses the container label when present and falls back to
/// `podman inspect` for legacy containers created without the label.
pub fn container_matches_lbx_init(container: &Container, expected: &Path) -> Result<bool> {
    container_matches_lbx_init_with(container, expected, || {
        get_container_lbx_init_mount(&container.id)
    })
}

fn container_matches_lbx_init_with<F>(
    container: &Container,
    expected: &Path,
    inspect_mount: F,
) -> Result<bool>
where
    F: FnOnce() -> Result<Option<PathBuf>>,
{
    if let Some(matches) = container.labels.matches_lbx_init(expected) {
        return Ok(matches);
    }

    Ok(inspect_mount()?
        .as_deref()
        .is_some_and(|mounted| paths_match(mounted, expected)))
}

pub fn is_container_running(lbx_name: &str) -> Result<bool> {
    Ok(get_container(lbx_name)?.is_some_and(|container| container.is_running()))
}

pub fn get_image(lbx_name: &str) -> Result<Option<Image>> {
    let lbx_name = files::validate_lbx_name(lbx_name)?;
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

    take_unique(images, "images", lbx_name)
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
    let lbx_name = files::validate_lbx_name(lbx_name)?;
    let mut cmd = Command::new("podman");
    cmd.args([
        "build",
        "--build-arg",
        &format!("USER={CONTAINER_USER}"),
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
    run_podman_args(["commit", container_id, image_name])?;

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
    let wayland = if settings.expose_wayland {
        let socket = WaylandSocket::from_env()?
            .context("Environment variable WAYLAND_DISPLAY is not defined")?;
        Some(socket)
    } else {
        None
    };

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
    let pipewire_socket = settings
        .expose_pipewire
        .then(files::pipewire_socket_path)
        .transpose()?;
    let dbus_url_opening = settings.dbus_url_opening_enabled();
    let dbus_socket = dbus_url_opening
        .then(|| files::dbus_sock_path(lbx_name))
        .transpose()?;
    if dbus_url_opening {
        files::ensure_dbus_sock_placeholder(lbx_name)?;
    }

    let lbx_init = env::lbx_init_binary_path();

    let mut cmd = Command::new("podman");
    cmd.arg("create");

    cmd.arg("--replace");
    cmd.args(["--entrypoint", &format!("[\"{LBX_INIT_PATH}\", \"wait\"]")]);
    cmd.args(["--env", &format!("HOME={CONTAINER_HOME}")]);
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
    cmd.args(["--hostname", &format!("lbx-{lbx_name}")]);
    cmd.args(["--label", &format!("{LABEL_NAME}={lbx_name}")]);
    cmd.args([
        "--label",
        &format!("{LABEL_SETTINGS}={}", settings.fingerprint()),
    ]);
    if let Some(lbx_init_str) = lbx_init.to_str() {
        cmd.args(["--label", &format!("{LABEL_LBX_INIT}={lbx_init_str}")]);
    }
    if let Some(ref wayland_socket) = wayland
        && let Some(host_path_str) = wayland_socket.host_path.to_str()
    {
        cmd.args([
            "--label",
            &format!("{LABEL_WAYLAND_SOCKET}={host_path_str}"),
        ]);
    }
    cmd.args([
        "--label",
        &format!(
            "{LABEL_SHARED}={}",
            if shared_propagation_ready {
                SHARED_MOUNT_READY
            } else {
                SHARED_MOUNT_CONFIGURED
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
        SESSION_LOCK_PATH,
        Some("ro"),
    );
    push_volume(&mut cmd, &lbx_init, LBX_INIT_PATH, Some("ro"));
    push_volume(
        &mut cmd,
        &ssh_sock_path,
        rt_dir.join("ssh-agent.sock"),
        None,
    );
    push_volume(&mut cmd, &lbx_home_path, CONTAINER_HOME, None);

    // Project directories are bind mounted below this directory on the host
    // and propagate into the container.
    push_volume(
        &mut cmd,
        &lbx_shared_host_path,
        CONTAINER_SHARED_DIR,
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

    append_settings_args(
        &mut cmd,
        settings,
        &rt_dir,
        wayland.as_ref(),
        pipewire_socket.as_deref(),
        dbus_socket.as_deref(),
    )?;

    // It's best to have the image as the final argument
    cmd.arg(image);

    run_podman(&mut cmd)?;

    info!("Created container '{container_name}'.");
    Ok(())
}

fn append_settings_args(
    cmd: &mut Command,
    settings: &LitterboxSettings,
    rt_dir: &Path,
    wayland: Option<&WaylandSocket>,
    pipewire_socket: Option<&Path>,
    dbus_socket: Option<&Path>,
) -> Result<()> {
    if let Some(socket) = wayland {
        debug!("Appending Wayland socket args");
        cmd.args(["--env", "XDG_SESSION_TYPE=wayland"]);
        cmd.args(["--env", &socket.env_arg()]);
        push_volume(cmd, &socket.host_path, socket.container_path(rt_dir), None);
    }

    if let Some(socket) = pipewire_socket {
        debug!("Appending PipeWire socket args");
        push_volume(cmd, socket, rt_dir.join("pipewire-0"), None);
    }

    if let Some(socket) = dbus_socket {
        debug!("Appending filtered session D-Bus proxy args");
        cmd.args([
            "--env",
            &format!(
                "DBUS_SESSION_BUS_ADDRESS=unix:path={}",
                rt_dir.join("bus").to_string_lossy()
            ),
        ]);
        push_volume(cmd, socket, rt_dir.join("bus"), None);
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
        cmd.args(["--env", &format!("{UNCONFINE_LANDLOCK_VAR}=1")]);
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
        for arg in LitterboxSettings::parse_custom_podman_args(custom_args)? {
            cmd.arg(arg);
        }
    }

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
    run_podman_args(["rm", container_id])?;

    info!("Container for Litterbox deleted!");
    Ok(())
}

pub fn remove_image(image_id: &str) -> Result<()> {
    run_podman_args(["image", "rm", image_id])?;

    info!("Image for Litterbox deleted!");
    Ok(())
}

fn build_exec_args(container_id: &str, options: ExecOptions, uid: u32, gid: u32) -> Vec<OsString> {
    let mut args = vec![OsString::from("exec")];

    // Assume -t if we are launching the login shell
    if options.tty || options.opts.command.is_none() {
        args.push(OsString::from("--tty"));
    }

    // Assume -i if we are launching the login shell
    if options.interactive || options.opts.command.is_none() {
        args.push(OsString::from("--interactive"));
    }

    if let Some(workdir) = options.workdir {
        args.push(OsString::from("--workdir"));
        args.push(workdir.into_os_string());
    }

    // We always start as root but drop permissions later if needed
    args.push(OsString::from("--user"));
    args.push(OsString::from("root"));

    for env_var in options.env_vars {
        args.push(OsString::from("--env"));
        args.push(OsString::from(env_var));
    }

    for flag in options.additional_flags {
        args.push(OsString::from(flag));
    }

    args.push(OsString::from(container_id));

    let entrypoint = EntrypointArgs {
        uid,
        gid,
        allow: options.allow_paths,
        opts: options.opts,
    };
    args.extend(entrypoint.to_exec_args());

    args
}

pub async fn exec_entrypoint(container_id: &str, options: ExecOptions) -> Result<()> {
    use tokio::process::Command;

    let mut exec_cmd = Command::new("podman");
    exec_cmd.args(build_exec_args(
        container_id,
        options,
        getuid().as_raw(),
        getgid().as_raw(),
    ));

    trace_arguments(exec_cmd.as_std());
    let mut exec_child = exec_cmd.spawn().context("Failed to run podman command")?;
    debug!("Entering Litterbox...");

    tokio::select! {
        _ = exec_child.wait() => {}
        _ = tokio::signal::ctrl_c() => {
            let _ = exec_child.kill().await;
            let _ = exec_child.wait().await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::NetworkMode;
    use shared::entrypoint::WaitBehaviour;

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
            lbx_init: None,
            wayland_socket: None,
        };
        assert!(!legacy.is_shared_configured());
        assert!(!legacy.is_shared_ready());

        let configured = ContainerLabels {
            name: "dev".into(),
            settings: None,
            shared: Some(SHARED_MOUNT_CONFIGURED.into()),
            lbx_init: None,
            wayland_socket: None,
        };
        assert!(configured.is_shared_configured());
        assert!(!configured.is_shared_ready());

        let ready = ContainerLabels {
            name: "dev".into(),
            settings: None,
            shared: Some(SHARED_MOUNT_READY.into()),
            lbx_init: None,
            wayland_socket: None,
        };
        assert!(ready.is_shared_configured());
        assert!(ready.is_shared_ready());
    }

    #[test]
    fn append_settings_args_maps_all_enabled_options() {
        let settings = LitterboxSettings {
            version: 1,
            support_ping: true,
            support_tuntap: true,
            packet_forwarding: true,
            expose_pipewire: true,
            expose_wayland: true,
            keep_groups: true,
            enable_kvm: true,
            expose_kfd: true,
            unconfine_seccomp: true,
            unconfine_landlock: true,
            shm_size_gb: Some(8),
            network_mode: NetworkMode::Pasta,
            custom_podman_args: Some(r#"--cpus 4 --env "FOO=hello world""#.into()),
            confirm_command: None,
            expose_dbus_open_uri: true,
        };
        let wayland = WaylandSocket::resolve(Some(Path::new("/host")), "wayland-0").unwrap();
        let mut cmd = Command::new("podman");
        append_settings_args(
            &mut cmd,
            &settings,
            Path::new("/run/user/1000"),
            Some(&wayland),
            Some(Path::new("/host/pipewire-0")),
            Some(Path::new("/host/dbus.sock")),
        )
        .unwrap();

        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("--env"),
                OsStr::new("XDG_SESSION_TYPE=wayland"),
                OsStr::new("--env"),
                OsStr::new("WAYLAND_DISPLAY=wayland-0"),
                OsStr::new("--volume"),
                OsStr::new("/host/wayland-0:/run/user/1000/wayland-0"),
                OsStr::new("--volume"),
                OsStr::new("/host/pipewire-0:/run/user/1000/pipewire-0"),
                OsStr::new("--env"),
                OsStr::new("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"),
                OsStr::new("--volume"),
                OsStr::new("/host/dbus.sock:/run/user/1000/bus"),
                OsStr::new("--device"),
                OsStr::new("/dev/net/tun"),
                OsStr::new("--cap-add"),
                OsStr::new("NET_ADMIN"),
                OsStr::new("--cap-add"),
                OsStr::new("NET_RAW"),
                OsStr::new("--sysctl"),
                OsStr::new("net.ipv4.ip_forward=1"),
                OsStr::new("--sysctl"),
                OsStr::new("net.ipv6.conf.all.forwarding=1"),
                OsStr::new("--group-add"),
                OsStr::new("keep-groups"),
                OsStr::new("--security-opt"),
                OsStr::new("seccomp=unconfined"),
                OsStr::new("--env"),
                OsStr::new("LBX_UNCONFINE_LANDLOCK=1"),
                OsStr::new("--device"),
                OsStr::new("/dev/kvm"),
                OsStr::new("--device"),
                OsStr::new("/dev/kfd"),
                OsStr::new("--shm-size"),
                OsStr::new("8G"),
                OsStr::new("--cpus"),
                OsStr::new("4"),
                OsStr::new("--env"),
                OsStr::new("FOO=hello world"),
            ]
        );
    }

    #[test]
    fn append_settings_args_rejects_unmatched_quotes_in_custom_podman_args() {
        let settings = LitterboxSettings {
            version: 1,
            support_ping: false,
            support_tuntap: false,
            packet_forwarding: false,
            expose_pipewire: false,
            expose_wayland: false,
            keep_groups: false,
            enable_kvm: false,
            expose_kfd: false,
            unconfine_seccomp: false,
            unconfine_landlock: false,
            shm_size_gb: None,
            network_mode: NetworkMode::Pasta,
            custom_podman_args: Some("--env \"unclosed".into()),
            confirm_command: None,
            expose_dbus_open_uri: false,
        };
        let mut cmd = Command::new("podman");
        assert!(
            append_settings_args(
                &mut cmd,
                &settings,
                Path::new("/run/user/1000"),
                None,
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn append_settings_args_omits_wayland_for_headless_container() {
        let settings = LitterboxSettings {
            version: 1,
            support_ping: false,
            support_tuntap: false,
            packet_forwarding: false,
            expose_pipewire: false,
            expose_wayland: false,
            keep_groups: false,
            enable_kvm: false,
            expose_kfd: false,
            unconfine_seccomp: false,
            unconfine_landlock: false,
            shm_size_gb: None,
            network_mode: NetworkMode::Pasta,
            custom_podman_args: None,
            confirm_command: None,
            expose_dbus_open_uri: false,
        };
        let mut cmd = Command::new("podman");
        append_settings_args(
            &mut cmd,
            &settings,
            Path::new("/run/user/1000"),
            None,
            None,
            None,
        )
        .unwrap();

        let args: Vec<_> = cmd.get_args().collect();
        assert!(args.is_empty());
    }

    #[test]
    fn build_exec_args_defaults_tty_and_interactive_only_for_login_shell() {
        let login_args = build_exec_args(
            "cid123",
            ExecOptions {
                interactive: false,
                tty: false,
                workdir: None,
                allow_paths: vec![PathBuf::from(CONTAINER_SHARED_DIR)],
                env_vars: vec!["TERM=xterm".into()],
                additional_flags: vec!["--privileged".into()],
                opts: CommonEntrypointOptions {
                    root: false,
                    wait: WaitBehaviour::Foreground,
                    command: None,
                    args: Vec::new(),
                },
            },
            1000,
            1000,
        );
        assert_eq!(
            login_args,
            vec![
                "exec",
                "--tty",
                "--interactive",
                "--user",
                "root",
                "--env",
                "TERM=xterm",
                "--privileged",
                "cid123",
                "/lbx-init",
                "entrypoint",
                "--uid",
                "1000",
                "--gid",
                "1000",
                "--wait",
                "foreground",
                "--allow",
                "/home/user/shared",
            ]
        );

        let command_args = build_exec_args(
            "cid123",
            ExecOptions {
                interactive: false,
                tty: false,
                workdir: Some(PathBuf::from("/root")),
                allow_paths: Vec::new(),
                env_vars: Vec::new(),
                additional_flags: Vec::new(),
                opts: CommonEntrypointOptions {
                    root: true,
                    wait: WaitBehaviour::Kill,
                    command: Some(OsString::from("ls")),
                    args: vec![OsString::from("-la")],
                },
            },
            1000,
            1000,
        );
        assert_eq!(
            command_args,
            vec![
                "exec",
                "--workdir",
                "/root",
                "--user",
                "root",
                "cid123",
                "/lbx-init",
                "entrypoint",
                "--uid",
                "1000",
                "--gid",
                "1000",
                "--wait",
                "kill",
                "--root",
                "--",
                "ls",
                "-la",
            ]
        );
    }

    #[test]
    fn take_unique_handles_zero_one_and_many() {
        assert_eq!(take_unique::<u32>(vec![], "items", "dev").unwrap(), None);
        assert_eq!(take_unique(vec![7], "items", "dev").unwrap(), Some(7));
        assert!(take_unique(vec![1, 2], "items", "dev").is_err());
    }

    #[test]
    fn parse_lbx_init_mount_source_extracts_matching_destination() {
        let inspect_json = r#"[
            {
                "Id": "da5c6f4e7900",
                "Mounts": [
                    {
                        "Type": "bind",
                        "Source": "/home/strom/.local/share/litterbox/homes/agent",
                        "Destination": "/home/user"
                    },
                    {
                        "Type": "bind",
                        "Source": "/home/strom/.local/bin/lbx-init",
                        "Destination": "/lbx-init"
                    }
                ]
            }
        ]"#;

        assert_eq!(
            parse_lbx_init_mount_source(inspect_json).unwrap(),
            Some(PathBuf::from("/home/strom/.local/bin/lbx-init"))
        );
        assert_eq!(parse_lbx_init_mount_source("[]").unwrap(), None);
        assert_eq!(
            parse_lbx_init_mount_source(r#"[{"Mounts": []}]"#).unwrap(),
            None
        );
    }

    #[test]
    fn container_matches_lbx_init_uses_label_or_inspect_fallback() {
        let make_container = |lbx_init: Option<&str>| Container {
            id: "cid123".into(),
            image: "img".into(),
            image_id: "img123".into(),
            names: vec!["litterbox-dev".into()],
            labels: ContainerLabels {
                name: "dev".into(),
                settings: None,
                shared: None,
                lbx_init: lbx_init.map(str::to_string),
                wayland_socket: None,
            },
            state: ContainerState::Exited,
        };

        let expected = Path::new("/usr/local/bin/lbx-init");

        // Matching label short-circuits without calling inspect.
        let matching = make_container(Some("/usr/local/bin/lbx-init"));
        assert!(
            container_matches_lbx_init_with(&matching, expected, || {
                panic!("inspect should not be called when label is present")
            })
            .unwrap()
        );

        // Differing label short-circuits without calling inspect.
        let moved = make_container(Some("/home/strom/.local/bin/lbx-init"));
        assert!(
            !container_matches_lbx_init_with(&moved, expected, || {
                panic!("inspect should not be called when label is present")
            })
            .unwrap()
        );

        // Legacy container without label falls back to inspect.
        let legacy = make_container(None);
        assert!(
            container_matches_lbx_init_with(&legacy, expected, || {
                Ok(Some(PathBuf::from("/usr/local/bin/lbx-init")))
            })
            .unwrap()
        );
        assert!(
            !container_matches_lbx_init_with(&legacy, expected, || {
                Ok(Some(PathBuf::from("/home/strom/.local/bin/lbx-init")))
            })
            .unwrap()
        );
        assert!(!container_matches_lbx_init_with(&legacy, expected, || Ok(None)).unwrap());
    }

    #[test]
    fn paths_match_handles_symlinks_and_missing_paths() {
        let dir = std::env::temp_dir().join(format!(
            "litterbox-podman-paths-match-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let file_a = dir.join("lbx-init-a");
        let file_b = dir.join("lbx-init-b");
        let link_to_a = dir.join("lbx-init-link");
        let missing = dir.join("lbx-init-missing");
        fs::write(&file_a, b"a").unwrap();
        fs::write(&file_b, b"b").unwrap();
        std::os::unix::fs::symlink(&file_a, &link_to_a).unwrap();

        assert!(paths_match(&missing, &missing));
        assert!(paths_match(&file_a, &link_to_a));
        assert!(!paths_match(&file_a, &file_b));
        assert!(!paths_match(&missing, &file_a));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_settings_args_mounts_absolute_wayland_socket_by_basename() {
        let settings = LitterboxSettings {
            version: 2,
            support_ping: false,
            support_tuntap: false,
            packet_forwarding: false,
            expose_pipewire: false,
            expose_wayland: true,
            keep_groups: false,
            enable_kvm: false,
            expose_kfd: false,
            unconfine_seccomp: false,
            unconfine_landlock: false,
            shm_size_gb: None,
            network_mode: NetworkMode::Pasta,
            custom_podman_args: None,
            confirm_command: None,
            expose_dbus_open_uri: false,
        };
        let wayland = WaylandSocket::resolve(None, "/tmp/custom/compositor-0").unwrap();
        let mut cmd = Command::new("podman");
        append_settings_args(
            &mut cmd,
            &settings,
            Path::new("/run/user/1000"),
            Some(&wayland),
            None,
            None,
        )
        .unwrap();

        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("--env"),
                OsStr::new("XDG_SESSION_TYPE=wayland"),
                OsStr::new("--env"),
                OsStr::new("WAYLAND_DISPLAY=compositor-0"),
                OsStr::new("--volume"),
                OsStr::new("/tmp/custom/compositor-0:/run/user/1000/compositor-0"),
            ]
        );
    }

    #[test]
    fn container_labels_deserializes_optional_wayland_socket() {
        let with_label: ContainerLabels = serde_json::from_str(
            r#"{
                "work.litterbox.name": "dev",
                "work.litterbox.wayland_socket": "/run/user/1000/wayland-1"
            }"#,
        )
        .unwrap();
        assert_eq!(
            with_label.wayland_socket.as_deref(),
            Some("/run/user/1000/wayland-1")
        );

        let without_label: ContainerLabels =
            serde_json::from_str(r#"{"work.litterbox.name": "dev"}"#).unwrap();
        assert_eq!(without_label.wayland_socket, None);
    }
}
