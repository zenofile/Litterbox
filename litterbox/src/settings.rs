use anyhow::{Context, Result, anyhow};
use inquire::{Confirm, Text};
use inquire_derive::Selectable;
use log::debug;
use serde::{Deserialize, Serialize};
use std::{fmt::Display, path::Path};

use crate::env;
use crate::files::{pipewire_socket_path, read_file, settings_path, write_file};
use crate::wayland::WaylandSocket;

#[derive(Debug, Copy, Clone, Default, Selectable, Serialize, Deserialize, PartialEq)]
pub enum NetworkMode {
    #[default]
    Pasta,
    PastaHostToContainer,
    PastaContainerToHost,
    PastaBidirectional,
    Host,
}

impl NetworkMode {
    fn name(&self) -> &'static str {
        match self {
            NetworkMode::Pasta => "Pasta (isolated user-mode networking stack)",
            NetworkMode::PastaHostToContainer => {
                "Pasta with automatic port forwarding (host to container)"
            }
            NetworkMode::PastaContainerToHost => {
                "Pasta with automatic port forwarding (container to host)"
            }
            NetworkMode::PastaBidirectional => {
                "Pasta with automatic port forwarding (bidirectional)"
            }
            NetworkMode::Host => "Host networking (i.e. NO ISOLATION)",
        }
    }

    pub fn podman_args(&self) -> &'static str {
        match self {
            NetworkMode::Pasta => "pasta",
            NetworkMode::PastaHostToContainer => "pasta:-t,auto,-u,auto",
            NetworkMode::PastaContainerToHost => "pasta:-T,auto,-U,auto",
            NetworkMode::PastaBidirectional => "pasta:-t,auto,-u,auto,-T,auto,-U,auto",
            NetworkMode::Host => "host",
        }
    }
}

impl Display for NetworkMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn default_true() -> bool {
    true
}

/// Bump this whenever a new persisted settings field is added so older
/// settings files are rewritten with the missing defaults on next load.
const CURRENT_SETTINGS_VERSION: u32 = 2;

/// Settings for a Litterbox container, persisted to disk as RON.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LitterboxSettings {
    /// Version of the settings format, used to migrate older files when loaded.
    pub version: u32,

    // Original settings:
    pub support_ping: bool,
    pub support_tuntap: bool,
    pub packet_forwarding: bool,
    pub expose_pipewire: bool,

    // Settings added later which need defaults:
    #[serde(default = "default_true")]
    pub expose_wayland: bool,
    #[serde(default)]
    pub keep_groups: bool,
    #[serde(default)]
    pub enable_kvm: bool,
    #[serde(default)]
    pub expose_kfd: bool,
    #[serde(default)]
    pub unconfine_seccomp: bool,
    #[serde(default)]
    pub unconfine_landlock: bool,
    #[serde(default)]
    pub shm_size_gb: Option<u32>,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub custom_podman_args: Option<String>,
    #[serde(default)]
    pub confirm_command: Option<String>,
    #[serde(default)]
    pub expose_dbus_open_uri: bool,
}

impl LitterboxSettings {
    /// Load existing settings if available, prompt user if they want to change them,
    /// and save the final settings. This is the main entry point for getting settings
    /// during a build.
    pub fn load_or_prompt(lbx_name: &str) -> Result<Self> {
        let existing = Self::load(lbx_name)?;

        let settings = match &existing {
            Some(existing) => {
                if Confirm::new("Would you like to change the settings for this Litterbox?")
                    .with_default(false)
                    .prompt()?
                {
                    Self::prompt(Some(existing))?
                } else {
                    existing.clone()
                }
            }
            None => Self::prompt(None)?,
        };

        settings.save_to_file(lbx_name)?;
        Ok(settings)
    }

    /// Load the settings from disk without prompting. Returns `None` when no
    /// settings file exists yet.
    pub fn load(lbx_name: &str) -> Result<Option<Self>> {
        let path = settings_path(lbx_name)?;
        if !path.exists() {
            debug!("Settings file does not exist for {}", lbx_name);
            return Ok(None);
        }

        let contents = read_file(&path)?;
        let mut settings: Self = ron::from_str(&contents)?;
        if settings.version < CURRENT_SETTINGS_VERSION {
            settings.version = CURRENT_SETTINGS_VERSION;
            if let Err(err) = settings.save_to_file(lbx_name) {
                log::warn!("Failed to rewrite migrated settings for '{lbx_name}': {err:#}");
            }
        }
        Ok(Some(settings))
    }

    /// Parse shell-quoted custom Podman arguments (using `shlex::split`).
    pub fn parse_custom_podman_args(raw: &str) -> Result<Vec<String>> {
        shlex::split(raw)
            .ok_or_else(|| anyhow!("Invalid custom_podman_args syntax (unmatched quotes): {raw}"))
    }

    /// Resolve the effective external confirmation hook command for a container.
    /// `LITTERBOX_CONFIRM_COMMAND` takes precedence over the container's `confirm_command`.
    pub fn effective_confirm_command(settings: Option<&Self>) -> Option<String> {
        Self::effective_confirm_command_with(settings, env::confirm_command_env())
    }

    fn effective_confirm_command_with(
        settings: Option<&Self>,
        env_override: Option<String>,
    ) -> Option<String> {
        env_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                settings
                    .and_then(|s| s.confirm_command.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }

    /// Whether filtered D-Bus URL opening should be active for this
    /// Litterbox on this host. Headless builds and headless hosts do not
    /// expose the proxy at all.
    pub fn dbus_url_opening_enabled(&self) -> bool {
        self.expose_dbus_open_uri
            && cfg!(feature = "dbus-url-opening")
            && env::has_graphical_display()
    }

    /// Stable fingerprint of the container-creation settings, used to detect
    /// when an existing container was created with a different configuration.
    /// Host-daemon-only settings (`confirm_command`) are excluded so changing
    /// them does not force Podman container recreation.
    pub fn fingerprint(&self) -> String {
        use std::hash::{DefaultHasher, Hash, Hasher};

        let mut container_settings = self.clone();
        container_settings.confirm_command = None;

        let serialized = ron::ser::to_string(&container_settings)
            .expect("Litterbox settings should be serialisable");
        let mut hasher = DefaultHasher::new();
        serialized.hash(&mut hasher);

        format!("{:016x}", hasher.finish())
    }

    pub fn to_pretty_ron(&self) -> Result<String> {
        use ron::ser::{PrettyConfig, to_string_pretty};

        to_string_pretty(self, PrettyConfig::default()).context("Failed to serialise settings")
    }

    pub fn save_to_file(&self, lbx_name: &str) -> Result<()> {
        let path = settings_path(lbx_name)?;
        let contents = self.to_pretty_ron()?;
        write_file(&path, &contents)
    }

    pub fn prompt(existing: Option<&Self>) -> Result<Self> {
        let network_mode = NetworkMode::select("Choose the network mode for this Litterbox:")
            .with_starting_cursor(existing.map(|s| s.network_mode as usize).unwrap_or(0))
            .prompt()?;

        let support_ping = prompt_confirm(
            "Do you want to support `ping` inside this Litterbox?",
            existing.is_some_and(|s| s.support_ping),
            Some("This will enable `CAP_NET_RAW`."),
        )?;

        let support_tuntap = prompt_confirm(
            "Do you want to support TUN/TAP creation inside this Litterbox?",
            existing.is_some_and(|s| s.support_tuntap),
            Some("This will enable `CAP_NET_ADMIN` and expose `/dev/net/tun`."),
        )?;

        let packet_forwarding = prompt_confirm(
            "Do you want to enable packet forwarding inside this Litterbox?",
            existing.is_some_and(|s| s.packet_forwarding),
            None,
        )?;

        let keep_groups = prompt_confirm(
            "Do you want to keep your user groups inside this Litterbox?",
            existing.is_some_and(|s| s.keep_groups),
            Some("This will preserve your host user's group memberships."),
        )?;

        let unconfine_seccomp = prompt_confirm(
            "Do you want to disable seccomp confinement?",
            existing.is_some_and(|s| s.unconfine_seccomp),
            Some("This enables 'dangerous' syscalls required by things like the Mojo debugger."),
        )?;

        let unconfine_landlock = prompt_confirm(
            "Do you want to disable Landlock confinement?",
            existing.is_some_and(|s| s.unconfine_landlock),
            Some(
                "A Landlock domain denies every mount operation, so this is required to use \
                 `mount`, `fusermount3`, bind mounts, etc. inside the Litterbox. It also \
                 exposes Litterbox's internal files in '/'.",
            ),
        )?;

        let enable_kvm = prompt_confirm_if_available(
            Path::new("/dev/kvm").exists(),
            existing.is_some_and(|s| s.enable_kvm),
            "/dev/kvm",
            "Do you want to enable KVM support in this Litterbox?",
            existing.is_some_and(|s| s.enable_kvm),
            "This will expose '/dev/kvm' to the Litterbox.",
        )?;

        let expose_kfd = prompt_confirm_if_available(
            Path::new("/dev/kfd").exists(),
            existing.is_some_and(|s| s.expose_kfd),
            "/dev/kfd",
            "Do you want to expose /dev/kfd inside this Litterbox?",
            existing.is_some_and(|s| s.expose_kfd),
            "This will expose the AMD Kernel Fusion Driver for GPU compute.",
        )?;

        let pipewire_available = pipewire_socket_path().ok().is_some_and(|p| p.exists());
        let expose_pipewire = prompt_confirm_if_available(
            pipewire_available,
            existing.is_some_and(|s| s.expose_pipewire),
            "PipeWire socket",
            "Do you want to expose PipeWire inside this Litterbox?",
            existing.is_some_and(|s| s.expose_pipewire),
            "This will allow audio applications to work inside the Litterbox.",
        )?;

        let wayland_available = WaylandSocket::from_env()
            .ok()
            .flatten()
            .is_some_and(|socket| socket.is_available());
        let expose_wayland = prompt_confirm_if_available(
            wayland_available,
            existing.is_some_and(|s| s.expose_wayland),
            "Wayland socket",
            "Do you want to expose Wayland inside this Litterbox?",
            existing.is_none_or(|s| s.expose_wayland),
            "This will allow GUI applications to render on the host Wayland compositor.",
        )?;

        let dbus_available = cfg!(feature = "dbus-url-opening") && env::has_graphical_display();
        let expose_dbus_open_uri = prompt_confirm_if_available(
            dbus_available,
            existing.is_some_and(|s| s.expose_dbus_open_uri),
            "DBus URL opening",
            "Do you want to allow applications inside this Litterbox to open URLs on the host?",
            existing.map_or_else(env::host_session_bus_available, |s| s.expose_dbus_open_uri),
            "Exposes a filtered session D-Bus that only allows the desktop OpenURI portal to open \
             http/https URLs. Requires dbus-daemon and a host session bus (e.g. \
             xdg-desktop-portal) at runtime.",
        )?;

        let shm_size_default = existing.and_then(|s| s.shm_size_gb);
        let shm_size_input = Text::new("Shared memory size in GB (leave empty for default):")
            .with_default(&shm_size_default.map(|v| v.to_string()).unwrap_or_default())
            .with_help_message("Sets --shm-size for the container (e.g., 8 for 8G).")
            .prompt()?;
        let shm_size_gb: Option<u32> = if shm_size_input.trim().is_empty() {
            None
        } else {
            Some(
                shm_size_input
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("shm_size_gb must be a valid integer"))?,
            )
        };

        let custom_podman_args_input =
            Text::new("Custom podman arguments (space-separated, leave empty for none):")
                .with_default(
                    &existing
                        .and_then(|s| s.custom_podman_args.clone())
                        .unwrap_or_default(),
                )
                .with_help_message("Example: --device /dev/foo --volume /bar")
                .prompt()?;
        let custom_podman_args: Option<String> = if custom_podman_args_input.trim().is_empty() {
            None
        } else {
            let trimmed = custom_podman_args_input.trim().to_string();
            Self::parse_custom_podman_args(&trimmed)?;
            Some(trimmed)
        };

        let confirm_command_input = Text::new(
            "Custom SSH confirmation command (leave empty for built-in GUI / headless fallback):",
        )
        .with_default(
            &existing
                .and_then(|s| s.confirm_command.clone())
                .unwrap_or_default(),
        )
        .with_help_message(
            "Host command run on SSH agent confirmation requests (e.g. /home/user/.local/bin/lbx-confirm).",
        )
        .prompt()?;
        let confirm_command: Option<String> = if confirm_command_input.trim().is_empty() {
            None
        } else {
            let trimmed = confirm_command_input.trim().to_string();
            crate::agent::Confirmer::from_command_str(&trimmed)?;
            Some(trimmed)
        };

        Ok(Self {
            version: CURRENT_SETTINGS_VERSION,
            network_mode,
            support_ping,
            support_tuntap,
            packet_forwarding,
            unconfine_seccomp,
            unconfine_landlock,
            expose_pipewire,
            expose_wayland,
            keep_groups,
            enable_kvm,
            expose_kfd,
            shm_size_gb,
            custom_podman_args,
            confirm_command,
            expose_dbus_open_uri,
        })
    }
}

fn prompt_confirm(message: &str, default: bool, help: Option<&str>) -> Result<bool> {
    let mut prompt = Confirm::new(message).with_default(default);
    if let Some(help) = help {
        prompt = prompt.with_help_message(help);
    }
    Ok(prompt.prompt()?)
}

fn should_prompt_host_feature(available: bool, existing_enabled: bool) -> bool {
    available || existing_enabled
}

fn prompt_confirm_if_available(
    available: bool,
    existing_enabled: bool,
    label: &str,
    message: &str,
    default: bool,
    help: &str,
) -> Result<bool> {
    if should_prompt_host_feature(available, existing_enabled) {
        prompt_confirm(message, default, Some(help))
    } else {
        debug!("{label} not available on host system, user not prompted to expose it.");
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_settings_ron_uses_expected_defaults() {
        let legacy = "(version: 1, support_ping: true, support_tuntap: false, packet_forwarding: false, expose_pipewire: true)";
        let settings: LitterboxSettings = ron::from_str(legacy).unwrap();

        assert_eq!(settings.version, 1);
        assert!(settings.support_ping);
        assert!(settings.expose_pipewire);
        assert!(settings.expose_wayland);
        assert!(!settings.keep_groups);
        assert!(!settings.enable_kvm);
        assert!(!settings.expose_kfd);
        assert!(!settings.unconfine_seccomp);
        assert!(!settings.unconfine_landlock);
        assert_eq!(settings.shm_size_gb, None);
        assert_eq!(settings.network_mode, NetworkMode::Pasta);
        assert_eq!(settings.custom_podman_args, None);
        assert_eq!(settings.confirm_command, None);
        assert!(!settings.expose_dbus_open_uri);
    }

    #[test]
    fn loading_legacy_settings_rewrites_file_with_current_defaults() {
        use crate::env::test_env::EnvGuard;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-settings-migration-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _env_guard = EnvGuard::set(&[("XDG_CONFIG_HOME", Some(dir.to_str().unwrap()))]);

        let path = settings_path("dev").unwrap();
        crate::files::write_file(
            &path,
            "(version: 1, support_ping: true, support_tuntap: false, packet_forwarding: false, expose_pipewire: true)",
        )
        .unwrap();

        let settings = LitterboxSettings::load("dev").unwrap().unwrap();
        assert_eq!(settings.version, CURRENT_SETTINGS_VERSION);
        assert!(settings.support_ping);
        assert!(!settings.expose_dbus_open_uri);

        let rewritten = crate::files::read_file(&path).unwrap();
        assert!(rewritten.contains(&format!("version: {CURRENT_SETTINGS_VERSION}")));
        assert!(rewritten.contains("expose_dbus_open_uri: false"));

        // Loading a current file does not rewrite it again.
        crate::files::write_file(&path, &rewritten).unwrap();
        let _ = LitterboxSettings::load("dev").unwrap().unwrap();
        assert_eq!(crate::files::read_file(&path).unwrap(), rewritten);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_settings_ron_deserializes_expose_wayland_false() {
        let headless = "(version: 1, support_ping: false, support_tuntap: false, packet_forwarding: false, expose_pipewire: false, expose_wayland: false)";
        let settings: LitterboxSettings = ron::from_str(headless).unwrap();

        assert!(!settings.expose_wayland);
    }

    #[test]
    fn confirm_command_applies_env_precedence_and_does_not_change_fingerprint() {
        let base_ron = "(version: 1, support_ping: false, support_tuntap: false, packet_forwarding: false, expose_pipewire: false)";
        let base: LitterboxSettings = ron::from_str(base_ron).unwrap();
        assert_eq!(base.confirm_command, None);
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(None, None),
            None
        );
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(Some(&base), None),
            None
        );
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(
                Some(&base),
                Some("/bin/from-env".into())
            ),
            Some("/bin/from-env".into())
        );

        let configured_ron = r#"(version: 1, support_ping: false, support_tuntap: false, packet_forwarding: false, expose_pipewire: false, confirm_command: Some("/usr/local/bin/lbx-confirm --tmux"))"#;
        let configured: LitterboxSettings = ron::from_str(configured_ron).unwrap();
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(Some(&configured), None),
            Some("/usr/local/bin/lbx-confirm --tmux".into())
        );
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(
                Some(&configured),
                Some("   ".into())
            ),
            Some("/usr/local/bin/lbx-confirm --tmux".into())
        );
        assert_eq!(
            LitterboxSettings::effective_confirm_command_with(
                Some(&configured),
                Some("/bin/override".into())
            ),
            Some("/bin/override".into())
        );

        assert_eq!(base.fingerprint(), configured.fingerprint());
    }

    #[test]
    fn host_feature_prompt_preserves_existing_enabled_when_unavailable() {
        // Fresh container on headless host: do not prompt.
        assert!(!should_prompt_host_feature(false, false));
        // Available on host: always prompt.
        assert!(should_prompt_host_feature(true, false));
        assert!(should_prompt_host_feature(true, true));
        // Previously enabled on an existing Litterbox, even if currently unavailable (e.g. over SSH):
        // still prompt with default true so it is never silently reset to false.
        assert!(should_prompt_host_feature(false, true));
    }
}
