use anyhow::Result;
use clap::ValueEnum;
use shared::env::get_env;
use std::ffi::OsString;
use std::path::PathBuf;

pub use shared::env::xdg_runtime_dir;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum EnvPreset {
    /// Forward terminal settings ($TERM and $COLORTERM)
    Term,
    /// Forward locale settings ($LANG and $LC_*)
    Locale,
    /// Forward host timezone ($TZ)
    #[value(alias = "timezone")]
    Time,
}

impl EnvPreset {
    /// Resolve this preset into a list of "KEY=VALUE" strings from the current host environment.
    pub fn resolve_env_vars(&self) -> Vec<String> {
        match self {
            EnvPreset::Term => {
                let mut vars = Vec::new();
                if let Ok(term) = std::env::var("TERM") {
                    vars.push(format!("TERM={term}"));
                }
                if let Ok(colorterm) = std::env::var("COLORTERM") {
                    vars.push(format!("COLORTERM={colorterm}"));
                }
                vars
            }
            EnvPreset::Locale => {
                let mut vars = Vec::new();
                if let Ok(lang) = std::env::var("LANG") {
                    vars.push(format!("LANG={lang}"));
                }
                for (key, val) in std::env::vars() {
                    if key.starts_with("LC_") {
                        vars.push(format!("{key}={val}"));
                    }
                }
                vars.sort();
                vars
            }
            EnvPreset::Time => {
                let mut vars = Vec::new();
                if let Some(tz) = resolve_host_timezone() {
                    vars.push(format!("TZ={tz}"));
                }
                vars
            }
        }
    }
}

/// Determine the host timezone, preferring $TZ if set and non-empty,
/// otherwise querying system timezone detection via `iana-time-zone`.
pub fn resolve_host_timezone() -> Option<String> {
    if let Ok(tz) = std::env::var("TZ")
        && !tz.is_empty()
    {
        return Some(tz);
    }
    match iana_time_zone::get_timezone() {
        Ok(tz) if !tz.is_empty() => Some(tz),
        Ok(_) => None,
        Err(err) => {
            log::debug!("Could not determine host timezone: {err}");
            None
        }
    }
}

/// Resolve an environment variable argument: either an explicit "KEY=VALUE" string,
/// or a "KEY" whose value is looked up in the current host environment.
pub fn resolve_env_arg(entry: &str) -> Option<String> {
    if entry.contains('=') {
        Some(entry.to_string())
    } else {
        std::env::var(entry)
            .ok()
            .map(|val| format!("{entry}={val}"))
    }
}

pub fn home_dir() -> Result<PathBuf> {
    get_env("HOME").map(PathBuf::from)
}

fn resolve_xdg_dir(
    xdg_value: Option<OsString>,
    home_dir: impl FnOnce() -> Result<PathBuf>,
    default_suffix: &str,
) -> Result<PathBuf> {
    if let Some(value) = xdg_value {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            return Ok(path);
        }
    }

    Ok(home_dir()?.join(default_suffix))
}

pub fn xdg_config_home() -> Result<PathBuf> {
    resolve_xdg_dir(std::env::var_os("XDG_CONFIG_HOME"), home_dir, ".config")
}

pub fn xdg_data_home() -> Result<PathBuf> {
    resolve_xdg_dir(std::env::var_os("XDG_DATA_HOME"), home_dir, ".local/share")
}

pub fn xdg_state_home() -> Result<PathBuf> {
    resolve_xdg_dir(std::env::var_os("XDG_STATE_HOME"), home_dir, ".local/state")
}

pub fn wayland_display() -> Result<String> {
    get_env("WAYLAND_DISPLAY")
}

pub fn wayland_display_opt() -> Option<String> {
    std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|v| !v.is_empty())
}

pub fn has_graphical_display() -> bool {
    wayland_display_opt().is_some() || std::env::var("DISPLAY").ok().is_some_and(|v| !v.is_empty())
}

/// Best-effort check for a host session bus, used only to choose a sensible
/// default in the build prompt. Runtime always handles a missing bus gracefully.
pub fn host_session_bus_available() -> bool {
    if std::env::var("DBUS_SESSION_BUS_ADDRESS").is_ok_and(|v| !v.trim().is_empty()) {
        return true;
    }
    xdg_runtime_dir()
        .map(|dir| dir.join("bus").exists())
        .unwrap_or(false)
}

pub fn confirm_command_env() -> Option<String> {
    std::env::var("LITTERBOX_CONFIRM_COMMAND")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub fn litterbox_binary_path() -> PathBuf {
    std::env::current_exe().expect("Binary path should be defined.")
}

pub fn lbx_init_binary_path() -> PathBuf {
    litterbox_binary_path()
        .parent()
        .expect("Litterbox binary path should have a parent")
        .join("lbx-init")
}

#[cfg(test)]
pub(crate) mod test_env {
    use std::ffi::OsString;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Sets process environment variables for the duration of a test while
    /// holding a global lock so concurrent tests cannot race on `std::env`.
    pub(crate) struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
        _lock: MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        pub(crate) fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut saved = Vec::with_capacity(vars.len());
            for &(key, value) in vars {
                saved.push((key, std::env::var_os(key)));
                // SAFETY: Protected by ENV_LOCK across all tests touching env variables.
                unsafe {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
            Self { saved, _lock: lock }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in self.saved.drain(..).rev() {
                // SAFETY: Protected by ENV_LOCK across all tests touching env variables.
                unsafe {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_env::EnvGuard;
    use super::*;

    #[test]
    fn test_resolve_env_arg_with_explicit_value() {
        assert_eq!(resolve_env_arg("FOO=BAR"), Some("FOO=BAR".to_string()));
    }

    #[test]
    fn test_resolve_env_arg_from_host() {
        let _guard = EnvGuard::set(&[("TEST_LITTERBOX_VAR", Some("123"))]);
        assert_eq!(
            resolve_env_arg("TEST_LITTERBOX_VAR"),
            Some("TEST_LITTERBOX_VAR=123".to_string())
        );
    }

    #[test]
    fn test_resolve_env_arg_unset_returns_none() {
        let _guard = EnvGuard::set(&[("DEFINITELY_UNSET_VAR_XYZ_123", None)]);
        assert_eq!(resolve_env_arg("DEFINITELY_UNSET_VAR_XYZ_123"), None);
    }

    #[test]
    fn test_term_preset() {
        let _guard = EnvGuard::set(&[
            ("TERM", Some("xterm-ghostty")),
            ("COLORTERM", Some("truecolor")),
        ]);
        let vars = EnvPreset::Term.resolve_env_vars();
        assert!(vars.iter().any(|v| v == "TERM=xterm-ghostty"));
        assert!(vars.iter().any(|v| v == "COLORTERM=truecolor"));
    }

    #[test]
    fn test_locale_preset() {
        let _guard = EnvGuard::set(&[("LANG", Some("en_US.UTF-8")), ("LC_COLLATE", Some("C"))]);
        let vars = EnvPreset::Locale.resolve_env_vars();
        assert!(vars.iter().any(|v| v == "LANG=en_US.UTF-8"));
        assert!(vars.iter().any(|v| v == "LC_COLLATE=C"));
    }

    #[test]
    fn test_time_preset_from_env() {
        let _guard = EnvGuard::set(&[("TZ", Some("Antarctica/Troll"))]);
        let vars = EnvPreset::Time.resolve_env_vars();
        assert_eq!(vars, vec!["TZ=Antarctica/Troll".to_string()]);
    }

    #[test]
    fn test_time_preset_from_system() {
        let _guard = EnvGuard::set(&[("TZ", None)]);
        if let Some(expected_tz) = resolve_host_timezone() {
            let vars = EnvPreset::Time.resolve_env_vars();
            assert_eq!(vars, vec![format!("TZ={expected_tz}")]);
        }
    }

    #[test]
    fn test_resolve_xdg_dir_uses_absolute_value() {
        let result = resolve_xdg_dir(
            Some(OsString::from("/custom/config")),
            || anyhow::bail!("HOME should not be queried"),
            ".config",
        )
        .unwrap();

        assert_eq!(result, PathBuf::from("/custom/config"));
    }

    #[test]
    fn test_resolve_xdg_dir_falls_back_when_unset() {
        let result =
            resolve_xdg_dir(None, || Ok(PathBuf::from("/home/alice")), ".local/share").unwrap();

        assert_eq!(result, PathBuf::from("/home/alice/.local/share"));
    }

    #[test]
    fn test_resolve_xdg_dir_ignores_empty_or_relative_value() {
        let empty = resolve_xdg_dir(
            Some(OsString::from("")),
            || Ok(PathBuf::from("/home/alice")),
            ".config",
        )
        .unwrap();
        assert_eq!(empty, PathBuf::from("/home/alice/.config"));

        let relative = resolve_xdg_dir(
            Some(OsString::from("relative/state")),
            || Ok(PathBuf::from("/home/alice")),
            ".local/state",
        )
        .unwrap();
        assert_eq!(relative, PathBuf::from("/home/alice/.local/state"));
    }

    #[test]
    fn test_resolve_xdg_dir_errors_when_fallback_home_missing() {
        let err = resolve_xdg_dir(
            None,
            || anyhow::bail!("Environment variable HOME is not defined"),
            ".config",
        )
        .unwrap_err();

        assert!(err.to_string().contains("HOME"));
    }

    #[test]
    fn test_wayland_and_graphical_display_detection() {
        {
            let _guard = EnvGuard::set(&[("WAYLAND_DISPLAY", None), ("DISPLAY", None)]);
            assert_eq!(wayland_display_opt(), None);
            assert!(!has_graphical_display());
        }
        {
            let _guard = EnvGuard::set(&[("WAYLAND_DISPLAY", Some("")), ("DISPLAY", Some(""))]);
            assert_eq!(wayland_display_opt(), None);
            assert!(!has_graphical_display());
        }
        {
            let _guard =
                EnvGuard::set(&[("WAYLAND_DISPLAY", Some("wayland-0")), ("DISPLAY", None)]);
            assert_eq!(wayland_display_opt(), Some("wayland-0".to_string()));
            assert!(has_graphical_display());
        }
        {
            let _guard = EnvGuard::set(&[("WAYLAND_DISPLAY", None), ("DISPLAY", Some(":0"))]);
            assert_eq!(wayland_display_opt(), None);
            assert!(has_graphical_display());
        }
    }

    #[test]
    fn test_confirm_command_env() {
        {
            let _guard = EnvGuard::set(&[("LITTERBOX_CONFIRM_COMMAND", None)]);
            assert_eq!(confirm_command_env(), None);
        }
        {
            let _guard = EnvGuard::set(&[("LITTERBOX_CONFIRM_COMMAND", Some("   "))]);
            assert_eq!(confirm_command_env(), None);
        }
        {
            let _guard = EnvGuard::set(&[(
                "LITTERBOX_CONFIRM_COMMAND",
                Some(" /usr/local/bin/lbx-confirm --tmux "),
            )]);
            assert_eq!(
                confirm_command_env(),
                Some("/usr/local/bin/lbx-confirm --tmux".to_string())
            );
        }
    }
}
