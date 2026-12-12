use anyhow::{Context, Result, ensure};
use std::path::PathBuf;

pub fn get_env(var: &'static str) -> Result<String> {
    std::env::var(var).with_context(|| format!("Environment variable {var} is not defined"))
}

pub fn xdg_runtime_dir() -> Result<PathBuf> {
    let dir = PathBuf::from(get_env("XDG_RUNTIME_DIR")?);
    ensure!(
        dir.is_absolute(),
        "Environment variable XDG_RUNTIME_DIR must be an absolute path, got {dir:?}"
    );
    Ok(dir)
}

pub fn shell() -> Result<String> {
    get_env("SHELL")
}

pub fn is_set(var: &'static str) -> bool {
    std::env::var(var).is_ok()
}

pub const UNCONFINE_LANDLOCK_VAR: &str = "LBX_UNCONFINE_LANDLOCK";

pub fn unconfine_landlock() -> bool {
    is_set(UNCONFINE_LANDLOCK_VAR)
}
