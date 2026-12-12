use env_logger::{Builder, Env};

/// Initialize `env_logger` with a default filter (`debug` in debug builds,
/// `info` in release builds) when `RUST_LOG` is not set.
pub fn init() {
    #[cfg(debug_assertions)]
    const DEFAULT_FILTER: &str = "debug";

    #[cfg(not(debug_assertions))]
    const DEFAULT_FILTER: &str = "info";

    Builder::from_env(Env::default().default_filter_or(DEFAULT_FILTER)).init();
}
