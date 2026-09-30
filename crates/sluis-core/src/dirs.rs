//! XDG file locations (spec 001, Req 13): configuration, store, state,
//! credentials and runtime files, on every platform including macOS.
//!
//! Each directory is `$XDG_*_HOME/sluis` (or the runtime fallback), using the
//! specification's own defaults when a variable is unset or empty.

use std::path::PathBuf;

/// Picks an XDG directory: `xdg_value` if set and non-empty, else
/// `home/default_rel`, per the Base Directory specification's defaults. Pure:
/// callers pass in the env values so this stays testable without touching
/// the process environment.
#[mvl::total]
fn pick(xdg_value: Option<&str>, home: Option<&str>, default_rel: &str) -> Option<PathBuf> {
    match xdg_value {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => home.map(|h| PathBuf::from(h).join(default_rel)),
    }
}

#[mvl::total]
fn env(var: &str) -> Option<String> {
    std::env::var(var).ok()
}

/// `$XDG_CONFIG_HOME/sluis` (default `~/.config/sluis`).
#[mvl::total]
pub fn config_dir() -> Option<PathBuf> {
    pick(
        env("XDG_CONFIG_HOME").as_deref(),
        env("HOME").as_deref(),
        ".config",
    )
    .map(|p| p.join("sluis"))
}

/// `$XDG_CACHE_HOME/sluis` (default `~/.cache/sluis`): the content-addressed store.
#[mvl::total]
pub fn store_dir() -> Option<PathBuf> {
    pick(
        env("XDG_CACHE_HOME").as_deref(),
        env("HOME").as_deref(),
        ".cache",
    )
    .map(|p| p.join("sluis"))
}

/// `$XDG_STATE_HOME/sluis` (default `~/.local/state/sluis`).
#[mvl::total]
pub fn state_dir() -> Option<PathBuf> {
    pick(
        env("XDG_STATE_HOME").as_deref(),
        env("HOME").as_deref(),
        ".local/state",
    )
    .map(|p| p.join("sluis"))
}

/// Where the append-only logs live: `$XDG_STATE_HOME/sluis/log` (ADR-0012).
#[mvl::total]
pub fn log_dir() -> Option<PathBuf> {
    state_dir().map(|p| p.join("log"))
}

/// The server's retained data, in `$XDG_DATA_HOME/sluis`: the store with its
/// sidecars, the mirror and the keys (ADR-0012). The server's mirror is data
/// that must survive (spec 002, Req 7), so it isn't under `$XDG_CACHE_HOME`.
#[mvl::total]
pub fn data_dir() -> Option<PathBuf> {
    credentials_dir()
}

/// `$XDG_DATA_HOME/sluis` (default `~/.local/share/sluis`): credentials, mode
/// 0600 unless the OS keychain is used.
#[mvl::total]
pub fn credentials_dir() -> Option<PathBuf> {
    pick(
        env("XDG_DATA_HOME").as_deref(),
        env("HOME").as_deref(),
        ".local/share",
    )
    .map(|p| p.join("sluis"))
}

/// `$XDG_RUNTIME_DIR/sluis`, or `$XDG_STATE_HOME/sluis/run` where
/// `XDG_RUNTIME_DIR` isn't set.
#[mvl::total]
pub fn runtime_dir() -> Option<PathBuf> {
    match env("XDG_RUNTIME_DIR") {
        Some(v) if !v.is_empty() => Some(PathBuf::from(v).join("sluis")),
        _ => state_dir().map(|p| p.join("run")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[mvl::total]
    fn pick_prefers_set_and_non_empty_xdg_value() {
        assert_eq!(
            pick(Some("/custom/path"), Some("/home/x"), ".config"),
            Some(PathBuf::from("/custom/path"))
        );
    }

    #[test]
    #[mvl::total]
    fn pick_falls_back_when_xdg_value_absent() {
        assert_eq!(
            pick(None, Some("/home/x"), ".config"),
            Some(PathBuf::from("/home/x/.config"))
        );
    }

    #[test]
    #[mvl::total]
    fn pick_falls_back_when_xdg_value_empty() {
        assert_eq!(
            pick(Some(""), Some("/home/x"), ".config"),
            Some(PathBuf::from("/home/x/.config"))
        );
    }

    #[test]
    #[mvl::total]
    fn pick_returns_none_without_home_or_xdg_value() {
        assert_eq!(pick(None, None, ".config"), None);
    }
}
