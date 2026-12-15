//! XDG-style paths shared with the Python kctl (~/.config/kctl, ~/.cache/kctl).
//!
//! Overrides: KCTL_CONFIG_DIR and KCTL_CACHE_DIR (identical semantics to Python kctl).

use std::path::PathBuf;

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Configuration directory (KCTL_CONFIG_DIR override, else ~/.config/kctl).
pub fn config_dir() -> PathBuf {
    match std::env::var("KCTL_CONFIG_DIR") {
        Ok(v) if !v.trim().is_empty() => expand_tilde(v.trim()),
        _ => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("kctl"),
    }
}

/// Path to config.toml.
pub fn config_path() -> PathBuf {
    config_dir().join("config.toml")
}

/// Directory holding switchable org profiles (<name>.toml).
pub fn profiles_dir() -> PathBuf {
    config_dir().join("profiles")
}

/// Cache directory (KCTL_CACHE_DIR override, else ~/.cache/kctl).
pub fn cache_dir() -> PathBuf {
    match std::env::var("KCTL_CACHE_DIR") {
        Ok(v) if !v.trim().is_empty() => expand_tilde(v.trim()),
        _ => dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".cache")
            .join("kctl"),
    }
}

/// Principal-keyed OAuth token cache directory.
pub fn tokens_dir() -> PathBuf {
    cache_dir().join("tokens")
}

/// Cached latest-version metadata for the non-blocking update notice.
pub fn version_cache_path() -> PathBuf {
    cache_dir().join("version.json")
}
