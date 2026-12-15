//! Shared error types for kctl-core.

/// Errors surfaced by configuration, profile and scope handling.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Invalid or missing configuration / profile data.
    #[error("{0}")]
    Config(String),
    /// Invalid scope specification (flags, projects file, hierarchy ids).
    #[error("{0}")]
    Scope(String),
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// TOML parse failure.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
}
