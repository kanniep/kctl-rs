//! kctl-core: configuration, org profiles, XDG paths, multi-scope types and shared errors.
//!
//! This crate has zero dependency on GCP transport, TUI or terminal rendering.
//! See docs/plan/01-architecture-and-scopes.md.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod config;
pub mod error;
pub mod paths;
pub mod redact;
pub mod scope;
pub mod text;
pub mod thresholds;

pub use error::CoreError;
