//! kctl-cli library surface: subcommand implementations + rendering.
//!
//! Exposed as a lib so integration tests and criterion benches can link the
//! engine directly; the `kctl` binary (main.rs) is a thin dispatch shell.

pub mod commands;
pub mod render;
