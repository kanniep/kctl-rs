//! kctl-gcp: native GCP transport, auth, multi-scope resolution and LRO polling.
//!
//! Spec: docs/plan/02-transport-auth-and-lro.md and 01 (section 3).
//! No TUI/terminal dependencies; progress flows over typed async channels.

#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod auth;
pub mod cai;
pub mod client;
pub mod error;
pub mod errorreporting;
pub mod iam;
pub mod logging;
pub mod lro;
pub mod monitoring;
pub mod scope;
pub mod secrets;
pub mod storage;
pub mod trace;

pub use auth::TokenProvider;
pub use client::{GcpClient, RequestOpts, ensure_crypto_provider, plain_https_client};
pub use error::{GcpApiError, OperationError};
pub use scope::ScopeResolver;
