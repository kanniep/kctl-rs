//! kctl-hwc: Huawei Cloud SDK-HMAC-SHA256 transport, IAM/EPS scope resolver,
//! Config RMS FleetIndex, Job poller, and ECS/RDS service adapters.
//!
//! Invariants: no ratatui/crossterm, no stdout/stderr writes, no unsafe code,
//! no worker thread pools.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod auth;
pub mod client;
pub mod error;
pub mod index;
pub mod job;
pub mod scope;
pub mod services;
pub mod signer;

pub use auth::{CachedIamToken, HwcAuthMode, HwcAuthProvider};
pub use client::HwcClient;
pub use index::HwcRmsIndex;
pub use job::poll_hwc_job;
pub use scope::{HwcScopeOptions, load_iam_region_projects, resolve_hwc_scope};
pub use services::{HWC_VIEWS, HwcBackend, HwcFleetRow, RMS_VIEW};
pub use signer::{SignedHwcHeaders, sign_request};
