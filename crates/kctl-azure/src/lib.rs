//! kctl-azure: Azure Resource Manager (ARM) transport, Resource Graph FleetIndex,
//! Management Group scope resolver, LRO poller, and service adapters.
//!
//! Invariants: no ratatui/crossterm, no stdout/stderr writes, no unsafe code,
//! no worker thread pools.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod auth;
pub mod client;
pub mod error;
pub mod index;
pub mod lro;
pub mod scope;
pub mod services;

pub use auth::{AzureToken, AzureTokenProvider, ServicePrincipalConfig};
pub use client::{ArmRawResponse, AzureClient};
pub use index::AzureResourceGraphIndex;
pub use lro::{extract_lro_url, poll_azure_lro};
pub use scope::{AzureScopeOptions, resolve_azure_scope};
pub use services::{ARG_VIEW, AZURE_VIEWS, AzureBackend, AzureFleetRow};
