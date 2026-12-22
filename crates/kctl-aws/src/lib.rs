//! kctl-aws: hand-rolled AWS multi-account transport, SigV4 signer,
//! Organizations scope resolver, Resource Explorer 2 index, and service adapters.
//!
//! Invariants: no ratatui/crossterm, no stdout/stderr writes, no unsafe code,
//! no worker thread pools.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod auth;
pub mod client;
pub mod error;
pub mod index;
pub mod scope;
pub mod services;
pub mod sigv4;
pub mod waiter;

pub use auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials, SharedAwsAuth};
pub use client::AwsClient;
pub use index::{ResourceExplorer2Index, RgtaIndex};
pub use scope::{AwsScopeOptions, resolve_aws_scope};
pub use services::{AWS_VIEWS, AwsBackend, AwsFleetRow, RE2_VIEW};
pub use waiter::{WaiterState, poll_waiter};
