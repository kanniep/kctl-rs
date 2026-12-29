//! kctl-cloud: provider-neutral multi-cloud contracts (docs/plan/09).
//!
//! One home for cloud-neutral domain and UI-boundary contracts:
//! - [`provider`]: [`CloudProvider`] selector (`gcp | aws | azure | hwc`).
//! - [`error`]: [`CloudError`] + [`ErrorKind`] unified error taxonomy.
//! - [`audit`]: shared HTTP [`AuditLog`] ring buffer across all cloud transports.
//! - [`plan`]: dry-run mutation planning types ([`ResourceId`], [`PlannedChange`],
//!   [`BatchMutationReport`], [`ApplyOptions`]).
//! - [`scope`]: 3-tier scope model ([`ScopeRoot`]), 2D [`ScanTarget`]
//!   (`(account, region)`), [`CloudScopeTree`], and provider-prefixed [`ScopeUri`].
//! - [`index`]: [`FleetIndex`] contract + [`FleetSearchBatch`] (with non-fatal
//!   per-root warnings and index-completeness signaling).
//! - [`operation`]: [`CloudOperationEvent`] stream for async operations.
//! - [`view`]: data-driven UI boundary ([`ColumnSpec`], [`ViewCapabilities`],
//!   [`ViewSpec`], `dyn`-safe [`TabularRow`] and [`ProviderBackend`]).
//!
//! Wire-protocol transports stay per-cloud (`kctl-gcp`, `kctl-aws`,
//! `kctl-azure`, `kctl-hwc`); composable transport engines (TLS pool, retry,
//! credential cache, 2D fan-out) land here with `kctl-aws` in MC-1.
//!
//! Invariants: no ratatui/crossterm, no stdout/stderr writes, no thread pools.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod audit;
pub mod error;
pub mod index;
pub mod operation;
pub mod plan;
pub mod provider;
pub mod scope;
pub mod storage;
pub mod view;

#[cfg(feature = "transport")]
pub mod cred_cache;
#[cfg(feature = "transport")]
pub mod discover_2d;
#[cfg(feature = "transport")]
pub mod http_pool;
#[cfg(feature = "transport")]
pub mod retry;

pub use audit::{AUDIT_CAP, AuditEntry, AuditLog, new_audit_log, push_audit};
pub use error::{CloudError, ErrorKind, STATUS_TRANSPORT};
pub use index::{FleetFilter, FleetIndex, FleetSearchBatch, ResourceLocator};
pub use operation::{CloudOperationEvent, CloudPollOptions};
pub use plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};
pub use provider::CloudProvider;
pub use scope::{
    AccountNode, CloudHierarchyNode, CloudNodeKind, CloudScopeQuery, CloudScopeTree,
    CloudScopeWarning, FleetScope, ScanTarget, ScopeRoot, ScopeUri,
};
pub use storage::{
    BucketHardeningSpec, BucketPosture, DEFAULT_PREVIEW_MAX_BYTES, EncryptionKind, FINDING_NO_CMEK,
    FINDING_PUBLIC_ACCESS_NOT_ENFORCED, FINDING_UNIFORM_ACCESS_DISABLED,
    FINDING_VERSIONING_DISABLED, ObjectListingPage, ObjectPreview, PublicAccessPrevention,
    StorageBucket, StorageFinding, StorageObject, StorageSeverity, audit_bucket_posture,
    is_likely_binary, parse_content_range_total,
};
pub use view::{
    BoxFuture, ColumnSpec, ColumnWidth, DiscoveryProgress, ProviderBackend, SortVal, TabularRow,
    ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
};
