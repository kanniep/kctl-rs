//! Neutral 3-tier multi-cloud scope model + 2D `(account, region)` scan targets
//! (docs/plan/09, section 3.5).
//!
//! Hierarchy mapping:
//! - [`ScopeRoot::Root`] / [`CloudNodeKind::Management`]: GCP Organization |
//!   AWS Organization / Root | Azure Tenant Root MG | HWC IAM Domain.
//! - [`ScopeRoot::Group`] / [`CloudNodeKind::Group`]: GCP Folder | AWS OU |
//!   Azure Management Group | HWC Enterprise Project (EPS).
//! - [`ScopeRoot::Unit`] / [`CloudNodeKind::Unit`]: GCP Project | AWS Account |
//!   Azure Subscription | HWC IAM Project.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::provider::CloudProvider;

/// Three-tier scope input root (preserves Root vs Group vs Unit without prefix guessing).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum ScopeRoot {
    /// Organization | Tenant Root Management Group | IAM Domain.
    Root(String),
    /// Folder | Organizational Unit (OU) | Child Management Group | Enterprise Project.
    Group(String),
    /// Project | Account | Subscription | Regional IAM Project.
    Unit(String),
}

impl ScopeRoot {
    /// Canonical tier segment used in [`ScopeUri`] (`org`, `group`, `unit`).
    pub fn kind_slug(&self) -> &'static str {
        match self {
            Self::Root(_) => "org",
            Self::Group(_) => "group",
            Self::Unit(_) => "unit",
        }
    }

    /// Underlying identifier string.
    pub fn id(&self) -> &str {
        match self {
            Self::Root(id) | Self::Group(id) | Self::Unit(id) => id,
        }
    }
}

/// Provider-qualified scope URI for bookmarks and `:go` quick-jumps.
///
/// Syntax: `<provider>:<tier>/<id>` (e.g. `aws:ou/ou-1234`, `azure:mg/core`,
/// `hwc:ep/0`, `gcp:org/123456`). Unprefixed legacy GCP strings (`org/123`,
/// `folder/456`, `project/app-a`) default to [`CloudProvider::Gcp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeUri {
    pub provider: CloudProvider,
    pub root: ScopeRoot,
}

impl ScopeUri {
    /// Parse a provider-prefixed or legacy bare scope URI.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty scope URI".into());
        }
        let (provider, rest) = match trimmed.split_once(':') {
            Some((p, r)) => (
                CloudProvider::parse_id(p)
                    .ok_or_else(|| format!("unknown provider {p:?} in scope URI {trimmed:?}"))?,
                r.trim(),
            ),
            None => (CloudProvider::Gcp, trimmed),
        };
        let (tier, id) = rest
            .split_once('/')
            .ok_or_else(|| format!("expected '<tier>/<id>' in scope URI {trimmed:?}"))?;
        let id = id.trim();
        if id.is_empty() {
            return Err(format!("empty scope id in URI {trimmed:?}"));
        }
        let root = match tier.trim().to_ascii_lowercase().as_str() {
            "org" | "organization" | "organizations" | "root" | "domain" => {
                ScopeRoot::Root(id.to_string())
            }
            "group" | "folder" | "folders" | "ou" | "mg" | "ep" | "eps" => {
                ScopeRoot::Group(id.to_string())
            }
            "unit" | "project" | "projects" | "proj" | "account" | "sub" | "subscription" => {
                ScopeRoot::Unit(id.to_string())
            }
            other => {
                return Err(format!("unknown scope tier {other:?} in URI {trimmed:?}"));
            }
        };
        Ok(Self { provider, root })
    }

    fn provider_tier_slug(&self) -> &'static str {
        match (self.provider, &self.root) {
            (CloudProvider::Gcp, ScopeRoot::Root(_)) => "org",
            (CloudProvider::Gcp, ScopeRoot::Group(_)) => "folder",
            (CloudProvider::Gcp, ScopeRoot::Unit(_)) => "project",
            (CloudProvider::Aws, ScopeRoot::Root(_)) => "org",
            (CloudProvider::Aws, ScopeRoot::Group(_)) => "ou",
            (CloudProvider::Aws, ScopeRoot::Unit(_)) => "account",
            (CloudProvider::Azure, ScopeRoot::Root(_)) => "root",
            (CloudProvider::Azure, ScopeRoot::Group(_)) => "mg",
            (CloudProvider::Azure, ScopeRoot::Unit(_)) => "sub",
            (CloudProvider::Hwc, ScopeRoot::Root(_)) => "domain",
            (CloudProvider::Hwc, ScopeRoot::Group(_)) => "ep",
            (CloudProvider::Hwc, ScopeRoot::Unit(_)) => "project",
        }
    }
}

impl std::fmt::Display for ScopeUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}/{}",
            self.provider.id(),
            self.provider_tier_slug(),
            self.root.id()
        )
    }
}

impl FromStr for ScopeUri {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Two-dimensional hydration target: `(account, optional region)`.
///
/// Services with project-wide wildcard listing (GCP `locations/-` or Cloud SQL)
/// use `region: None`; regional endpoints (AWS EC2/RDS, HWC ECS/RDS) fan out
/// over concrete `(account, Some(region))` pairs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScanTarget {
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl ScanTarget {
    pub fn account_only(account: impl Into<String>) -> Self {
        Self {
            account: account.into(),
            region: None,
        }
    }

    pub fn regional(account: impl Into<String>, region: impl Into<String>) -> Self {
        let r = region.into();
        Self {
            account: account.into(),
            region: if r.is_empty() { None } else { Some(r) },
        }
    }
}

impl std::fmt::Display for ScanTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.region.as_deref() {
            Some(r) if !r.is_empty() => write!(f, "{}/{r}", self.account),
            _ => f.write_str(&self.account),
        }
    }
}

/// Validated, normalized multi-cloud scope input (CLI/TUI agnostic).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudScopeQuery {
    pub provider: Option<CloudProvider>,
    /// Roots (org/MG/domain), groups (folder/OU/MG/EP), or leaf units.
    pub roots: Vec<ScopeRoot>,
    /// Explicit region set (empty = provider/profile default).
    pub regions: Vec<String>,
    /// Profile-driven environment filter (`alpha | beta | pro`, org-local).
    pub env_mode: Option<String>,
    /// Recurse under management/group roots.
    pub recursive: bool,
    /// Auto-discover everything accessible to the caller.
    pub accessible: bool,
}

/// Node kind in the resolved neutral hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudNodeKind {
    /// Org root | Tenant Root Management Group | IAM Domain.
    Management,
    /// Folder | OU | Child Management Group | Enterprise Project.
    Group,
    /// Project | Account | Subscription.
    Unit,
}

/// One node of the resolved hierarchy tree (TUI scope pane).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudHierarchyNode {
    pub kind: CloudNodeKind,
    pub id: String,
    pub display_name: String,
    pub children: Vec<CloudHierarchyNode>,
}

/// A resolved tenant unit (GCP project | AWS account | Azure subscription | HWC EP/project).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountNode {
    pub id: String,
    /// Alternate identifiers reported by fleet indexes (e.g. GCP `project_number`,
    /// AWS account alias).
    #[serde(default)]
    pub aliases: Vec<String>,
    pub display_name: String,
    /// Ancestry display names, root-first.
    pub ancestry_path: Vec<String>,
    /// Ancestry ids matching `ancestry_path`.
    pub ancestry_ids: Vec<String>,
    /// Labels (GCP) / tags (AWS/Azure/HWC).
    pub tags: BTreeMap<String, String>,
    /// Inferred deployment mode (`alpha | beta | pro`) from profile mode map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inferred_mode: Option<String>,
    /// `ACTIVE`, `Enabled`, etc.
    pub status: String,
    /// Provider-specific extras (account email, subscription tenant, etc.).
    #[serde(default)]
    pub provider_data: Value,
}

/// A fleet-index search root (CAI path | RE2 aggregator view | ARG MG | RMS domain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetScope {
    /// Provider-native scope path (e.g. `folders/123`, view ARN, MG id, domain id).
    pub path: String,
    /// Region the index query is issued against, if regional.
    pub region: Option<String>,
}

/// Non-fatal discovery problem (e.g. 403 on one subfolder / OU / subscription).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudScopeWarning {
    pub scope: String,
    pub message: String,
}

/// Fully resolved neutral scope: hierarchy tree + deduplicated tenant units +
/// minimal covering fleet-index roots + non-fatal warnings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudScopeTree {
    pub provider: Option<CloudProvider>,
    pub roots: Vec<CloudHierarchyNode>,
    pub accounts: Vec<AccountNode>,
    pub fleet_roots: Vec<FleetScope>,
    pub warnings: Vec<CloudScopeWarning>,
}

impl CloudScopeTree {
    /// Resolve a fleet-reported identifier or alias (such as a GCP project
    /// number) to the canonical [`AccountNode::id`]. Unknown values pass through.
    pub fn account_id_for(&self, id_or_alias: &str) -> String {
        if let Some(a) = self.accounts.iter().find(|a| a.id == id_or_alias) {
            return a.id.clone();
        }
        self.accounts
            .iter()
            .find(|a| {
                a.aliases
                    .iter()
                    .any(|al| !al.is_empty() && al == id_or_alias)
            })
            .map(|a| a.id.clone())
            .unwrap_or_else(|| id_or_alias.to_string())
    }

    /// Expand resolved accounts into sorted, deduplicated [`ScanTarget`]s.
    ///
    /// When `regions` is empty, returns one account-only target per account
    /// (for project-wide endpoints). Otherwise returns the `(account × region)`
    /// matrix for regional service fan-out.
    pub fn scan_targets(&self, regions: &[String]) -> Vec<ScanTarget> {
        let clean_regions: Vec<&str> = regions
            .iter()
            .map(String::as_str)
            .filter(|r| !r.is_empty())
            .collect();
        let mut set = BTreeSet::new();
        for acct in &self.accounts {
            if clean_regions.is_empty() {
                set.insert(ScanTarget::account_only(&acct.id));
            } else {
                for r in &clean_regions {
                    set.insert(ScanTarget::regional(&acct.id, *r));
                }
            }
        }
        set.into_iter().collect()
    }

    /// True when the tree resolved to zero tenant units.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_account(id: &str, alias: &str) -> AccountNode {
        AccountNode {
            id: id.into(),
            aliases: if alias.is_empty() {
                vec![]
            } else {
                vec![alias.into()]
            },
            display_name: id.into(),
            ancestry_path: vec![],
            ancestry_ids: vec![],
            tags: BTreeMap::new(),
            inferred_mode: Some("pro".into()),
            status: "ACTIVE".into(),
            provider_data: Value::Null,
        }
    }

    #[test]
    fn scope_root_serialization_and_accessors() {
        let r = ScopeRoot::Root("o-abc".into());
        let g = ScopeRoot::Group("ou-123".into());
        let u = ScopeRoot::Unit("123456789012".into());
        assert_eq!(r.kind_slug(), "org");
        assert_eq!(g.kind_slug(), "group");
        assert_eq!(u.kind_slug(), "unit");
        assert_eq!(g.id(), "ou-123");
        assert_eq!(
            serde_json::to_string(&g).unwrap(),
            r#"{"kind":"group","id":"ou-123"}"#
        );
    }

    #[test]
    fn account_id_for_resolves_canonical_and_aliases() {
        let tree = CloudScopeTree {
            provider: Some(CloudProvider::Gcp),
            roots: vec![],
            accounts: vec![
                sample_account("app-pro", "987654321"),
                sample_account("app-beta", ""),
            ],
            fleet_roots: vec![],
            warnings: vec![],
        };
        assert!(!tree.is_empty());
        assert_eq!(tree.account_id_for("app-pro"), "app-pro");
        assert_eq!(tree.account_id_for("987654321"), "app-pro");
        assert_eq!(tree.account_id_for("unknown-id"), "unknown-id");
        assert_eq!(tree.account_id_for(""), "");
    }

    #[test]
    fn scan_targets_1d_and_2d_expansion() {
        let tree = CloudScopeTree {
            provider: Some(CloudProvider::Aws),
            roots: vec![],
            accounts: vec![sample_account("222", ""), sample_account("111", "")],
            fleet_roots: vec![],
            warnings: vec![],
        };
        let one_d = tree.scan_targets(&[]);
        assert_eq!(one_d.len(), 2);
        assert_eq!(one_d[0].to_string(), "111");

        let two_d = tree.scan_targets(&["us-east-1".into(), "ap-southeast-1".into()]);
        assert_eq!(two_d.len(), 4);
        assert_eq!(two_d[0].to_string(), "111/ap-southeast-1");
        assert_eq!(two_d[1].to_string(), "111/us-east-1");
        assert_eq!(ScanTarget::regional("111", "").region, None);
    }

    #[test]
    fn scope_uri_parses_prefixed_and_legacy_bare() {
        let legacy = ScopeUri::from_str("folder/12345").unwrap();
        assert_eq!(legacy.provider, CloudProvider::Gcp);
        assert_eq!(legacy.root, ScopeRoot::Group("12345".into()));
        assert_eq!(legacy.to_string(), "gcp:folder/12345");

        let aws = ScopeUri::parse("aws:ou/ou-abcd-12345678").unwrap();
        assert_eq!(aws.provider, CloudProvider::Aws);
        assert_eq!(aws.root, ScopeRoot::Group("ou-abcd-12345678".into()));
        assert_eq!(aws.to_string(), "aws:ou/ou-abcd-12345678");

        let az = ScopeUri::parse("azure:sub/0000-1111").unwrap();
        assert_eq!(az.to_string(), "azure:sub/0000-1111");

        let hwc = ScopeUri::parse("hwc:ep/0").unwrap();
        assert_eq!(hwc.to_string(), "hwc:ep/0");

        for (uri, expected) in [
            ("gcp:org/1", "gcp:org/1"),
            ("gcp:project/p", "gcp:project/p"),
            ("aws:org/o-1", "aws:org/o-1"),
            ("aws:account/123", "aws:account/123"),
            ("azure:root/t-1", "azure:root/t-1"),
            ("azure:mg/core", "azure:mg/core"),
            ("hwc:domain/d-1", "hwc:domain/d-1"),
            ("hwc:project/p-1", "hwc:project/p-1"),
        ] {
            assert_eq!(ScopeUri::parse(uri).unwrap().to_string(), expected);
        }

        assert!(ScopeUri::parse("").is_err());
        assert!(ScopeUri::parse("oci:org/1").is_err());
        assert!(ScopeUri::parse("aws:onlytier").is_err());
        assert!(ScopeUri::parse("aws:ou/").is_err());
        assert!(ScopeUri::parse("aws:bogus/1").is_err());
    }
}
