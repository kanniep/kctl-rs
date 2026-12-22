//! Supported cloud providers.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Cloud provider selector. Serialized lowercase for `--json` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider {
    Gcp,
    Aws,
    Azure,
    /// Huawei Cloud.
    Hwc,
}

impl CloudProvider {
    /// All supported cloud providers in canonical display order.
    pub const ALL: [Self; 4] = [Self::Gcp, Self::Aws, Self::Azure, Self::Hwc];

    /// CLI namespace and config key (`kctl <id> ...`).
    pub const fn id(self) -> &'static str {
        match self {
            Self::Gcp => "gcp",
            Self::Aws => "aws",
            Self::Azure => "azure",
            Self::Hwc => "hwc",
        }
    }

    /// Human-readable name for TUI headers and diagnostics.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Gcp => "Google Cloud",
            Self::Aws => "AWS",
            Self::Azure => "Azure",
            Self::Hwc => "Huawei Cloud",
        }
    }

    /// Case-insensitive parser accepting common CLI/URI aliases.
    pub fn parse_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gcp" | "google" => Some(Self::Gcp),
            "aws" => Some(Self::Aws),
            "azure" | "az" => Some(Self::Azure),
            "hwc" | "huawei" | "huaweicloud" => Some(Self::Hwc),
            _ => None,
        }
    }
}

impl std::fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for CloudProvider {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_id(s)
            .ok_or_else(|| format!("unknown cloud provider {s:?} (expected gcp|aws|azure|hwc)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_display_names_and_roundtrip() {
        let expected = [
            (CloudProvider::Gcp, "gcp", "Google Cloud"),
            (CloudProvider::Aws, "aws", "AWS"),
            (CloudProvider::Azure, "azure", "Azure"),
            (CloudProvider::Hwc, "hwc", "Huawei Cloud"),
        ];
        assert_eq!(CloudProvider::ALL.len(), expected.len());
        for (p, id, name) in expected {
            assert_eq!(p.id(), id);
            assert_eq!(p.display_name(), name);
            assert_eq!(p.to_string(), id);
            assert_eq!(CloudProvider::from_str(id).unwrap(), p);
            let json = serde_json::to_string(&p).unwrap();
            assert_eq!(json, format!("\"{id}\""));
            let back: CloudProvider = serde_json::from_str(&json).unwrap();
            assert_eq!(back, p);
        }
    }

    #[test]
    fn aliases_and_invalid_provider() {
        assert_eq!(
            CloudProvider::parse_id(" GOOGLE "),
            Some(CloudProvider::Gcp)
        );
        assert_eq!(CloudProvider::parse_id("az"), Some(CloudProvider::Azure));
        assert_eq!(
            CloudProvider::parse_id("HuaweiCloud"),
            Some(CloudProvider::Hwc)
        );
        assert_eq!(CloudProvider::parse_id("digitalocean"), None);
        assert!(CloudProvider::from_str("nope").is_err());
    }
}
