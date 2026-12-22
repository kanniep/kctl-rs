//! Config & org profiles: ~/.config/kctl/config.toml + profiles/`<name>`.toml.
//!
//! Schema-compatible with Python kctl (pydantic models): unknown keys are
//! tolerated so both binaries can share the same config directory during
//! migration. Zero org branding lives here (invariant #1) — all org
//! conventions come from user-local profile files.
//!
//! All file I/O is async (tokio::fs) — never blocks the event loop.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::fs;

use crate::error::CoreError;
use crate::paths;

/// Default project-suffix -> deployment-mode map (profile-overridable).
pub fn default_mode_map() -> BTreeMap<String, String> {
    [
        ("alpha", "alpha"),
        ("beta", "beta"),
        ("pro", "pro"),
        ("prod", "pro"),
        ("prd", "pro"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn default_report_dir() -> String {
    "./reports".to_string()
}

/// `[defaults]` section of config.toml.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Defaults {
    pub quota_project: Option<String>,
    pub region: Option<String>,
    pub report_dir: String,
    pub update_check: bool,
    pub profile: Option<String>,
    /// Read-only mode: disable all mutations (TUI actions and CLI --apply).
    pub readonly: bool,
    /// TUI skin name (classic | catppuccin | dracula); KCTL_SKIN env overrides.
    pub skin: Option<String>,
    /// Persisted per-view TUI column layouts (view key -> ordered column keys).
    pub layouts: BTreeMap<String, Vec<String>>,
    /// Named scope bookmarks (name -> scope string, e.g. "org/123"); :bookmark / :go.
    pub bookmarks: BTreeMap<String, String>,
    /// LLM narration / agent settings (OpenAI-compatible endpoint).
    pub ai: AiConfig,
    /// TUI layout preferences ([defaults.ui]); session toggles are not written back.
    pub ui: UiConfig,
}

/// `[defaults.ui]` — TUI pane sizing and wrapping preferences.
///
/// Mirrors the industry pattern (k9s/sofka/lazygit): discrete screen modes and
/// config-driven pane shares instead of free-form drag resizing. Values are
/// clamped by the TUI at load time; out-of-range config never breaks layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiConfig {
    /// Scope tree share of terminal width, percent (clamped 15..=60).
    pub tree_percent: u16,
    /// Inspector/ops drawer share of the table column height, percent (clamped 15..=70).
    pub bottom_percent: u16,
    /// Auto-hide the scope tree below this terminal width; the toggle preference
    /// is preserved and the tree returns when the terminal widens.
    pub min_width: u16,
    /// Wrap long lines in inspector/drawer/diff/help (`w` toggles per session).
    pub detail_wrap: bool,
    /// Enable mouse capture (clicks, wheel, drag-resize) in the TUI.
    /// Set to `false` (or pass `--no-mouse` / `KCTL_NO_MOUSE=1`) to preserve
    /// native terminal/browser text selection without holding Shift.
    pub mouse: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            tree_percent: 25,
            bottom_percent: 35,
            min_width: 100,
            detail_wrap: true,
            mouse: true,
        }
    }
}

/// Authentication scheme for `[defaults.ai]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiAuthMode {
    /// Read bearer key from `api_key_env` (omits header if unset/empty, so local servers work).
    #[default]
    #[serde(alias = "api_key")]
    ApiKey,
    /// Authenticate via GCP Application Default Credentials (`TokenProvider`) for Vertex AI.
    #[serde(alias = "gcp_adc", alias = "vertex")]
    GcpAdc,
    /// Explicitly omit `Authorization` (Ollama, vLLM, LM Studio).
    None,
}

/// `[defaults.ai]` — LLM narration and operations agent settings.
///
/// The API key is read from `api_key_env` at call time and never persisted.
/// `base_url` may point at OpenAI, Gemini's OpenAI-compatible endpoint, Vertex AI,
/// Ollama, vLLM, or any local server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    /// Master switch for AI narration / agent features.
    pub enabled: bool,
    /// OpenAI-compatible API base (no trailing /chat/completions).
    pub base_url: String,
    /// Model name passed to the provider.
    pub model: String,
    /// Environment variable holding the API key.
    pub api_key_env: String,
    /// Per-request timeout in seconds.
    pub timeout_secs: u64,
    /// Authentication mode (`api-key` | `gcp-adc` | `none`).
    pub auth: AiAuthMode,
    /// Optional GCP project for Vertex AI OpenAI-compatible endpoints (`auth = "gcp-adc"`).
    pub vertex_project: Option<String>,
    /// Vertex AI location (`"global"` by default, or regional such as `"us-central1"`).
    pub vertex_location: String,
    /// Maximum tool-calling turns per agent query.
    pub max_turns: usize,
    /// Optional reasoning depth (`"minimal"` | `"low"` | `"medium"` | `"high"`).
    pub reasoning_effort: Option<String>,
    /// Wire protocol backend: "openai" (chat completions, default), "responses"
    /// (native OpenAI Responses API), or "anthropic" (native Messages API).
    /// None auto-detects Anthropic from claude-* models / anthropic.com URLs.
    pub backend: Option<String>,
    /// Maximum output tokens per model turn (required by Anthropic; sent as
    /// max_output_tokens on the Responses API).
    pub max_output_tokens: u64,
    /// Assumed model context window in tokens for observation masking and
    /// history compaction (0 disables context management).
    pub context_window: usize,
    /// Recent tool-calling turns whose outputs are never masked.
    pub mask_keep_turns: usize,
    /// Enable rolling observation masking + history compaction.
    pub compaction: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://api.openai.com/v1".into(),
            model: "gpt-4o-mini".into(),
            api_key_env: "OPENAI_API_KEY".into(),
            timeout_secs: 60,
            auth: AiAuthMode::ApiKey,
            vertex_project: None,
            vertex_location: "global".into(),
            max_turns: 12,
            reasoning_effort: None,
            backend: None,
            max_output_tokens: 8192,
            context_window: 131_072,
            mask_keep_turns: 4,
            compaction: true,
        }
    }
}

impl AiConfig {
    /// Build the Vertex AI OpenAI-compatible base URL for a project and location.
    pub fn vertex_openapi_url(project: &str, location: &str) -> String {
        let loc = if location.trim().is_empty() {
            "global"
        } else {
            location.trim()
        };
        if loc == "global" {
            format!(
                "https://aiplatform.googleapis.com/v1/projects/{project}/locations/global/endpoints/openapi"
            )
        } else {
            format!(
                "https://{loc}-aiplatform.googleapis.com/v1/projects/{project}/locations/{loc}/endpoints/openapi"
            )
        }
    }

    /// Resolve the effective base URL, auto-constructing the Vertex AI OpenAI
    /// endpoint when `auth == GcpAdc` and `base_url` is unset, `"vertex"`, or
    /// still at the stock OpenAI default.
    pub fn resolve_base_url(&self, fallback_project: Option<&str>) -> Result<String, String> {
        let trimmed = self.base_url.trim().trim_end_matches('/');
        let needs_vertex_url = self.auth == AiAuthMode::GcpAdc
            && (trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("vertex")
                || trimmed == "https://api.openai.com/v1");
        if needs_vertex_url {
            let project = self
                .vertex_project
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| fallback_project.map(str::trim).filter(|s| !s.is_empty()))
                .ok_or_else(|| {
                    "Vertex AI (auth = gcp-adc) requires defaults.ai.vertex_project, defaults.quota_project, or an active project scope".to_string()
                })?;
            Ok(Self::vertex_openapi_url(project, &self.vertex_location))
        } else {
            Ok(trimmed.to_string())
        }
    }
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            quota_project: None,
            region: None,
            report_dir: default_report_dir(),
            update_check: true,
            profile: None,
            readonly: false,
            skin: None,
            layouts: BTreeMap::new(),
            bookmarks: BTreeMap::new(),
            ai: AiConfig::default(),
            ui: UiConfig::default(),
        }
    }
}

/// `[artifact_registry]` section of config.toml.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArtifactRegistry {
    pub index_url: Option<String>,
    pub binary_project: Option<String>,
    pub binary_location: Option<String>,
    pub binary_repo: Option<String>,
}

/// Root config.toml model.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub defaults: Defaults,
    pub artifact_registry: ArtifactRegistry,
}

/// `[cmek]` profile section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CmekProfile {
    pub kms_project_template: String,
    pub keyring_template: String,
    pub key_template: String,
}

impl Default for CmekProfile {
    fn default() -> Self {
        Self {
            kms_project_template: "kms-{mode}".into(),
            keyring_template: "{mode}-shared-cmek-keyring".into(),
            key_template: "{mode}-{service}-cmek-key".into(),
        }
    }
}

/// `[logging]` profile section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingProfile {
    pub log_project_template: String,
    pub log_bucket_template: String,
    pub log_sink_template: String,
}

impl Default for LoggingProfile {
    fn default() -> Self {
        Self {
            log_project_template: "log-{mode}".into(),
            log_bucket_template: "log-{mode}-bucket".into(),
            log_sink_template: "log-{mode}-logsink".into(),
        }
    }
}

/// `[harden]` profile section (Phase 4 consumer; parsed now for compatibility).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HardenProfile {
    pub exceptions_file: Option<String>,
    pub projects_file: Option<String>,
    pub rule_subset_file: Option<String>,
    pub report_bucket: Option<String>,
    pub report_prefix: String,
    pub slug_aliases: BTreeMap<String, String>,
    pub governance_checklist: Vec<serde_json::Value>,
    pub cmek_auto_bucket_prefixes: Vec<String>,
}

/// `[distribution]` profile section.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DistributionProfile {
    pub python_index_url: Option<String>,
    pub binary_ar_project: Option<String>,
    pub binary_ar_location: Option<String>,
    pub binary_ar_repo: Option<String>,
}

/// `[aws]` profile section (user-local org conventions; zero org branding in code).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AwsProfile {
    pub profile: Option<String>,
    pub assume_role_name: Option<String>,
    pub external_id: Option<String>,
    pub aggregator_region: Option<String>,
    pub default_regions: Vec<String>,
}

impl Default for AwsProfile {
    fn default() -> Self {
        Self {
            profile: None,
            assume_role_name: None,
            external_id: None,
            aggregator_region: None,
            default_regions: vec!["us-east-1".to_string()],
        }
    }
}

/// `[azure]` profile section (user-local org conventions).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AzureProfile {
    pub default_management_group: Option<String>,
    pub tenant_id: Option<String>,
    pub exclude_subscriptions: Vec<String>,
}

/// `[hwc]` profile section (user-local org conventions).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HwcProfile {
    pub domain_name: Option<String>,
    /// `"aksk"` (SDK-HMAC-SHA256, preferred) or `"token"` (IAM X-Subject-Token).
    pub auth_mode: String,
    pub default_regions: Vec<String>,
    pub default_enterprise_project: String,
}

impl Default for HwcProfile {
    fn default() -> Self {
        Self {
            domain_name: None,
            auth_mode: "aksk".to_string(),
            default_regions: vec!["ap-southeast-3".to_string()],
            default_enterprise_project: "0".to_string(),
        }
    }
}

/// A switchable org profile (profiles/`<name>`.toml).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub org_id: Option<String>,
    pub default_region: Option<String>,
    pub quota_project: Option<String>,
    pub alert_email: Option<String>,
    pub alert_channel_name: Option<String>,
    pub alert_emails: BTreeMap<String, String>,
    pub billing_accounts: BTreeMap<String, String>,
    pub spoke_project_template: String,
    pub app_project_template: String,
    pub aws_sa_template: String,
    pub project_mode_map: BTreeMap<String, String>,
    pub cmek: CmekProfile,
    pub logging: LoggingProfile,
    pub harden: HardenProfile,
    /// `[iam]` is consumed in Phase 2; kept as opaque TOML/JSON for forward compat.
    pub iam: serde_json::Value,
    pub distribution: DistributionProfile,
    pub aws: AwsProfile,
    pub azure: AzureProfile,
    pub hwc: HwcProfile,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: String::new(),
            org_id: None,
            default_region: None,
            quota_project: None,
            alert_email: None,
            alert_channel_name: None,
            alert_emails: BTreeMap::new(),
            billing_accounts: BTreeMap::new(),
            spoke_project_template: "spoke-{mode}".into(),
            app_project_template: "app-{mode}".into(),
            aws_sa_template: "ra-host-aws-sa@{app_project}.iam.gserviceaccount.com".into(),
            project_mode_map: default_mode_map(),
            cmek: CmekProfile::default(),
            logging: LoggingProfile::default(),
            harden: HardenProfile::default(),
            iam: serde_json::Value::Null,
            distribution: DistributionProfile::default(),
            aws: AwsProfile::default(),
            azure: AzureProfile::default(),
            hwc: HwcProfile::default(),
        }
    }
}

impl Profile {
    /// Effective suffix -> mode map (falls back to the portable default).
    pub fn mode_map(&self) -> BTreeMap<String, String> {
        if self.project_mode_map.is_empty() {
            default_mode_map()
        } else {
            self.project_mode_map.clone()
        }
    }
}

/// Load config.toml from an explicit directory (test-friendly). Async I/O.
pub async fn load_config_from(dir: &Path) -> Result<Config, CoreError> {
    let path = dir.join("config.toml");
    let raw = match fs::read_to_string(&path).await {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(e.into()),
    };
    let cfg: Config = toml::from_str(&raw)
        .map_err(|e| CoreError::Config(format!("Invalid TOML in {}: {e}", path.display())))?;
    Ok(cfg)
}

/// Load config.toml from the standard (env-overridable) location.
pub async fn load_config() -> Result<Config, CoreError> {
    load_config_from(&paths::config_dir()).await
}

/// Serialize and write config.toml into an explicit directory. Async I/O.
pub async fn write_config_to(dir: &Path, cfg: &Config) -> Result<PathBuf, CoreError> {
    let path = dir.join("config.toml");
    fs::create_dir_all(dir).await?;
    let raw = toml::to_string_pretty(cfg)
        .map_err(|e| CoreError::Config(format!("cannot serialize config: {e}")))?;
    // Atomic: write a sibling temp file then rename over the target so a crash
    // never leaves a half-written config (sofka atomicfile lesson).
    let tmp = dir.join(".config.toml.tmp");
    fs::write(&tmp, raw).await?;
    fs::rename(&tmp, &path).await?;
    Ok(path)
}

/// Write config.toml to the standard location.
pub async fn write_config(cfg: &Config) -> Result<PathBuf, CoreError> {
    write_config_to(&paths::config_dir(), cfg).await
}

/// Load a named profile from an explicit config directory. Async I/O.
pub async fn load_profile_from(dir: &Path, name: &str) -> Result<Profile, CoreError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(CoreError::Config(format!("invalid profile name {name:?}")));
    }
    let path = dir.join("profiles").join(format!("{name}.toml"));
    let raw = match fs::read_to_string(&path).await {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CoreError::Config(format!(
                "profile '{name}' not found at {}",
                path.display()
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let profile: Profile = toml::from_str(&raw)
        .map_err(|e| CoreError::Config(format!("Invalid TOML in {}: {e}", path.display())))?;
    if profile.name.trim().is_empty() {
        return Err(CoreError::Config(format!(
            "profile at {} is missing required 'name' key",
            path.display()
        )));
    }
    Ok(profile)
}

/// Load a named profile from the standard profiles directory.
pub async fn load_profile(name: &str) -> Result<Profile, CoreError> {
    load_profile_from(&paths::config_dir(), name).await
}

/// Resolve the active profile referenced by config.defaults.profile (if any).
pub async fn active_profile(cfg: &Config) -> Result<Option<Profile>, CoreError> {
    match cfg.defaults.profile.as_deref() {
        Some(name) if !name.trim().is_empty() => Ok(Some(load_profile(name.trim()).await?)),
        _ => Ok(None),
    }
}

/// List available profile names (sorted stems of profiles/*.toml). Async I/O.
pub async fn list_profiles() -> Vec<String> {
    let mut names = Vec::new();
    let Ok(mut entries) = fs::read_dir(paths::profiles_dir()).await else {
        return names;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let p = entry.path();
        if p.extension().and_then(|x| x.to_str()) == Some("toml")
            && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
        {
            names.push(stem.to_string());
        }
    }
    names.sort();
    names
}

/// Effective quota project: explicit flag > config defaults > active profile.
pub fn resolve_quota_project(
    flag: Option<&str>,
    cfg: &Config,
    profile: Option<&Profile>,
) -> Option<String> {
    flag.filter(|s| !s.trim().is_empty())
        .map(str::to_string)
        .or_else(|| cfg.defaults.quota_project.clone())
        .or_else(|| profile.and_then(|p| p.quota_project.clone()))
}

/// Infer deployment mode from the project-ID suffix using the profile mode map.
/// Returns None for unknown suffixes (callers decide whether that is fatal).
pub fn infer_mode(project_id: &str, mode_map: &BTreeMap<String, String>) -> Option<String> {
    if !project_id.contains('-') {
        return None;
    }
    let suffix = project_id.rsplit('-').next().unwrap_or("").to_lowercase();
    mode_map.get(&suffix).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_config_yields_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = load_config_from(tmp.path()).await.unwrap();
        assert!(cfg.defaults.update_check);
        assert_eq!(cfg.defaults.report_dir, "./reports");
        assert!(cfg.defaults.quota_project.is_none());
    }

    #[tokio::test]
    async fn bookmarks_persist_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        assert!(cfg.defaults.bookmarks.is_empty());
        cfg.defaults
            .bookmarks
            .insert("prod".into(), "org/123".into());
        write_config_to(dir.path(), &cfg).await.unwrap();
        let loaded = load_config_from(dir.path()).await.unwrap();
        assert_eq!(loaded.defaults.bookmarks.get("prod").unwrap(), "org/123");
        assert!(!dir.path().join(".config.toml.tmp").exists());
    }

    #[tokio::test]
    async fn layouts_persist_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        assert!(cfg.defaults.layouts.is_empty());
        cfg.defaults
            .layouts
            .insert("run".into(), vec!["name".into(), "status".into()]);
        write_config_to(dir.path(), &cfg).await.unwrap();
        let loaded = load_config_from(dir.path()).await.unwrap();
        assert_eq!(
            loaded.defaults.layouts.get("run").unwrap(),
            &vec!["name", "status"]
        );
        // Atomic write leaves no temp file behind.
        assert!(!dir.path().join(".config.toml.tmp").exists());
    }

    #[tokio::test]
    async fn config_roundtrip_and_unknown_keys_tolerated() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("config.toml"),
            "[defaults]\nquota_project = \"ops-alpha\"\nprofile = \"acme\"\nfuture_key = 1\n",
        )
        .await
        .unwrap();
        let cfg = load_config_from(tmp.path()).await.unwrap();
        assert_eq!(cfg.defaults.quota_project.as_deref(), Some("ops-alpha"));
        assert_eq!(cfg.defaults.profile.as_deref(), Some("acme"));
        let path = write_config_to(tmp.path(), &cfg).await.unwrap();
        let cfg2 = load_config_from(tmp.path()).await.unwrap();
        assert_eq!(cfg2.defaults.quota_project, cfg.defaults.quota_project);
        assert!(path.exists());
    }

    #[tokio::test]
    async fn invalid_toml_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("config.toml"), "[defaults\n")
            .await
            .unwrap();
        assert!(load_config_from(tmp.path()).await.is_err());
    }

    #[tokio::test]
    async fn profile_load_defaults_and_mode_map() {
        let tmp = tempfile::tempdir().unwrap();
        let profiles = tmp.path().join("profiles");
        fs::create_dir_all(&profiles).await.unwrap();
        fs::write(
            profiles.join("acme.toml"),
            "name = \"acme\"\norg_id = \"123456789012\"\nquota_project = \"ops-alpha\"\n[harden]\nreport_prefix = \"x\"\n[iam]\npresets = { admin = [\"roles/viewer\"] }\n",
        )
        .await
        .unwrap();
        let p = load_profile_from(tmp.path(), "acme").await.unwrap();
        assert_eq!(p.org_id.as_deref(), Some("123456789012"));
        assert_eq!(p.mode_map().get("prod").map(String::as_str), Some("pro"));
        assert_eq!(p.harden.report_prefix, "x");
        assert!(p.iam.get("presets").is_some());
        assert!(load_profile_from(tmp.path(), "nope").await.is_err());
        assert!(load_profile_from(tmp.path(), "../evil").await.is_err());
    }

    #[test]
    fn quota_resolution_precedence() {
        let mut cfg = Config::default();
        let mut profile = Profile {
            name: "acme".into(),
            quota_project: Some("profile-quota".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_quota_project(Some("flag-quota"), &cfg, Some(&profile)).as_deref(),
            Some("flag-quota")
        );
        cfg.defaults.quota_project = Some("cfg-quota".into());
        assert_eq!(
            resolve_quota_project(None, &cfg, Some(&profile)).as_deref(),
            Some("cfg-quota")
        );
        cfg.defaults.quota_project = None;
        assert_eq!(
            resolve_quota_project(None, &cfg, Some(&profile)).as_deref(),
            Some("profile-quota")
        );
        profile.quota_project = None;
        assert_eq!(resolve_quota_project(None, &cfg, Some(&profile)), None);
    }

    #[test]
    fn mode_inference() {
        let map = default_mode_map();
        assert_eq!(infer_mode("app-alpha", &map).as_deref(), Some("alpha"));
        assert_eq!(infer_mode("app-prod", &map).as_deref(), Some("pro"));
        assert_eq!(infer_mode("app-pro", &map).as_deref(), Some("pro"));
        assert_eq!(infer_mode("app-dev", &map), None);
        assert_eq!(infer_mode("nodash", &map), None);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn layouts_toml_roundtrip(
            map in proptest::collection::btree_map(
                "[a-z]{1,8}",
                proptest::collection::vec("[a-z]{1,8}", 0..6),
                0..6,
            )
        ) {
            let mut cfg = Config::default();
            cfg.defaults.layouts = map.clone();
            let raw = toml::to_string(&cfg).unwrap();
            let back: Config = toml::from_str(&raw).unwrap();
            prop_assert_eq!(back.defaults.layouts, map);
        }
    }
}
