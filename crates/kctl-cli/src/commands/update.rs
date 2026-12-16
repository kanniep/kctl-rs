//! kctl update: atomic single-binary self-update with SHA-256 verification.
//!
//! Sources: GitHub Releases (default public repo) or a profile/config-driven
//! Artifact Registry Generic repo. A 24h non-blocking version check caches the
//! latest release in ~/.cache/kctl/version.json and never blocks normal commands.
//! All disk I/O is tokio::fs; archive extraction is brief in-memory CPU work.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use owo_colors::OwoColorize;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

use kctl_core::config::{Config, Profile, active_profile, load_config};
use kctl_core::paths::{cache_dir, version_cache_path};
use kctl_gcp::{TokenProvider, plain_https_client};

pub const GITHUB_REPO: &str = "kanniep/kctl-rs";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const CACHE_TTL_SECS: u64 = 86_400;

#[derive(Args, Clone)]
pub struct UpdateArgs {
    /// Only check for a newer version (no download or replace).
    #[arg(long)]
    pub check: bool,
    /// Install a specific release tag (e.g. v0.2.0).
    #[arg(long, value_name = "TAG")]
    pub version: Option<String>,
    /// Reinstall even if already at the latest version.
    #[arg(long)]
    pub force: bool,
    /// Skip confirmation (required on non-TTY stdin).
    #[arg(long)]
    pub yes: bool,
}

/// Where release metadata + artifacts come from.
#[derive(Debug, Clone)]
pub enum UpdateSource {
    GitHub { repo: String, api_base: String },
    Generic { base_url: String },
}

#[derive(Debug, Clone)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VersionCache {
    pub checked_at: u64,
    pub latest_version: String,
    pub tag: String,
}

// ---- pure helpers -----------------------------------------------------------------------

/// Release asset name for the running platform.
pub fn platform_asset_name() -> Result<String, String> {
    let suffix = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-amd64",
        ("windows", "x86_64") => "windows-amd64",
        (os, arch) => return Err(format!("unsupported platform {os}/{arch}")),
    };
    Ok(format!("kctl-{suffix}.tar.gz"))
}

/// Parse a SHA256SUMS.txt line set for one asset's lowercase hex digest.
pub fn parse_sha256sums(text: &str, asset: &str) -> Option<String> {
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let hash = it.next()?;
        let name = it.next()?;
        if name.trim_start_matches('*') == asset {
            return Some(hash.to_lowercase());
        }
    }
    None
}

fn vtuple(s: &str) -> Vec<u64> {
    s.trim()
        .trim_start_matches('v')
        .split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect()
}

/// True when latest is a strictly newer dotted version than current.
pub fn version_newer(latest: &str, current: &str) -> bool {
    vtuple(latest) > vtuple(current)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn cache_is_stale(c: &VersionCache, now: u64) -> bool {
    now.saturating_sub(c.checked_at) > CACHE_TTL_SECS
}

/// Extract the kctl binary member from an in-memory .tar.gz (brief CPU work).
pub fn extract_kctl_bytes(tar_gz: &[u8]) -> anyhow::Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    let gz = GzDecoder::new(tar_gz);
    let mut ar = tar::Archive::new(gz);
    for entry in ar.entries()? {
        let mut e = entry?;
        let path = e.path()?.to_path_buf();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if (fname == "kctl" || fname == "kctl.exe") && e.header().entry_type().is_file() {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut e, &mut buf)?;
            if buf.is_empty() {
                anyhow::bail!("empty kctl binary in archive");
            }
            return Ok(buf);
        }
    }
    anyhow::bail!("no kctl binary found in archive")
}

/// Streaming SHA-256 of a file (constant memory, async disk reads).
pub async fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Atomically replace target_exe with new_bytes (same-dir temp + rename; 0755 on
/// Unix, rename-aside on Windows where a running executable is locked).
pub async fn atomic_replace(new_bytes: &[u8], target_exe: &Path) -> anyhow::Result<()> {
    let dir = target_exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("target has no parent directory"))?;
    let tmp = dir.join(format!(".kctl-update-{}", std::process::id()));
    tokio::fs::write(&tmp, new_bytes).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).await?;
        tokio::fs::rename(&tmp, target_exe).await?;
    }
    #[cfg(windows)]
    {
        // Windows locks a running executable: it cannot be overwritten or deleted,
        // but it CAN be renamed. Move the running exe aside, then move the new one
        // into place; roll back if the second rename fails so a working binary remains.
        let stem = target_exe
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("kctl");
        let old = dir.join(format!("{stem}.old"));
        let _ = tokio::fs::remove_file(&old).await;
        tokio::fs::rename(target_exe, &old).await?;
        if let Err(e) = tokio::fs::rename(&tmp, target_exe).await {
            let _ = tokio::fs::rename(&old, target_exe).await;
            return Err(e.into());
        }
        let _ = tokio::fs::remove_file(&old).await;
    }
    Ok(())
}

// ---- version cache ----------------------------------------------------------------------

pub async fn read_cache() -> Option<VersionCache> {
    let s = tokio::fs::read_to_string(version_cache_path()).await.ok()?;
    serde_json::from_str(&s).ok()
}

pub async fn write_cache(c: &VersionCache) {
    let _ = tokio::fs::create_dir_all(cache_dir()).await;
    if let Ok(bytes) = serde_json::to_vec(c) {
        let _ = tokio::fs::write(version_cache_path(), bytes).await;
    }
}

// ---- source resolution ------------------------------------------------------------------

pub fn resolve_source(cfg: &Config, profile: Option<&Profile>) -> UpdateSource {
    if let Some(url) = &cfg.artifact_registry.index_url
        && !url.trim().is_empty()
    {
        return UpdateSource::Generic {
            base_url: url.trim().trim_end_matches('/').to_string(),
        };
    }
    let dist = profile.map(|p| &p.distribution);
    let proj = dist
        .and_then(|d| d.binary_ar_project.clone())
        .or_else(|| cfg.artifact_registry.binary_project.clone());
    let loc = dist
        .and_then(|d| d.binary_ar_location.clone())
        .or_else(|| cfg.artifact_registry.binary_location.clone());
    let repo = dist
        .and_then(|d| d.binary_ar_repo.clone())
        .or_else(|| cfg.artifact_registry.binary_repo.clone());
    if let (Some(p), Some(l), Some(r)) = (proj, loc, repo) {
        return UpdateSource::Generic {
            base_url: format!("https://{l}-generic.pkg.dev/{p}/{r}"),
        };
    }
    let api_base = std::env::var("KCTL_UPDATE_API_BASE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.github.com".into());
    UpdateSource::GitHub {
        repo: GITHUB_REPO.into(),
        api_base: api_base.trim().trim_end_matches('/').to_string(),
    }
}

// ---- network ----------------------------------------------------------------------------

fn with_bearer(req: reqwest::RequestBuilder, bearer: Option<&str>) -> reqwest::RequestBuilder {
    match bearer {
        Some(t) => req.bearer_auth(t),
        None => req,
    }
}

async fn download_text(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> anyhow::Result<String> {
    let resp = with_bearer(client.get(url), bearer)
        .send()
        .await?
        .error_for_status()?;
    Ok(resp.text().await?)
}

async fn download_to_file(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    bearer: Option<&str>,
) -> anyhow::Result<()> {
    let resp = with_bearer(client.get(url), bearer)
        .send()
        .await?
        .error_for_status()?;
    let bytes = resp.bytes().await?;
    tokio::fs::write(dest, &bytes).await?;
    Ok(())
}

/// Fetch release metadata + per-asset SHA-256 from the configured source.
pub async fn fetch_manifest(
    client: &reqwest::Client,
    source: &UpdateSource,
    tag: Option<&str>,
    bearer: Option<&str>,
) -> anyhow::Result<ReleaseManifest> {
    match source {
        UpdateSource::GitHub { repo, api_base } => {
            let url = match tag {
                Some(t) => format!("{api_base}/repos/{repo}/releases/tags/{t}"),
                None => format!("{api_base}/repos/{repo}/releases/latest"),
            };
            let resp = client
                .get(&url)
                .header("Accept", "application/vnd.github+json")
                .send()
                .await?
                .error_for_status()?;
            let v: Value = resp.json().await?;
            let tag_name = v["tag_name"].as_str().unwrap_or("").to_string();
            let mut assets: Vec<ReleaseAsset> = v["assets"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|a| ReleaseAsset {
                            name: a["name"].as_str().unwrap_or("").to_string(),
                            url: a["browser_download_url"].as_str().unwrap_or("").to_string(),
                            sha256: None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if let Some(sum_url) = assets
                .iter()
                .find(|a| a.name == "SHA256SUMS.txt")
                .map(|a| a.url.clone())
                && let Ok(text) = download_text(client, &sum_url, bearer).await
            {
                for a in &mut assets {
                    a.sha256 = parse_sha256sums(&text, &a.name);
                }
            }
            Ok(ReleaseManifest {
                version: tag_name.trim_start_matches('v').to_string(),
                tag: tag_name,
                assets,
            })
        }
        UpdateSource::Generic { base_url } => {
            let url = format!("{base_url}/version.json");
            let text = download_text(client, &url, bearer).await?;
            let v: Value = serde_json::from_str(&text)?;
            let version = v["version"].as_str().unwrap_or("").to_string();
            let sha_map = v["sha256"].as_object();
            let mut assets: Vec<ReleaseAsset> = sha_map
                .map(|m| {
                    m.iter()
                        .map(|(name, hash)| ReleaseAsset {
                            name: name.clone(),
                            url: format!("{base_url}/{name}"),
                            sha256: hash.as_str().map(|s| s.to_lowercase()),
                        })
                        .collect()
                })
                .unwrap_or_default();
            assets.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(ReleaseManifest {
                version: version.clone(),
                tag: format!("v{version}"),
                assets,
            })
        }
    }
}

// ---- non-blocking notice ----------------------------------------------------------------

/// Fire-and-forget cache refresh (never awaited by normal commands).
pub fn spawn_version_refresh(cfg: Config, profile: Option<Profile>) {
    tokio::spawn(async move {
        let source = resolve_source(&cfg, profile.as_ref());
        let Ok(client) = plain_https_client().await else {
            return;
        };
        let bearer = match &source {
            UpdateSource::Generic { .. } => TokenProvider::new().token(false).await.ok(),
            _ => None,
        };
        if let Ok(m) = fetch_manifest(&client, &source, None, bearer.as_deref()).await {
            write_cache(&VersionCache {
                checked_at: now_secs(),
                latest_version: m.version,
                tag: m.tag,
            })
            .await;
        }
    });
}

/// Read cached version; spawn a refresh if stale; print a dim notice if newer.
/// Never blocks on the network (refresh is a detached task).
pub async fn maybe_refresh_and_notice() {
    let cache = read_cache().await;
    let stale = cache
        .as_ref()
        .map(|c| cache_is_stale(c, now_secs()))
        .unwrap_or(true);
    if stale && let Ok(cfg) = load_config().await {
        let profile = active_profile(&cfg).await.ok().flatten();
        spawn_version_refresh(cfg, profile);
    }
    if let Some(c) = cache
        && version_newer(&c.latest_version, CURRENT_VERSION)
    {
        use std::io::IsTerminal;
        if std::io::stderr().is_terminal() {
            eprintln!(
                "{}",
                format!(
                    "kctl {} available (current {CURRENT_VERSION}) — run: kctl update",
                    c.latest_version
                )
                .dimmed()
            );
        }
    }
}

// ---- CLI entry --------------------------------------------------------------------------

pub async fn run(args: UpdateArgs) -> anyhow::Result<()> {
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let source = resolve_source(&cfg, profile.as_ref());
    let client = plain_https_client().await?;
    let bearer = match &source {
        UpdateSource::Generic { .. } => TokenProvider::new().token(false).await.ok(),
        _ => None,
    };
    let manifest =
        fetch_manifest(&client, &source, args.version.as_deref(), bearer.as_deref()).await?;
    write_cache(&VersionCache {
        checked_at: now_secs(),
        latest_version: manifest.version.clone(),
        tag: manifest.tag.clone(),
    })
    .await;

    if args.check {
        println!("current: {CURRENT_VERSION}");
        println!("latest:  {} ({})", manifest.version, manifest.tag);
        if version_newer(&manifest.version, CURRENT_VERSION) {
            println!("update available — run: kctl update");
        } else {
            println!("up to date");
        }
        return Ok(());
    }

    if !args.force && manifest.version == CURRENT_VERSION {
        println!("already at {CURRENT_VERSION} (use --force to reinstall)");
        return Ok(());
    }
    if !args.force && !version_newer(&manifest.version, CURRENT_VERSION) {
        println!("already up to date ({CURRENT_VERSION})");
        return Ok(());
    }

    let asset_name = platform_asset_name().map_err(|e| anyhow::anyhow!(e))?;
    let asset = manifest
        .assets
        .iter()
        .find(|a| a.name == asset_name)
        .ok_or_else(|| anyhow::anyhow!("no release asset {asset_name} for this platform"))?;
    let sha = asset.sha256.clone().ok_or_else(|| {
        anyhow::anyhow!("no SHA-256 checksum for {asset_name} — refusing unverified update")
    })?;

    println!(
        "update: {CURRENT_VERSION} -> {} ({})",
        manifest.version, manifest.tag
    );
    println!("asset:  {asset_name}");
    println!("sha256: {sha}");

    if !args.yes {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("non-interactive stdin: pass --yes to confirm the update");
        }
        eprint!("apply this update? [y/N] ");
        let mut line = String::new();
        tokio::io::BufReader::new(tokio::io::stdin())
            .read_line(&mut line)
            .await?;
        if !matches!(line.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("aborted");
            return Ok(());
        }
    }

    let dl = std::env::temp_dir().join(format!("kctl-update-{}.tar.gz", std::process::id()));
    download_to_file(&client, &asset.url, &dl, bearer.as_deref()).await?;
    let actual = sha256_file(&dl).await?;
    if actual != sha {
        let _ = tokio::fs::remove_file(&dl).await;
        anyhow::bail!("SHA-256 mismatch: expected {sha}, got {actual} — update aborted");
    }
    let bytes = tokio::fs::read(&dl).await?;
    let _ = tokio::fs::remove_file(&dl).await;
    let binary = extract_kctl_bytes(&bytes)?;
    let exe = std::env::current_exe()?;
    atomic_replace(&binary, &exe).await?;
    println!("updated kctl to {} ({})", manifest.version, exe.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tar_gz(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut ar = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_entry_type(tar::EntryType::Regular);
            ar.append_data(&mut hdr, "kctl", payload).unwrap();
            let gz = ar.into_inner().unwrap();
            gz.finish().unwrap();
        }
        buf
    }

    #[test]
    fn platform_asset_matches_host() {
        let name = platform_asset_name().unwrap();
        assert!(name.starts_with("kctl-") && name.ends_with(".tar.gz"));
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(name, "kctl-linux-amd64.tar.gz");
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        assert_eq!(name, "kctl-linux-arm64.tar.gz");
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(name, "kctl-darwin-arm64.tar.gz");
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        assert_eq!(name, "kctl-darwin-amd64.tar.gz");
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        assert_eq!(name, "kctl-windows-amd64.tar.gz");
    }

    #[test]
    fn sha256sums_parsing() {
        let text = "abc123  kctl-linux-amd64.tar.gz\ndef456 *kctl-darwin-arm64.tar.gz\n";
        assert_eq!(
            parse_sha256sums(text, "kctl-linux-amd64.tar.gz").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            parse_sha256sums(text, "kctl-darwin-arm64.tar.gz").as_deref(),
            Some("def456")
        );
        assert_eq!(parse_sha256sums(text, "missing"), None);
        assert_eq!(
            parse_sha256sums("ABC  kctl-linux-amd64.tar.gz", "kctl-linux-amd64.tar.gz").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn version_compare() {
        assert!(version_newer("0.2.0", "0.1.0"));
        assert!(version_newer("v1.0.0", "0.9.9"));
        assert!(!version_newer("0.1.0", "0.1.0"));
        assert!(!version_newer("0.1.0", "0.2.0"));
        assert!(version_newer("0.10.0", "0.9.0"));
    }

    #[test]
    fn extract_finds_kctl() {
        let gz = make_tar_gz(b"fake-binary-bytes");
        assert_eq!(extract_kctl_bytes(&gz).unwrap(), b"fake-binary-bytes");
        assert!(extract_kctl_bytes(b"not-a-tar").is_err());
    }

    #[tokio::test]
    async fn sha256_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        tokio::fs::write(&p, b"abc").await.unwrap();
        assert_eq!(
            sha256_file(&p).await.unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn atomic_replace_writes_and_perms() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("kctl");
        tokio::fs::write(&target, b"old").await.unwrap();
        atomic_replace(b"new-binary", &target).await.unwrap();
        assert_eq!(tokio::fs::read(&target).await.unwrap(), b"new-binary");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = tokio::fs::metadata(&target)
                .await
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        assert!(
            !dir.path()
                .join(format!(".kctl-update-{}", std::process::id()))
                .exists()
        );
    }

    #[test]
    fn cache_ttl() {
        let c = VersionCache {
            checked_at: 1000,
            latest_version: "0.2.0".into(),
            tag: "v0.2.0".into(),
        };
        assert!(!cache_is_stale(&c, 1000 + 86_400));
        assert!(cache_is_stale(&c, 1000 + 86_401));
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn make_tar_gz(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut ar = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_entry_type(tar::EntryType::Regular);
            ar.append_data(&mut hdr, "kctl", payload).unwrap();
            ar.into_inner().unwrap().finish().unwrap();
        }
        buf
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex(&h.finalize())
    }

    async fn client() -> reqwest::Client {
        plain_https_client().await.unwrap()
    }

    #[tokio::test]
    async fn github_manifest_attaches_sha256() {
        let server = MockServer::start().await;
        let asset_url = format!("{}/dl/kctl-linux-amd64.tar.gz", server.uri());
        let sums_url = format!("{}/dl/SHA256SUMS.txt", server.uri());
        Mock::given(method("GET"))
            .and(path("/repos/kanniep/kctl-rs/releases/latest"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tag_name": "v0.2.0",
                "assets": [
                    {"name": "kctl-linux-amd64.tar.gz", "browser_download_url": asset_url},
                    {"name": "SHA256SUMS.txt", "browser_download_url": sums_url}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/SHA256SUMS.txt"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("deadbeef  kctl-linux-amd64.tar.gz\n"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let source = UpdateSource::GitHub {
            repo: "kanniep/kctl-rs".into(),
            api_base: server.uri(),
        };
        let m = fetch_manifest(&client().await, &source, None, None)
            .await
            .unwrap();
        assert_eq!(m.version, "0.2.0");
        assert_eq!(m.tag, "v0.2.0");
        let asset = m
            .assets
            .iter()
            .find(|a| a.name == "kctl-linux-amd64.tar.gz")
            .unwrap();
        assert_eq!(asset.sha256.as_deref(), Some("deadbeef"));
    }

    #[tokio::test]
    async fn generic_manifest_from_version_json() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/version.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "version": "0.3.0",
                "sha256": {"kctl-linux-amd64.tar.gz": "CAFE"}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let source = UpdateSource::Generic {
            base_url: server.uri(),
        };
        let m = fetch_manifest(&client().await, &source, None, None)
            .await
            .unwrap();
        assert_eq!(m.version, "0.3.0");
        let asset = &m.assets[0];
        assert_eq!(asset.name, "kctl-linux-amd64.tar.gz");
        assert_eq!(
            asset.url,
            format!("{}/kctl-linux-amd64.tar.gz", server.uri())
        );
        assert_eq!(asset.sha256.as_deref(), Some("cafe"));
    }

    #[test]
    fn extract_accepts_windows_exe_name() {
        let payload: &[u8] = b"windows-kctl-binary";
        let mut buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut ar = tar::Builder::new(gz);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_entry_type(tar::EntryType::Regular);
            ar.append_data(&mut hdr, "kctl.exe", payload).unwrap();
            ar.into_inner().unwrap().finish().unwrap();
        }
        assert_eq!(extract_kctl_bytes(&buf).unwrap(), payload);
    }

    #[tokio::test]
    async fn download_verify_extract_replace_flow() {
        let server = MockServer::start().await;
        let payload = b"the-new-kctl-binary";
        let gz = make_tar_gz(payload);
        let expected = sha256_hex(&gz);
        Mock::given(method("GET"))
            .and(path("/kctl-linux-amd64.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(gz.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let c = client().await;
        let dir = tempfile::tempdir().unwrap();
        let dl = dir.path().join("artifact.tar.gz");
        let url = format!("{}/kctl-linux-amd64.tar.gz", server.uri());
        download_to_file(&c, &url, &dl, None).await.unwrap();
        assert_eq!(sha256_file(&dl).await.unwrap(), expected);
        let extracted = extract_kctl_bytes(&tokio::fs::read(&dl).await.unwrap()).unwrap();
        assert_eq!(extracted, payload);
        let target = dir.path().join("kctl");
        tokio::fs::write(&target, b"old").await.unwrap();
        atomic_replace(&extracted, &target).await.unwrap();
        assert_eq!(tokio::fs::read(&target).await.unwrap(), payload);
        assert_ne!(expected, sha256_hex(b"tampered"));
    }
}
