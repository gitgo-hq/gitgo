//! Repository-local `.gitgo/config.toml` schema, loader, and generator.

use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::scan::{RepoInventory, read_text_file};

/// Relative path of the repository config file.
pub const CONFIG_REL_PATH: &str = ".gitgo/config.toml";

/// Default Git `Co-authored-by` trailer for `GitGo`-aided commits.
pub const DEFAULT_CO_AUTHOR_TRAILER: &str =
    "Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>";

/// Unified repository configuration loaded from `.gitgo/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoConfig {
    pub git: GitConfig,
    pub merge: MergeConfig,
    pub security: SecurityConfig,
    pub deps: DepsConfig,
    pub apis: ApisConfig,
}

const fn default_true() -> bool {
    true
}

/// Git commit attribution settings under `[git]` in `.gitgo/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GitConfig {
    /// Append a `GitGo` `Co-authored-by` trailer to `GitGo`-aided commits (default: `true`).
    #[serde(default = "default_true")]
    pub co_author: bool,
    /// Optional custom `Co-authored-by:` trailer override (for self-hosted GitHub Apps).
    #[serde(default)]
    pub co_author_trailer: Option<String>,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            co_author: true,
            co_author_trailer: None,
        }
    }
}

impl GitConfig {
    /// Validate `co_author_trailer` when set: single line, no control characters,
    /// starts with `Co-authored-by:`, and includes a non-empty identity.
    pub fn validate(&self) -> Result<(), String> {
        let Some(raw) = self.co_author_trailer.as_deref() else {
            return Ok(());
        };
        if raw.contains(['\n', '\r']) || raw.chars().any(char::is_control) {
            return Err(
                "git.co_author_trailer must be a single line with no control characters".to_owned(),
            );
        }
        let trimmed = raw.trim();
        let Some(prefix) = trimmed.get(..15) else {
            return Err("git.co_author_trailer must start with `Co-authored-by:`".to_owned());
        };
        if !prefix.eq_ignore_ascii_case("co-authored-by:") {
            return Err("git.co_author_trailer must start with `Co-authored-by:`".to_owned());
        }
        if trimmed[15..].trim().is_empty() {
            return Err("git.co_author_trailer must include a co-author identity".to_owned());
        }
        Ok(())
    }

    /// Resolve the effective `Co-authored-by` trailer, or `None` when disabled.
    pub fn effective_co_author_trailer(&self) -> Option<String> {
        if !self.co_author {
            return None;
        }
        Some(self.co_author_trailer.as_deref().map_or_else(
            || DEFAULT_CO_AUTHOR_TRAILER.to_owned(),
            |s| s.trim().to_owned(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MergeConfig {
    pub target: String,
    pub batch: usize,
    pub max_file_bytes: u64,
    pub mass_delete: usize,
    pub stale_days: Option<u32>,
    pub allow_breaking: bool,
    pub allow_ci: bool,
    pub check_commands: Vec<String>,
    pub ignore_paths: Vec<String>,
    pub exclude_prefixes: Vec<String>,
}

impl Default for MergeConfig {
    fn default() -> Self {
        Self {
            target: "main".to_owned(),
            batch: 8,
            max_file_bytes: 50 * 1024 * 1024,
            mass_delete: 300,
            stale_days: Some(7),
            allow_breaking: false,
            allow_ci: false,
            check_commands: Vec::new(),
            ignore_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent boolean security feature toggles in .gitgo/config.toml"
)]
pub struct SecurityConfig {
    pub enabled: bool,
    pub secrets: bool,
    pub sql_migrations: bool,
    pub infra_config: bool,
    pub ignore_paths: Vec<String>,
    /// Paths ignored only during full-tree scans (for example historical applied
    /// SQL migrations). Never ignored during `--staged` or `--base` diff scans.
    pub full_scan_ignore_paths: Vec<String>,
    /// Allowlist patterns for known non-secret matches.
    #[serde(default)]
    pub allow_patterns: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            secrets: true,
            sql_migrations: true,
            infra_config: true,
            ignore_paths: Vec::new(),
            full_scan_ignore_paths: Vec::new(),
            allow_patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DepsConfig {
    pub enabled: bool,
    pub fail_on_severity: String,
    pub ecosystems: Vec<String>,
    pub ignore_advisories: Vec<String>,
}

impl Default for DepsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fail_on_severity: "high".to_owned(),
            ecosystems: Vec::new(),
            ignore_advisories: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApisConfig {
    pub vendors: Vec<String>,
    pub specs: Vec<String>,
}

/// Maximum size accepted for `.gitgo/config.toml` (256 KiB).
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

impl RepoConfig {
    /// Parse a `.gitgo/config.toml` payload from raw bytes, enforcing the
    /// 256 KiB size cap and stripping an optional `UTF-8` BOM.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
            return Err(format!("config exceeds {MAX_CONFIG_BYTES} bytes"));
        }
        let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let text =
            std::str::from_utf8(body).map_err(|e| format!("config is not valid UTF-8: {e}"))?;
        let cfg: Self = toml::from_str(text).map_err(|e| format!("invalid TOML: {e}"))?;
        cfg.git.validate()?;
        Ok(cfg)
    }

    /// Load `.gitgo/config.toml` from `repo_root`, or return `Ok(None)` when
    /// the file does not exist. Refuses symlinks and files over 256 KiB.
    pub fn load(repo_root: &Path) -> Result<Option<Self>, String> {
        let path = repo_root.join(CONFIG_REL_PATH);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("could not stat {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!("refusing non-regular config at {}", path.display()));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "{} exceeds {} bytes",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }
        let bytes =
            std::fs::read(&path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
        Self::parse_bytes(&bytes)
            .map(Some)
            .map_err(|e| format!("invalid {}: {e}", path.display()))
    }

    /// Generate a ready-to-commit `.gitgo/config.toml` from a repository scan
    /// without inspecting files on disk.
    pub fn render_from_inventory(inv: &RepoInventory, target_branch: &str) -> String {
        render_with_root(None, inv, target_branch)
    }

    /// Generate a ready-to-commit `.gitgo/config.toml` from a repository scan
    /// and on-disk root manifests (`package.json`, `Cargo.toml`, `pyproject.toml`,
    /// `go.mod`, lockfiles, and `tsconfig.json`).
    pub fn render_from_inventory_at(
        repo_root: &Path,
        inv: &RepoInventory,
        target_branch: &str,
    ) -> String {
        render_with_root(Some(repo_root), inv, target_branch)
    }
}

/// Detect sensible, runnable `check_commands` for a repository from its
/// inventory and (when available) on-disk root manifests.
pub fn detect_check_commands(repo_root: Option<&Path>, inv: &RepoInventory) -> Vec<String> {
    let mut checks = Vec::new();
    if let Some(cmd) = detect_rust_check(repo_root, inv) {
        checks.push(cmd);
    }
    if let Some(cmd) = detect_node_check(repo_root, inv) {
        checks.push(cmd);
    }
    if let Some(cmd) = detect_go_check(repo_root, inv) {
        checks.push(cmd);
    }
    if let Some(cmd) = detect_python_check(repo_root, inv) {
        checks.push(cmd);
    }
    checks
}

fn render_with_root(repo_root: Option<&Path>, inv: &RepoInventory, target_branch: &str) -> String {
    let toml_str = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    let toml_list = |items: &[&str]| {
        let mut s = String::from("[");
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            s.push_str(&toml_str(item));
        }
        s.push(']');
        s
    };

    let mut out = String::new();
    let _ = writeln!(out, "# GitGo repository configuration (https://gitgo.dev)");
    let _ = writeln!(
        out,
        "# Checked by `gitgo check`, `gitgo merge`, and GitGo CI.\n"
    );

    let _ = writeln!(out, "[git]");
    let _ = writeln!(out, "co_author = true");
    let _ = writeln!(
        out,
        "# co_author_trailer = {}",
        toml_str(DEFAULT_CO_AUTHOR_TRAILER)
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "[merge]");
    let _ = writeln!(out, "target = {}", toml_str(target_branch));
    let _ = writeln!(out, "batch = 8");
    let _ = writeln!(out, "allow_ci = false");

    let checks = detect_check_commands(repo_root, inv);
    if !checks.is_empty() {
        let check_refs: Vec<&str> = checks.iter().map(String::as_str).collect();
        let _ = writeln!(out, "check_commands = {}", toml_list(&check_refs));
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "[security]");
    let _ = writeln!(out, "enabled = true");
    let _ = writeln!(out, "secrets = true");
    let _ = writeln!(out, "sql_migrations = true");
    let _ = writeln!(out, "infra_config = true");
    let _ = writeln!(out, "# ignore_paths = []");
    let _ = writeln!(out, "# allow_patterns = []");
    let _ = writeln!(out);

    let mut ecosystems: Vec<&str> = inv.manifests.iter().map(|m| m.ecosystem.as_str()).collect();
    ecosystems.sort_unstable();
    ecosystems.dedup();

    let _ = writeln!(out, "[deps]");
    let _ = writeln!(out, "enabled = true");
    let _ = writeln!(out, "fail_on_severity = \"high\"");
    if !ecosystems.is_empty() {
        let _ = writeln!(out, "ecosystems = {}", toml_list(&ecosystems));
    }
    let _ = writeln!(out);

    let vendors: Vec<&str> = inv.vendors.iter().map(|v| v.vendor.as_str()).collect();
    let specs: Vec<&str> = inv
        .key_files
        .iter()
        .filter(|k| k.kind == "api_spec")
        .map(|k| k.path.as_str())
        .collect();

    let _ = writeln!(out, "[apis]");
    let _ = writeln!(out, "vendors = {}", toml_list(&vendors));
    if !specs.is_empty() {
        let _ = writeln!(out, "specs = {}", toml_list(&specs));
    }
    out
}

fn read_bounded_manifest(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 512 * 1024 {
        return None;
    }
    read_text_file(path).ok()
}

fn has_root_file(repo_root: Option<&Path>, inv: &RepoInventory, name: &str) -> bool {
    inv.manifests.iter().any(|m| m.path == name)
        || inv.unread_manifests.iter().any(|p| p == name)
        || inv.key_files.iter().any(|k| k.path == name)
        || repo_root.is_some_and(|r| r.join(name).is_file())
}

fn detect_rust_check(repo_root: Option<&Path>, inv: &RepoInventory) -> Option<String> {
    if !has_root_file(repo_root, inv, "Cargo.toml") {
        return None;
    }
    let Some(root) = repo_root else {
        let cargo_count = inv
            .manifests
            .iter()
            .filter(|m| crate::ecosystem::basename(&m.path) == "Cargo.toml")
            .count();
        return Some(if cargo_count > 1 {
            "cargo test --workspace".to_owned()
        } else {
            "cargo test".to_owned()
        });
    };
    if let Some(text) = read_bounded_manifest(&root.join("Cargo.toml"))
        && let Ok(val) = toml::from_str::<toml::Value>(&text)
        && val.get("workspace").is_some()
    {
        return Some("cargo test --workspace".to_owned());
    }
    if root.join("src/lib.rs").is_file() {
        Some("cargo test --lib".to_owned())
    } else {
        Some("cargo test".to_owned())
    }
}

fn detect_node_pm(pkg: &serde_json::Value, repo_root: &Path, inv: &RepoInventory) -> &'static str {
    if let Some(pm_spec) = pkg
        .get("packageManager")
        .and_then(serde_json::Value::as_str)
    {
        let name = pm_spec
            .split('@')
            .next()
            .unwrap_or(pm_spec)
            .trim()
            .to_ascii_lowercase();
        match name.as_str() {
            "pnpm" => return "pnpm",
            "yarn" => return "yarn",
            "bun" => return "bun",
            "npm" => return "npm",
            _ => {}
        }
    }
    if has_root_file(Some(repo_root), inv, "pnpm-lock.yaml")
        || has_root_file(Some(repo_root), inv, "pnpm-lock.yml")
    {
        "pnpm"
    } else if has_root_file(Some(repo_root), inv, "yarn.lock") {
        "yarn"
    } else if has_root_file(Some(repo_root), inv, "bun.lock")
        || has_root_file(Some(repo_root), inv, "bun.lockb")
    {
        "bun"
    } else {
        "npm"
    }
}

fn has_typescript_dep(pkg: &serde_json::Value, inv: &RepoInventory) -> bool {
    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if pkg
            .get(section)
            .and_then(serde_json::Value::as_object)
            .is_some_and(|map| map.contains_key("typescript"))
        {
            return true;
        }
    }
    inv.manifests
        .iter()
        .any(|m| m.path == "package.json" && m.dependencies.iter().any(|d| d.name == "typescript"))
        || inv
            .packages
            .iter()
            .any(|p| p.ecosystem == crate::ecosystem::Ecosystem::Npm && p.name == "typescript")
}

fn detect_node_check(repo_root: Option<&Path>, inv: &RepoInventory) -> Option<String> {
    if !has_root_file(repo_root, inv, "package.json") {
        return None;
    }
    let root = repo_root?;
    let text = read_bounded_manifest(&root.join("package.json"))?;
    let pkg: serde_json::Value = serde_json::from_str(&text).ok()?;
    let pm = detect_node_pm(&pkg, root, inv);
    let scripts = pkg.get("scripts").and_then(serde_json::Value::as_object);
    let script_cmd = |name: &str| -> Option<&str> {
        scripts?
            .get(name)?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };

    if let Some(test_cmd) = script_cmd("test") {
        let lower = test_cmd.to_ascii_lowercase();
        if !lower.contains("no test specified") && !lower.contains("no tests specified") {
            return Some(if pm == "bun" && lower != "bun test" {
                "bun run test".to_owned()
            } else {
                format!("{pm} test")
            });
        }
    }
    if script_cmd("typecheck").is_some() {
        return Some(format!("{pm} run typecheck"));
    }
    if script_cmd("check").is_some() {
        return Some(format!("{pm} run check"));
    }
    if script_cmd("lint").is_some() {
        return Some(format!("{pm} run lint"));
    }
    if root.join("tsconfig.json").is_file() && has_typescript_dep(&pkg, inv) {
        return Some(if pm == "npm" {
            "npx tsc --noEmit".to_owned()
        } else {
            format!("{pm} exec tsc --noEmit")
        });
    }
    if script_cmd("build").is_some() {
        return Some(format!("{pm} run build"));
    }
    None
}

fn detect_go_check(repo_root: Option<&Path>, inv: &RepoInventory) -> Option<String> {
    has_root_file(repo_root, inv, "go.mod").then(|| "go test ./...".to_owned())
}

fn detect_python_check(repo_root: Option<&Path>, inv: &RepoInventory) -> Option<String> {
    if !has_root_file(repo_root, inv, "pyproject.toml") {
        return None;
    }
    let has_pytest_in_inv = inv.manifests.iter().any(|m| {
        m.path == "pyproject.toml"
            && m.dependencies
                .iter()
                .any(|d| d.name == "pytest" || d.name.starts_with("pytest-"))
    }) || inv
        .packages
        .iter()
        .any(|p| p.name == "pytest" || p.name.starts_with("pytest-"));
    let has_pytest_on_disk = repo_root.is_some_and(|root| {
        root.join("tests").is_dir()
            || read_bounded_manifest(&root.join("pyproject.toml"))
                .is_some_and(|text| text.to_ascii_lowercase().contains("pytest"))
    });
    if !(has_pytest_in_inv || has_pytest_on_disk) {
        return None;
    }
    if has_root_file(repo_root, inv, "uv.lock") {
        Some("uv run pytest".to_owned())
    } else if has_root_file(repo_root, inv, "poetry.lock") {
        Some("poetry run pytest".to_owned())
    } else {
        Some("pytest".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{ScanLimits, scan_directory};

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cfg-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_default_and_roundtrips_generated_toml() {
        let inv = RepoInventory::default();
        let rendered = RepoConfig::render_from_inventory(&inv, "main");
        assert!(rendered.contains("# ignore_paths = []"));
        assert!(rendered.contains("# allow_patterns = []"));
        let mut inv_vendors = RepoInventory::default();
        inv_vendors.vendors.push(crate::DetectedVendor {
            vendor: "openai".to_owned(),
            name: "OpenAI".to_owned(),
            confidence: "high".to_owned(),
            evidence: Vec::new(),
            sites: Vec::new(),
        });
        inv_vendors.vendors.push(crate::DetectedVendor {
            vendor: "stripe".to_owned(),
            name: "Stripe".to_owned(),
            confidence: "high".to_owned(),
            evidence: Vec::new(),
            sites: Vec::new(),
        });
        let rendered_vendors = RepoConfig::render_from_inventory(&inv_vendors, "main");
        assert!(
            rendered_vendors.contains("vendors = [\"openai\", \"stripe\"]"),
            "{rendered_vendors}"
        );
        let parsed = RepoConfig::parse_bytes(rendered.as_bytes()).unwrap();
        assert!(parsed.git.co_author);
        assert_eq!(
            parsed.git.effective_co_author_trailer().as_deref(),
            Some(DEFAULT_CO_AUTHOR_TRAILER)
        );
        assert_eq!(parsed.merge.target, "main");
        assert!(parsed.security.enabled);
        assert!(
            parsed.security.allow_patterns.is_empty(),
            "{:?}",
            parsed.security.allow_patterns
        );
        assert!(parsed.deps.enabled);
    }

    #[test]
    fn git_co_author_defaults_on_and_validates_overrides() {
        // Omitting [git] keeps co_author enabled by default.
        let empty = RepoConfig::parse_bytes(b"").unwrap();
        assert!(empty.git.co_author);
        assert_eq!(
            empty.git.effective_co_author_trailer().as_deref(),
            Some(DEFAULT_CO_AUTHOR_TRAILER)
        );

        // Clean opt-out via `[git] co_author = false`.
        let disabled = RepoConfig::parse_bytes(b"[git]\nco_author = false\n").unwrap();
        assert!(!disabled.git.co_author);
        assert_eq!(disabled.git.effective_co_author_trailer(), None);

        // Custom self-hosted bot trailer override.
        let custom = RepoConfig::parse_bytes(
            b"[git]\nco_author = true\nco_author_trailer = \"Co-authored-by: acme[bot] <99+acme[bot]@users.noreply.github.com>\"\n",
        )
        .unwrap();
        assert_eq!(
            custom.git.effective_co_author_trailer().as_deref(),
            Some("Co-authored-by: acme[bot] <99+acme[bot]@users.noreply.github.com>")
        );

        // Invalid trailers are rejected fail-closed.
        for bad in [
            "[git]\nco_author_trailer = \"Signed-off-by: Alice <a@example.com>\"\n",
            "[git]\nco_author_trailer = \"Co-authored-by:   \"\n",
            "[git]\nco_author_trailer = \"Co-authored-by: A <a@b>\\nInjected: yes\"\n",
            "[git]\nco_author_trailer = \"Co-authored-by: A\\u0007 <a@b>\"\n",
        ] {
            assert!(
                RepoConfig::parse_bytes(bad.as_bytes()).is_err(),
                "expected invalid trailer to fail: {bad}"
            );
        }
    }

    #[test]
    fn parse_bytes_enforces_limit_bom_and_allow_patterns() {
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(
            b"[security]\nallow_patterns = [\"env\\\\(.*\\\\)\", \"demo_token\"]\n",
        );
        let parsed = RepoConfig::parse_bytes(&with_bom).unwrap();
        assert_eq!(parsed.security.allow_patterns.len(), 2);

        let oversized = vec![b' '; usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1];
        assert!(RepoConfig::parse_bytes(&oversized).is_err());

        assert!(RepoConfig::parse_bytes(&[0xFF, 0xFE, 0x00]).is_err());
    }

    #[test]
    fn detects_pnpm_nextjs_and_tsc_fallback_never_npm_test() {
        let dir = unique_tmp_dir("pnpm-nextjs");
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"web","scripts":{"dev":"next dev","build":"next build","lint":"next lint"},"dependencies":{"next":"15.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();

        let inv = scan_directory(&dir, ScanLimits::default());
        let checks = detect_check_commands(Some(&dir), &inv);
        assert_eq!(checks, vec!["pnpm run lint"]);
        let rendered = RepoConfig::render_from_inventory_at(&dir, &inv, "main");
        assert!(!rendered.contains("npm test"));
        let _ = std::fs::remove_dir_all(&dir);

        // Without lint/typecheck/test scripts, falls back to `pnpm exec tsc --noEmit`.
        let tsc_dir = unique_tmp_dir("pnpm-tsc");
        std::fs::write(
            tsc_dir.join("package.json"),
            r#"{"name":"web","packageManager":"pnpm@9.12.0","scripts":{"build":"tsc"},"devDependencies":{"typescript":"^5.6.0"}}"#,
        )
        .unwrap();
        std::fs::write(tsc_dir.join("tsconfig.json"), "{}").unwrap();
        let inv2 = scan_directory(&tsc_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&tsc_dir), &inv2),
            vec!["pnpm exec tsc --noEmit"]
        );
        let _ = std::fs::remove_dir_all(&tsc_dir);
    }

    #[test]
    fn detects_yarn_typecheck_npm_test_and_skips_npm_stub() {
        let yarn_dir = unique_tmp_dir("yarn-mono");
        std::fs::write(
            yarn_dir.join("package.json"),
            r#"{"name":"mono","scripts":{"typecheck":"tsc --noEmit","lint":"eslint ."}}"#,
        )
        .unwrap();
        std::fs::write(yarn_dir.join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        let yarn_inv = scan_directory(&yarn_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&yarn_dir), &yarn_inv),
            vec!["yarn run typecheck"]
        );
        let _ = std::fs::remove_dir_all(&yarn_dir);

        let npm_dir = unique_tmp_dir("npm-real-test");
        std::fs::write(
            npm_dir.join("package.json"),
            r#"{"name":"app","scripts":{"test":"vitest run"}}"#,
        )
        .unwrap();
        let npm_inv = scan_directory(&npm_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&npm_dir), &npm_inv),
            vec!["npm test"]
        );
        let _ = std::fs::remove_dir_all(&npm_dir);

        let stub_dir = unique_tmp_dir("npm-stub-test");
        std::fs::write(
            stub_dir.join("package.json"),
            r#"{"name":"stub","scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#,
        )
        .unwrap();
        std::fs::write(stub_dir.join("package-lock.json"), "{}\n").unwrap();
        let stub_inv = scan_directory(&stub_dir, ScanLimits::default());
        let stub_cmds = detect_check_commands(Some(&stub_dir), &stub_inv);
        assert!(stub_cmds.is_empty(), "{stub_cmds:?}");
        let _ = std::fs::remove_dir_all(&stub_dir);

        // bun.lockb with custom scripts.test must emit `bun run test` (not `bun test`, which bypasses scripts.test).
        let bun_dir = unique_tmp_dir("bun-lockb-vitest");
        std::fs::write(
            bun_dir.join("package.json"),
            r#"{"name":"bun-app","scripts":{"test":"vitest run"}}"#,
        )
        .unwrap();
        std::fs::write(bun_dir.join("bun.lockb"), b"bun-lockb").unwrap();
        let bun_inv = scan_directory(&bun_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&bun_dir), &bun_inv),
            vec!["bun run test"]
        );
        let _ = std::fs::remove_dir_all(&bun_dir);

        // bun.lock with `scripts.test = "bun test"` emits `bun test`; without scripts.test never emits a test command.
        let bun_native = unique_tmp_dir("bun-lock-native");
        std::fs::write(
            bun_native.join("package.json"),
            r#"{"name":"bun-native","scripts":{"test":"bun test"}}"#,
        )
        .unwrap();
        std::fs::write(bun_native.join("bun.lock"), "{}\n").unwrap();
        let bun_native_inv = scan_directory(&bun_native, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&bun_native), &bun_native_inv),
            vec!["bun test"]
        );
        let _ = std::fs::remove_dir_all(&bun_native);
    }

    #[test]
    fn detects_cargo_workspace_lib_go_and_python_pytest() {
        // Cargo virtual workspace
        let ws_dir = unique_tmp_dir("cargo-ws");
        std::fs::write(
            ws_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        let ws_inv = scan_directory(&ws_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&ws_dir), &ws_inv),
            vec!["cargo test --workspace"]
        );
        let _ = std::fs::remove_dir_all(&ws_dir);

        // Single Cargo lib crate
        let lib_dir = unique_tmp_dir("cargo-lib");
        std::fs::write(
            lib_dir.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(lib_dir.join("src")).unwrap();
        std::fs::write(lib_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let lib_inv = scan_directory(&lib_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&lib_dir), &lib_inv),
            vec!["cargo test --lib"]
        );
        let _ = std::fs::remove_dir_all(&lib_dir);

        // Go module
        let go_dir = unique_tmp_dir("go-repo");
        std::fs::write(go_dir.join("go.mod"), "module example.com/app\n\ngo 1.23\n").unwrap();
        let go_inv = scan_directory(&go_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&go_dir), &go_inv),
            vec!["go test ./..."]
        );
        let _ = std::fs::remove_dir_all(&go_dir);

        // Python pytest repo (with uv.lock, poetry.lock, and bare)
        let py_dir = unique_tmp_dir("py-pytest");
        std::fs::write(
            py_dir.join("pyproject.toml"),
            "[project]\nname = \"svc\"\n\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        let py_inv = scan_directory(&py_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&py_dir), &py_inv),
            vec!["pytest"]
        );
        std::fs::write(py_dir.join("uv.lock"), "version = 1\n").unwrap();
        let py_uv_inv = scan_directory(&py_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&py_dir), &py_uv_inv),
            vec!["uv run pytest"]
        );
        let _ = std::fs::remove_file(py_dir.join("uv.lock"));
        std::fs::write(py_dir.join("poetry.lock"), "package = []\n").unwrap();
        let py_poetry_inv = scan_directory(&py_dir, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&py_dir), &py_poetry_inv),
            vec!["poetry run pytest"]
        );
        let _ = std::fs::remove_dir_all(&py_dir);

        // Python repo without pytest or tests/ emits no check command
        let py_no_test = unique_tmp_dir("py-no-pytest");
        std::fs::write(
            py_no_test.join("pyproject.toml"),
            "[project]\nname = \"script\"\ndependencies = [\"stripe==12.0.0\"]\n",
        )
        .unwrap();
        let py_no_inv = scan_directory(&py_no_test, ScanLimits::default());
        let py_no_cmds = detect_check_commands(Some(&py_no_test), &py_no_inv);
        assert!(py_no_cmds.is_empty(), "{py_no_cmds:?}");
        let _ = std::fs::remove_dir_all(&py_no_test);
    }
}
