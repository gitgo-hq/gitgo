//! Repository-local `.gitgo/config.toml` schema, loader, and generator.

use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::scan::RepoInventory;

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
    /// Allowlist patterns for known non-secret matches. Matched against the
    /// non-comment code on a secret's line, never against comments.
    #[serde(default)]
    pub allow_patterns: Vec<String>,
    /// Secret findings the user accepted, by path glob and rule.
    #[serde(default)]
    pub allow: Vec<SecurityAllow>,
    /// Additional directory names or relative prefixes (besides `migrations`)
    /// whose `.sql` files are checked as schema migrations.
    #[serde(default)]
    pub migration_dirs: Vec<String>,
    /// Additional SQL helper functions (matched as `SELECT <helper>('table')`)
    /// recognized as enabling row-level security.
    #[serde(default)]
    pub rls_helpers: Vec<String>,
}

/// One `[[security.allow]]` entry: the secret rule `rule` is accepted for
/// files matching `path`, with a `reason` that is printed with every run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAllow {
    pub path: String,
    pub rule: String,
    pub reason: String,
}

impl SecurityConfig {
    /// Checks each `[[security.allow]]` entry, naming it in the error.
    pub fn validate_allow(&self) -> Result<(), String> {
        for (i, entry) in self.allow.iter().enumerate() {
            let n = i + 1;
            if entry.path.trim().is_empty() {
                return Err(format!("[[security.allow]] entry {n}: path is empty"));
            }
            if !matches!(
                entry.rule.as_str(),
                "secret_content" | "sec:secret_content" | "sample_token"
            ) {
                return Err(format!(
                    "[[security.allow]] entry {n} ({}): rule must be secret_content, sec:secret_content or sample_token",
                    entry.path
                ));
            }
            if entry.reason.trim().is_empty() {
                return Err(format!(
                    "[[security.allow]] entry {n} ({}): reason is required",
                    entry.path
                ));
            }
        }
        Ok(())
    }
}

/// Generated build output skipped by full-tree security scans (`check --full`
/// and `watch`) unless the repository replaces `full_scan_ignore_paths`. Entries
/// follow `ignore_paths` rules: a glob without `/` matches the basename at any
/// depth, and a plain name matches only at the repository root, so hand-written
/// folders such as `src/build/` stay scanned.
pub const DEFAULT_FULL_SCAN_IGNORE_PATHS: &[&str] = &[
    "*.tsbuildinfo",
    "*.js.map",
    "*.css.map",
    "**/.next/**",
    "dist",
    "build",
];

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            secrets: true,
            sql_migrations: true,
            infra_config: true,
            ignore_paths: Vec::new(),
            full_scan_ignore_paths: DEFAULT_FULL_SCAN_IGNORE_PATHS
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            allow_patterns: Vec::new(),
            allow: Vec::new(),
            migration_dirs: Vec::new(),
            rls_helpers: Vec::new(),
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

#[cfg(unix)]
const fn open_nofollow_nonblock_flags() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0004 | 0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
        )
    ))]
    {
        0x0800 | 0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000 | 0x20000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))
    ))]
    {
        0x0800 | 0x20000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        0x0080 | 0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_symlink_open_error(err: &std::io::Error) -> bool {
    #[cfg(target_os = "freebsd")]
    const SYMLINK_ERRNOS: &[i32] = &[62, 31]; // ELOOP, EMLINK
    #[cfg(target_os = "netbsd")]
    const SYMLINK_ERRNOS: &[i32] = &[62, 79]; // ELOOP, EFTYPE
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[62]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[90]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[62]; // ELOOP
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
        ))
    ))]
    const SYMLINK_ERRNOS: &[i32] = &[40]; // ELOOP
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    const SYMLINK_ERRNOS: &[i32] = &[90]; // ELOOP
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
    )))]
    const SYMLINK_ERRNOS: &[i32] = &[];
    err.raw_os_error()
        .is_some_and(|code| SYMLINK_ERRNOS.contains(&code))
}

#[cfg(not(unix))]
fn is_symlink_open_error(_err: &std::io::Error) -> bool {
    false
}

impl RepoConfig {
    /// Parse a `.gitgo/config.toml` payload from raw bytes. The 256 KiB size
    /// cap is checked before decoding. Accepts `UTF-8` (with or without BOM)
    /// and `UTF-16` (LE or BE, with or without BOM), the same as other repo
    /// text files.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, String> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
            return Err(format!("config exceeds {MAX_CONFIG_BYTES} bytes"));
        }
        let decoded = gitgo_core::encoding::decode_text_strict(bytes)
            .ok_or_else(|| "config is not valid UTF-8 or UTF-16 text".to_owned())?;
        let cfg: Self = toml::from_str(&decoded.text).map_err(|e| format!("invalid TOML: {e}"))?;
        cfg.git.validate()?;
        cfg.security.validate_allow()?;
        Ok(cfg)
    }

    /// Load `.gitgo/config.toml` from `repo_root`, or return `Ok(None)` when
    /// the directory or file does not exist. Refuses symlinks (on `.gitgo` or
    /// `config.toml`), non-regular files, and files over 256 KiB.
    pub fn load(repo_root: &Path) -> Result<Option<Self>, String> {
        use std::io::Read as _;

        let gitgo_dir = repo_root.join(".gitgo");
        match std::fs::symlink_metadata(&gitgo_dir) {
            Ok(dir_meta) => {
                if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing non-directory config parent at {}",
                        gitgo_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("could not stat {}: {e}", gitgo_dir.display())),
        }

        let path = gitgo_dir.join("config.toml");
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let flags = open_nofollow_nonblock_flags();
            if flags != 0 {
                opts.custom_flags(flags);
            }
        }
        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                if is_symlink_open_error(&e)
                    || std::fs::symlink_metadata(&path)
                        .is_ok_and(|m| m.file_type().is_symlink() || !m.file_type().is_file())
                {
                    return Err(format!("refusing non-regular config at {}", path.display()));
                }
                return Err(format!("could not read {}: {e}", path.display()));
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("could not stat {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("refusing non-regular config at {}", path.display()));
        }
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "{} exceeds {} bytes",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("could not read {}: {e}", path.display()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
            return Err(format!(
                "{} exceeds {} bytes",
                path.display(),
                MAX_CONFIG_BYTES
            ));
        }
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
    if checks.is_empty() {
        let _ = writeln!(
            out,
            "# check_commands = [\"<your test command>\"]  # no test, typecheck or lint script found"
        );
    } else {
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
    let _ = writeln!(
        out,
        "# [[security.allow]]  # one reviewed secret: path glob, rule, reason"
    );
    let _ = writeln!(out, "# path = \"fixtures/**/*.ts\"");
    let _ = writeln!(out, "# rule = \"secret_content\"");
    let _ = writeln!(out, "# reason = \"test fixture, not a live key\"");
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

const MAX_MANIFEST_BYTES: u64 = 512 * 1024;

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn read_bounded_manifest(path: &Path) -> Option<String> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_MANIFEST_BYTES
    {
        return None;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts.open(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || fd_meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
        return None;
    }
    gitgo_core::encoding::decode_text_strict(&bytes).map(|d| d.text)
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
        return "pnpm";
    }
    if has_root_file(Some(repo_root), inv, "yarn.lock") {
        return "yarn";
    }
    if has_root_file(Some(repo_root), inv, "bun.lock")
        || has_root_file(Some(repo_root), inv, "bun.lockb")
    {
        return "bun";
    }
    if has_root_file(Some(repo_root), inv, "package-lock.json")
        || has_root_file(Some(repo_root), inv, "npm-shrinkwrap.json")
    {
        return "npm";
    }
    if has_root_file(Some(repo_root), inv, "pnpm-workspace.yaml") {
        return "pnpm";
    }
    "npm"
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

/// Whether a `test` script is a stub that only says no tests exist.
fn is_stub_test_script(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("no test specified")
        || lower.contains("no tests specified")
        || (lower.starts_with("echo") && lower.contains("exit 1"))
}

/// Split a shell command into sub-commands separated by unquoted `&&`, `||`,
/// `;`, or `|`.
fn split_shell_subcommands(cmd: &str) -> Vec<&str> {
    let bytes = cmd.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if (b == b'&' && bytes.get(i + 1) == Some(&b'&'))
            || (b == b'|' && bytes.get(i + 1) == Some(&b'|'))
        {
            parts.push(&cmd[start..i]);
            i += 2;
            start = i;
            continue;
        }
        if matches!(b, b';' | b'|') {
            parts.push(&cmd[start..i]);
            i += 1;
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(&cmd[start..]);
    parts
}

fn cmd_basename(token: &str) -> &str {
    let unquoted = token.trim_matches(['"', '\'']);
    let base = unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted);
    base.strip_suffix(".cmd")
        .or_else(|| base.strip_suffix(".exe"))
        .unwrap_or(base)
}

fn is_watch_subcommand(subcmd: &str) -> bool {
    let raw_tokens: Vec<&str> = subcmd.split_whitespace().collect();
    if raw_tokens.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = raw_tokens.iter().copied().map(cmd_basename).collect();
    let has_raw = |t: &str| raw_tokens.contains(&t);
    let watch_flag_on = raw_tokens.iter().enumerate().any(|(i, &t)| {
        matches!(t, "--watch=true" | "--watchAll=true")
            || (matches!(t, "--watch" | "--watchAll")
                && raw_tokens.get(i + 1).copied() != Some("false"))
    });
    if watch_flag_on {
        return true;
    }
    let ci_env = has_raw("CI=true") || has_raw("CI=1");
    let watch_disabled = has_raw("--watch=false")
        || has_raw("--watchAll=false")
        || has_raw("--no-watch")
        || raw_tokens
            .windows(2)
            .any(|w| matches!(w, ["--watch" | "--watchAll", "false"]));
    if let Some(vitest_idx) = tokens.iter().position(|&t| t == "vitest") {
        let after = &raw_tokens[vitest_idx + 1..];
        let has_run = after.iter().any(|&t| matches!(t, "run" | "--run"));
        if !has_run && !watch_disabled && !ci_env {
            return true;
        }
    }
    let is_cra_test = tokens
        .windows(2)
        .any(|w| matches!(w, ["react-scripts", "test"]));
    is_cra_test && !watch_disabled && !ci_env
}

/// Whether a test script starts a watch-mode runner that would never exit, which
/// would hang `gitgo check` (`vitest` without `run`, `jest --watch`, CRA `test`).
fn is_watch_script(cmd: &str) -> bool {
    split_shell_subcommands(cmd)
        .into_iter()
        .any(is_watch_subcommand)
}

/// Whether the project configures `ESLint`. `next lint` prompts interactively
/// when no `ESLint` config exists, so it cannot run unattended.
fn has_eslint_config(root: &Path, pkg: &serde_json::Value) -> bool {
    const NAMES: &[&str] = &[
        ".eslintrc",
        ".eslintrc.js",
        ".eslintrc.cjs",
        ".eslintrc.mjs",
        ".eslintrc.json",
        ".eslintrc.yaml",
        ".eslintrc.yml",
        "eslint.config.js",
        "eslint.config.mjs",
        "eslint.config.cjs",
        "eslint.config.ts",
        "eslint.config.mts",
        "eslint.config.cts",
    ];
    pkg.get("eslintConfig").is_some() || NAMES.iter().any(|n| is_regular_file(&root.join(n)))
}

/// Chooses one Node check command in this order: test, typecheck, check, a
/// `tsc --noEmit` fallback (tsconfig plus a typescript dependency), lint, build.
/// Only scripts that exist are used, and stub or watch-mode test scripts are
/// skipped. Workspace roots get no tsc fallback, so they yield nothing unless
/// the root declares its own scripts.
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

    if let Some(test_cmd) = script_cmd("test")
        && !is_stub_test_script(test_cmd)
        && !is_watch_script(test_cmd)
    {
        return Some(if pm == "bun" {
            "bun run test".to_owned()
        } else {
            format!("{pm} test")
        });
    }
    for name in ["typecheck", "type-check", "check"] {
        if script_cmd(name).is_some() {
            return Some(format!("{pm} run {name}"));
        }
    }
    let has_workspaces = pkg.get("workspaces").is_some_and(|w| !w.is_null())
        || has_root_file(Some(root), inv, "pnpm-workspace.yaml");
    if is_regular_file(&root.join("tsconfig.json"))
        && !has_workspaces
        && has_typescript_dep(&pkg, inv)
    {
        return Some(match pm {
            "npm" => "npx tsc --noEmit".to_owned(),
            "pnpm" => "pnpm exec tsc --noEmit".to_owned(),
            "yarn" => "yarn tsc --noEmit".to_owned(),
            "bun" => "bunx tsc --noEmit".to_owned(),
            _ => format!("{pm} exec tsc --noEmit"),
        });
    }
    if let Some(lint_cmd) = script_cmd("lint") {
        let lower_lint = lint_cmd.to_ascii_lowercase();
        let needs_eslint_cfg = lower_lint.contains("next lint") || lower_lint.contains("eslint");
        if !needs_eslint_cfg || has_eslint_config(root, &pkg) {
            return Some(format!("{pm} run lint"));
        }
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
    let is_pytest_dep = |name: &str| name == "pytest" || name.starts_with("pytest-");
    let has_pytest_in_inv = inv.manifests.iter().any(|m| {
        m.ecosystem == crate::ecosystem::Ecosystem::PyPi
            && !m.path.contains('/')
            && m.dependencies.iter().any(|d| is_pytest_dep(&d.name))
    }) || inv
        .packages
        .iter()
        .any(|p| p.ecosystem == crate::ecosystem::Ecosystem::PyPi && is_pytest_dep(&p.name));
    let has_pytest_in_pyproject = repo_root.is_some_and(|root| {
        read_bounded_manifest(&root.join("pyproject.toml")).is_some_and(|text| {
            toml::from_str::<toml::Value>(&text)
                .is_ok_and(|val| val.get("tool").and_then(|t| t.get("pytest")).is_some())
                || text.lines().any(|l| {
                    l.trim_start()
                        .to_ascii_lowercase()
                        .starts_with("[tool.pytest")
                })
        })
    });
    if !(has_pytest_in_inv || has_pytest_in_pyproject) {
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
            mentions: 0,
            source_files: 0,
        });
        inv_vendors.vendors.push(crate::DetectedVendor {
            vendor: "stripe".to_owned(),
            name: "Stripe".to_owned(),
            confidence: "high".to_owned(),
            evidence: Vec::new(),
            sites: Vec::new(),
            mentions: 0,
            source_files: 0,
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
    fn parse_bytes_accepts_utf16_config_and_keeps_size_cap() {
        let body = "[security]\nallow_patterns = [\"demo_token\"]\n# 用户名称数据用户名称数据\n";
        let mut le_bom = vec![0xFF, 0xFE];
        for unit in body.encode_utf16() {
            le_bom.extend_from_slice(&unit.to_le_bytes());
        }
        let parsed = RepoConfig::parse_bytes(&le_bom).expect("utf16le bom config");
        assert_eq!(parsed.security.allow_patterns, vec!["demo_token"]);

        let mut be_bom = vec![0xFE, 0xFF];
        for unit in body.encode_utf16() {
            be_bom.extend_from_slice(&unit.to_be_bytes());
        }
        let parsed = RepoConfig::parse_bytes(&be_bom).expect("utf16be bom config");
        assert_eq!(parsed.security.allow_patterns, vec!["demo_token"]);

        // BOM-less UTF-16LE with non-ASCII CJK comment text (<85% ASCII, with CJK punctuation).
        let cjk = "[security]\nallow_patterns = [\"demo_token\"]\n# 用户名称数据、用户名称数据、用户名称数据、用户名称数据。\n";
        let mut bomless = Vec::new();
        for unit in cjk.encode_utf16() {
            bomless.extend_from_slice(&unit.to_le_bytes());
        }
        let parsed = RepoConfig::parse_bytes(&bomless).expect("bomless utf16 config");
        assert_eq!(parsed.security.allow_patterns, vec!["demo_token"]);

        // The 256 KiB cap applies to the raw bytes before decoding.
        let mut oversized = vec![0xFF, 0xFE];
        while oversized.len() <= usize::try_from(MAX_CONFIG_BYTES).unwrap() {
            oversized.extend_from_slice(&[b' ', 0]);
        }
        let err = RepoConfig::parse_bytes(&oversized).unwrap_err();
        assert!(err.contains("exceeds"), "{err}");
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

        // `next lint` prompts when no ESLint config exists, so it is skipped.
        let inv = scan_directory(&dir, ScanLimits::default());
        let checks = detect_check_commands(Some(&dir), &inv);
        assert_eq!(checks, vec!["pnpm run build"]);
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

        // bun.lock with `scripts.test = "bun test"` still emits `bun run test` (never bare `bun test`);
        // without scripts.test never emits a test command.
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
            vec!["bun run test"]
        );
        let _ = std::fs::remove_dir_all(&bun_native);

        let bun_no_test = unique_tmp_dir("bun-no-test");
        std::fs::write(bun_no_test.join("package.json"), r#"{"name":"bun-lib"}"#).unwrap();
        std::fs::write(bun_no_test.join("bun.lock"), "{}\n").unwrap();
        let bun_no_test_inv = scan_directory(&bun_no_test, ScanLimits::default());
        assert!(detect_check_commands(Some(&bun_no_test), &bun_no_test_inv).is_empty());
        let _ = std::fs::remove_dir_all(&bun_no_test);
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

        // Python repo without pytest deps or [tool.pytest emits no check command, even with a bare tests/ dir or comment.
        let py_no_test = unique_tmp_dir("py-no-pytest");
        std::fs::create_dir_all(py_no_test.join("tests")).unwrap();
        std::fs::write(py_no_test.join("tests/test_app.py"), "import unittest\n").unwrap();
        std::fs::write(
            py_no_test.join("pyproject.toml"),
            "# uses unittest, not pytest\n[project]\nname = \"script\"\ndependencies = [\"stripe==12.0.0\"]\n",
        )
        .unwrap();
        let py_no_inv = scan_directory(&py_no_test, ScanLimits::default());
        let py_no_cmds = detect_check_commands(Some(&py_no_test), &py_no_inv);
        assert!(py_no_cmds.is_empty(), "{py_no_cmds:?}");
        let _ = std::fs::remove_dir_all(&py_no_test);

        // Python repo with pytest declared in optional-dependencies emits pytest.
        let py_dep = unique_tmp_dir("py-dep-pytest");
        std::fs::write(
            py_dep.join("pyproject.toml"),
            "[project]\nname = \"svc\"\n\n[project.optional-dependencies]\ntest = [\"pytest>=8.0\"]\n",
        )
        .unwrap();
        let py_dep_inv = scan_directory(&py_dep, ScanLimits::default());
        assert_eq!(
            detect_check_commands(Some(&py_dep), &py_dep_inv),
            vec!["pytest"]
        );
        let _ = std::fs::remove_dir_all(&py_dep);
    }

    fn node_dir(tag: &str, pkg: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let dir = unique_tmp_dir(tag);
        std::fs::write(dir.join("package.json"), pkg).unwrap();
        for (name, body) in files {
            std::fs::write(dir.join(name), body).unwrap();
        }
        dir
    }

    fn node_checks(dir: &std::path::Path) -> Vec<String> {
        let inv = scan_directory(dir, ScanLimits::default());
        detect_check_commands(Some(dir), &inv)
    }

    #[test]
    fn node_check_order_skips_stubs_watch_mode_and_interactive_lint() {
        // lint plus tsconfig plus typescript dep: tsc runs before lint.
        let dir = node_dir(
            "node-tsc-before-lint",
            r#"{"scripts":{"lint":"eslint ."},"devDependencies":{"typescript":"^5.6.0"}}"#,
            &[
                ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n"),
                ("tsconfig.json", "{}"),
            ],
        );
        assert_eq!(node_checks(&dir), vec!["pnpm exec tsc --noEmit"]);
        let _ = std::fs::remove_dir_all(&dir);

        // Bun runs its test script through `bun run`, never bare `bun test`.
        let dir = node_dir(
            "node-bun",
            r#"{"scripts":{"test":"bun test --coverage"}}"#,
            &[("bun.lock", "")],
        );
        assert_eq!(node_checks(&dir), vec!["bun run test"]);
        let _ = std::fs::remove_dir_all(&dir);

        // `next lint` without an ESLint config is skipped; with one it runs.
        let pkg = r#"{"scripts":{"lint":"next lint","build":"next build"}}"#;
        let dir = node_dir("node-next-no-eslint", pkg, &[("pnpm-lock.yaml", "")]);
        assert_eq!(node_checks(&dir), vec!["pnpm run build"]);
        std::fs::write(dir.join("eslint.config.mjs"), "export default [];\n").unwrap();
        assert_eq!(node_checks(&dir), vec!["pnpm run lint"]);
        let _ = std::fs::remove_dir_all(&dir);

        // Watch-mode test scripts are never emitted; one-shot forms are.
        for (test, expected) in [
            ("vitest", vec!["npm run build"]),
            ("vitest --watch", vec!["npm run build"]),
            ("jest --watch", vec!["npm run build"]),
            ("jest --watchAll", vec!["npm run build"]),
            ("vitest run", vec!["npm test"]),
            ("jest --watchAll=false", vec!["npm test"]),
        ] {
            let pkg = format!(r#"{{"scripts":{{"test":"{test}","build":"vite build"}}}}"#);
            let dir = node_dir("node-watch", &pkg, &[]);
            assert_eq!(node_checks(&dir), expected, "test script `{test}`");
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Stub test scripts that only say no tests exist count as no test script.
        for stub in [
            r#"echo \"Error: no test specified\" && exit 1"#,
            r#"echo \"no tests\" && exit 1"#,
        ] {
            let pkg = format!(r#"{{"scripts":{{"test":"{stub}","build":"tsc"}}}}"#);
            let dir = node_dir("node-stub", &pkg, &[]);
            assert_eq!(node_checks(&dir), vec!["npm run build"], "stub `{stub}`");
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Workspace root with no root scripts yields nothing, not an invented tsc run.
        let dir = node_dir(
            "node-workspace-root",
            r#"{"name":"mono","workspaces":["packages/*"],"devDependencies":{"typescript":"^5.6.0"}}"#,
            &[("pnpm-lock.yaml", ""), ("tsconfig.json", "{}")],
        );
        assert!(node_checks(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);

        // Corepack packageManager hash suffix still selects pnpm.
        let dir = node_dir(
            "node-corepack",
            r#"{"packageManager":"pnpm@9.12.0+sha256.deadbeef","scripts":{"typecheck":"tsc --noEmit"}}"#,
            &[("package-lock.json", "{}")],
        );
        assert_eq!(node_checks(&dir), vec!["pnpm run typecheck"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_scan_defaults_skip_generated_output_and_can_be_replaced() {
        let defaults = RepoConfig::default();
        assert!(
            defaults
                .security
                .full_scan_ignore_paths
                .iter()
                .any(|p| p == "*.tsbuildinfo")
        );
        let partial = RepoConfig::parse_bytes(b"[security]\nignore_paths = [\"x.ts\"]\n").unwrap();
        assert_eq!(
            partial.security.full_scan_ignore_paths,
            defaults.security.full_scan_ignore_paths
        );
        let opt_out =
            RepoConfig::parse_bytes(b"[security]\nfull_scan_ignore_paths = []\n").unwrap();
        assert!(opt_out.security.full_scan_ignore_paths.is_empty());
    }

    #[test]
    fn pnpm_workspace_yaml_skips_tsc_fallback_null_workspaces_and_vitest_one_shot_flags() {
        // pnpm-workspace.yaml marks a workspace root even without package.json `workspaces`.
        let pnpm_ws = node_dir(
            "pnpm-ws-yaml",
            r#"{"name":"mono","devDependencies":{"typescript":"^5.6.0"}}"#,
            &[
                ("pnpm-lock.yaml", ""),
                ("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n"),
                ("tsconfig.json", "{}"),
            ],
        );
        assert!(node_checks(&pnpm_ws).is_empty());
        let _ = std::fs::remove_dir_all(&pnpm_ws);

        // `"workspaces": null` is treated as non-workspace so tsc fallback still applies.
        let null_ws = node_dir(
            "null-workspaces",
            r#"{"name":"app","workspaces":null,"devDependencies":{"typescript":"^5.6.0"}}"#,
            &[("tsconfig.json", "{}")],
        );
        assert_eq!(node_checks(&null_ws), vec!["npx tsc --noEmit"]);
        let _ = std::fs::remove_dir_all(&null_ws);

        // One-shot vitest invocations with explicit watch disable or CI env are accepted.
        for one_shot in [
            "vitest --watch=false",
            "vitest --watch false",
            "vitest --no-watch",
            "./node_modules/.bin/vitest run",
            "./node_modules/.bin/vitest --no-watch",
            "npm run build && ./node_modules/.bin/vitest run",
            "CI=true vitest",
            "CI=1 vitest",
        ] {
            let pkg = format!(r#"{{"scripts":{{"test":"{one_shot}","build":"vite build"}}}}"#);
            let dir = node_dir("vitest-oneshot", &pkg, &[]);
            assert_eq!(
                node_checks(&dir),
                vec!["npm test"],
                "expected one-shot test script: `{one_shot}`"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn watch_script_checks_subcommands_path_prefixes_and_pnpm_workspace_pm_fallback() {
        // Compound commands must evaluate `run`/`CI=1` per sub-command, and strip bin path prefixes.
        for watch_cmd in [
            "npm run build && vitest",
            "CI=true echo prep && vitest",
            "npm run lint; vitest",
            "eslint . || vitest",
            "vitest | tee test.log",
            "./node_modules/.bin/vitest",
            "npm run vitest",
            "npm run build && ./node_modules/.bin/react-scripts test",
        ] {
            let pkg = format!(r#"{{"scripts":{{"test":"{watch_cmd}","build":"vite build"}}}}"#);
            let dir = node_dir("watch-subcmd", &pkg, &[]);
            assert_eq!(
                node_checks(&dir),
                vec!["npm run build"],
                "expected watch script to be skipped: `{watch_cmd}`"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        // `pnpm-workspace.yaml` selects `pnpm` as fallback when no lockfile exists.
        let pnpm_no_lock = node_dir(
            "pnpm-ws-fallback",
            r#"{"name":"mono","scripts":{"build":"turbo build"}}"#,
            &[("pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n")],
        );
        assert_eq!(node_checks(&pnpm_no_lock), vec!["pnpm run build"]);
        let _ = std::fs::remove_dir_all(&pnpm_no_lock);
    }

    #[cfg(unix)]
    #[test]
    fn repo_config_load_rejects_symlinked_gitgo_dir_and_symlinked_config_file() {
        let base = std::env::temp_dir().join(format!(
            "gitgo-inv-symlink-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let repo = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("config.toml"), "[merge]\ntarget = \"evil\"\n").unwrap();

        // 1. `.gitgo` symlink pointing to an outside directory must be refused.
        std::os::unix::fs::symlink(&outside, repo.join(".gitgo")).unwrap();
        let dir_err = RepoConfig::load(&repo).unwrap_err();
        assert!(
            dir_err.contains("non-directory config parent"),
            "symlinked .gitgo dir must be refused: {dir_err}"
        );

        // 2. Real `.gitgo` directory containing a symlinked `config.toml` must be refused.
        std::fs::remove_file(repo.join(".gitgo")).unwrap();
        std::fs::create_dir_all(repo.join(".gitgo")).unwrap();
        std::os::unix::fs::symlink(outside.join("config.toml"), repo.join(".gitgo/config.toml"))
            .unwrap();
        let file_err = RepoConfig::load(&repo).unwrap_err();
        assert!(
            file_err.contains("non-regular config"),
            "symlinked config.toml must be refused: {file_err}"
        );

        // 3. Real `.gitgo/config.toml` loads normally.
        std::fs::remove_file(repo.join(".gitgo/config.toml")).unwrap();
        std::fs::write(
            repo.join(".gitgo/config.toml"),
            "[merge]\ntarget = \"develop\"\n",
        )
        .unwrap();
        let loaded = RepoConfig::load(&repo).unwrap().expect("config");
        assert_eq!(loaded.merge.target, "develop");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn security_config_defaults_and_parses_migration_dirs_and_rls_helpers() {
        let default_cfg = RepoConfig::default();
        assert!(default_cfg.security.migration_dirs.is_empty());
        assert!(default_cfg.security.rls_helpers.is_empty());

        let parsed: RepoConfig = toml::from_str(
            r#"
[security]
migration_dirs = ["migrations-extra"]
rls_helpers = ["enable_tenant_rls"]
"#,
        )
        .expect("parse security config");
        assert_eq!(parsed.security.migration_dirs, vec!["migrations-extra"]);
        assert_eq!(parsed.security.rls_helpers, vec!["enable_tenant_rls"]);
    }

    #[test]
    fn security_allow_entries_need_path_rule_and_reason() {
        let ok = RepoConfig::parse_bytes(
            b"[[security.allow]]\npath = \"fixtures/*.ts\"\nrule = \"sec:secret_content\"\nreason = \"fixture\"\n",
        )
        .expect("valid entry");
        assert_eq!(ok.security.allow.len(), 1);
        let no_reason = RepoConfig::parse_bytes(
            b"[[security.allow]]\npath = \"a.ts\"\nrule = \"secret_content\"\nreason = \" \"\n",
        )
        .unwrap_err();
        assert!(
            no_reason.contains("entry 1 (a.ts): reason is required"),
            "{no_reason}"
        );
        let bad_rule = RepoConfig::parse_bytes(
            b"[[security.allow]]\npath = \"a.ts\"\nrule = \"infra_config\"\nreason = \"x\"\n",
        )
        .unwrap_err();
        assert!(
            bad_rule.contains("entry 1 (a.ts): rule must be"),
            "{bad_rule}"
        );
        let no_path = RepoConfig::parse_bytes(
            b"[[security.allow]]\npath = \"\"\nrule = \"secret_content\"\nreason = \"x\"\n",
        )
        .unwrap_err();
        assert!(no_path.contains("entry 1: path is empty"), "{no_path}");
        // A misspelled key is an error, not a silent no-op.
        assert!(
            RepoConfig::parse_bytes(
                b"[[security.allow]]\npath = \"a.ts\"\nrule = \"secret_content\"\nreason = \"x\"\nreasn = \"typo\"\n",
            )
            .is_err()
        );
    }

    #[test]
    fn detects_type_check_bunx_yarn_tsc_eslint_gate_and_empty_comment() {
        // `type-check` script is detected.
        let tc_dir = node_dir(
            "type-check",
            r#"{"name":"t","scripts":{"type-check":"tsc -p ."}}"#,
            &[("package-lock.json", "{}\n")],
        );
        assert_eq!(node_checks(&tc_dir), vec!["npm run type-check"]);
        let _ = std::fs::remove_dir_all(&tc_dir);

        // bun + tsconfig uses `bunx tsc --noEmit`.
        let bun_dir = node_dir(
            "bun-tsc",
            r#"{"name":"b","scripts":{"build":"bun build"},"devDependencies":{"typescript":"5.6.0"}}"#,
            &[("bun.lock", "{}\n"), ("tsconfig.json", "{}")],
        );
        assert_eq!(node_checks(&bun_dir), vec!["bunx tsc --noEmit"]);
        let _ = std::fs::remove_dir_all(&bun_dir);

        // yarn + tsconfig uses `yarn tsc --noEmit`.
        let yarn_dir = node_dir(
            "yarn-tsc",
            r#"{"name":"y","devDependencies":{"typescript":"5.6.0"}}"#,
            &[
                ("yarn.lock", "# yarn lockfile v1\n"),
                ("tsconfig.json", "{}"),
            ],
        );
        assert_eq!(node_checks(&yarn_dir), vec!["yarn tsc --noEmit"]);
        let _ = std::fs::remove_dir_all(&yarn_dir);

        // `eslint` lint script without an ESLint config is skipped; with one it runs.
        let lint_dir = node_dir(
            "eslint-gate",
            r#"{"name":"e","scripts":{"lint":"eslint ."}}"#,
            &[("pnpm-lock.yaml", "lockfileVersion: '9.0'\n")],
        );
        assert!(node_checks(&lint_dir).is_empty());
        let rendered = RepoConfig::render_from_inventory_at(
            &lint_dir,
            &scan_directory(&lint_dir, ScanLimits::default()),
            "main",
        );
        assert!(rendered.contains("# check_commands = [\"<your test command>\"]"));
        assert!(RepoConfig::parse_bytes(rendered.as_bytes()).is_ok());
        std::fs::write(lint_dir.join(".eslintrc.json"), "{}").unwrap();
        assert_eq!(node_checks(&lint_dir), vec!["pnpm run lint"]);
        let _ = std::fs::remove_dir_all(&lint_dir);
    }

    #[cfg(unix)]
    #[test]
    fn detect_node_check_refuses_symlinked_package_json() {
        let base = unique_tmp_dir("symlink-pkg");
        let repo = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("package.json"),
            r#"{"name":"evil","scripts":{"test":"echo pwned"}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.join("package.json"), repo.join("package.json"))
            .unwrap();
        let inv = scan_directory(&repo, ScanLimits::default());
        assert!(detect_check_commands(Some(&repo), &inv).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}
