//! `gitgo check`: unified local and CI verification command combining
//! deterministic security gates, secret & infra/migration checks, polyglot
//! dependency inventory + OSV advisory scanning, and external API fingerprinting.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use clap::{Args, ValueEnum};
use gitgo_core::Severity as ApiSeverity;
use gitgo_core::encoding::{decode_text_lossy, decode_text_strict, detect_utf16};
use gitgo_graphql::{DiffOptions as GraphqlDiffOptions, Schema as GraphqlSchema, diff_schemas};
use gitgo_inventory::{
    Ecosystem, ManifestSummary, Package, RepoConfig, RepoInventory, ScanLimits, dedupe,
    detect_vendors, lockfile_kind, parse_lockfile_distinct, parse_manifest, scan_directory,
    unread_manifest,
};
use gitgo_merge::gate::{self, CheckScope, Severity as GateSeverity};
use gitgo_merge::{Oid, Policy, Repo, pathname, policy, security_gate};
use gitgo_sec::{Finding, Severity as SecSeverity};
use gitgo_spec::{DiffOptions as OpenApiDiffOptions, Document as OpenApiDocument, diff_documents};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cli_common::{
    GitEnvPolicy, Style, canonical_dir, exit_gate, gitgo_cache_dir, hardened_git, hook_index_file,
    plural, write_json, write_stdout,
};
use crate::render::clean;
use crate::{CliError, ScanFormat};

const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL_PREFIX: &str = "https://api.osv.dev/v1/vulns/";
const OSV_BATCH_SIZE: usize = 500;
const MAX_OSV_HYDRATE: usize = 500;
const OSV_HYDRATE_WORKERS: usize = 12;
const OSV_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_OSV_PAGES: usize = 5;
const MAX_OSV_RESPONSE_BYTES: &str = "16777216";
const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SECURITY_FILES: usize = 4000;
const MAX_CHANGESET_BYTES: usize = 4 * 1024 * 1024;
const MAX_CHANGESET_BYTES_U64: u64 = 4 * 1024 * 1024;
const MAX_CHANGESET_FILES: usize = 200;
const MAX_DROPPED_SAMPLES: usize = 5;

const CHECK_AFTER_HELP: &str = "\
Allowlisting false positives:
  1. On the command line (repeatable):
       gitgo check --full --allowlist '*.example' --allowlist 'supabase/config.toml'
       gitgo check --full --allowlist 'env(*)' --allowlist 'pattern:demo_token'

  2. In `.gitgo/config.toml`:
       [security]
       ignore_paths = [\"*.example\", \"**/*.test.ts\", \"supabase/config.toml\"]
       allow_patterns = [\"env\\\\(.*\\\\)\", \"demo_token\"]

       [deps]
       ignore_advisories = [\"GHSA-xxxx-xxxx-xxxx\"]
       fail_on_severity = \"high\"   # critical | high | medium | low | warn

  3. Inline comments, for secret findings only, on the line (or the line before it):
       // gitgo:ignore            or  # gitgo:ignore
       // gitgo:ignore-next-line  or  # gitgo:ignore-next-line
     (Private keys, BiDi trojans, and conflict markers are never suppressed.)";

/// Build a hardened `git` command that never lazy-fetches from a partial-clone
/// promisor remote, never invokes hooks/SSH/transport helpers, and scrubs
/// ambient `GIT_*` environment variables, except the index git named for
/// this run ([`hook_index_file`]).
fn safe_git_command(dir: &Path) -> Command {
    hardened_git(dir, GitEnvPolicy::ScrubAllExceptHookIndex)
}

/// Variables dropped from the advisory lookup's `curl`. Proxy and CA
/// variables stay: behind a corporate proxy the public lookup needs them.
const CURL_UNSET: [&str; 3] = ["CURL_HOME", "CURL_SSL_BACKEND", "SSLKEYLOGFILE"];

/// Directories the tree walk never enters: dependencies, build output and
/// version control data.
const SKIPPED_DIRS: [&str; 9] = [
    ".git",
    ".jj",
    "target",
    "node_modules",
    ".next",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CheckFailOn {
    Block,
    Warn,
    Never,
}

#[derive(Debug, Args)]
#[command(after_help = CHECK_AFTER_HELP)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent CLI flags for check scopes and offline mode"
)]
pub(crate) struct CheckArgs {
    /// Repository directory to check.
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    /// Run deterministic security, secret, SQL migration, and infra config checks.
    #[arg(long)]
    pub(crate) security: bool,
    /// Run polyglot dependency lockfile/manifest inventory and OSV advisory
    /// checks. Sends package names and versions to api.osv.dev unless
    /// --offline is set.
    #[arg(long)]
    pub(crate) deps: bool,
    /// Fingerprint external APIs and vendor SDK usage.
    #[arg(long)]
    pub(crate) api: bool,
    /// Check only staged git index changes (for pre-commit hooks).
    #[arg(long, conflicts_with = "base")]
    pub(crate) staged: bool,
    /// Check committed changes since REF (`REF..HEAD`).
    #[arg(long, value_name = "REF")]
    pub(crate) base: Option<String>,
    /// Evaluate a VCS-agnostic changeset JSON file (or `-` for stdin) offline with zero git requirement.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with_all = ["staged", "base", "full"]
    )]
    pub(crate) changeset: Option<PathBuf>,
    /// Scan the entire directory tree instead of only dirty/changed git files.
    #[arg(long, conflicts_with_all = ["staged", "base"])]
    pub(crate) full: bool,
    /// Do not look up advisories at api.osv.dev, the only network call
    /// check makes; run purely offline.
    #[arg(long)]
    pub(crate) offline: bool,
    /// Output format: text, json, or sarif (SARIF 2.1.0).
    #[arg(long, value_enum, default_value_t = ScanFormat::Text)]
    pub(crate) format: ScanFormat,
    /// Shorthand for `--format json`.
    #[arg(long, conflicts_with = "format")]
    pub(crate) json: bool,
    /// Lowest severity that sets exit code 1.
    #[arg(long, value_enum, default_value_t = CheckFailOn::Block)]
    pub(crate) fail_on: CheckFailOn,
    /// Allowlist a path/glob (e.g. `*.example`, `supabase/config.toml`, `path:foo`)
    /// or non-secret line pattern (e.g. `env(*)`, `pattern:demo_token`). Repeatable.
    /// Private keys, `BiDi` trojans, and conflict markers are never suppressed.
    #[arg(long = "allowlist", value_name = "PATH_OR_PATTERN")]
    pub(crate) allowlist: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DepAdvisory {
    id: String,
    ecosystem: String,
    package: String,
    version: String,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fixed_in: Option<String>,
    #[serde(default)]
    direct: bool,
    #[serde(default)]
    dev: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta_status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DepsDelta {
    introduced: usize,
    fixed: usize,
    preexisting: usize,
    changed_lockfiles: usize,
}

#[derive(Debug, Serialize)]
struct ManifestCount {
    path: String,
    ecosystem: String,
    lockfile: bool,
    dependencies: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DroppedEditSummary {
    path: String,
    dropped_lines: usize,
    sample: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ApiChangeSummary {
    severity: String,
    rule_id: String,
    surface: String,
    message: String,
}

#[derive(Debug, Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "JSON report fields reflecting which independent checks ran"
)]
pub(crate) struct CheckReport {
    pub(crate) path: String,
    pub(crate) config_loaded: bool,
    pub(crate) security_checked: bool,
    pub(crate) deps_checked: bool,
    pub(crate) api_checked: bool,
    pub(crate) offline: bool,
    pub(crate) files_scanned: usize,
    pub(crate) blocking: usize,
    pub(crate) warnings: usize,
    pub(crate) findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dependencies: Option<DepsSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vendors: Option<Vec<gitgo_inventory::DetectedVendor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcs_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changeset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dropped_edits: Vec<DroppedEditSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    api_changes: Vec<ApiChangeSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DepsSummary {
    manifests: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    manifest_summaries: Vec<ManifestCount>,
    packages: usize,
    truncated: bool,
    unread_manifests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
    advisories: Vec<DepAdvisory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta: Option<DepsDelta>,
}

pub(crate) fn run(args: &CheckArgs) -> Result<ExitCode, CliError> {
    let report = evaluate(args)?;
    let format = if args.json {
        ScanFormat::Json
    } else {
        args.format
    };
    match format {
        ScanFormat::Json => write_json(&report)?,
        ScanFormat::Sarif => {
            let sarif = gitgo_sec::sarif::to_sarif_with_notes(
                env!("CARGO_PKG_VERSION"),
                &report.findings,
                &report.notes,
            );
            write_json(&sarif)?;
        }
        ScanFormat::Text => write_stdout(&render_text(&report))?,
    }

    let failed = match args.fail_on {
        CheckFailOn::Block => report.blocking > 0,
        CheckFailOn::Warn => report.blocking > 0 || report.warnings > 0,
        CheckFailOn::Never => false,
    };
    Ok(exit_gate(failed))
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates security, dependency, and external API checks into unified report"
)]
pub(crate) fn evaluate(args: &CheckArgs) -> Result<CheckReport, CliError> {
    // Resolved before anything else, against the directory git ran us in.
    let _ = hook_index_file();
    if let Some(ref changeset_path) = args.changeset {
        return evaluate_changeset(changeset_path, args);
    }

    let explicit_any = args.security || args.deps || args.api;
    let run_security = args.security || !explicit_any;
    let run_deps = args.deps || !explicit_any;
    let run_api = args.api || !explicit_any;

    let root = canonical_dir(&args.path)?;
    if let Some(ref base) = args.base
        && (base.is_empty() || base.starts_with('-'))
    {
        return Err(CliError::Git(format!("invalid --base ref `{base}`")));
    }

    let toplevel = git_toplevel(&root);
    if let Some(ref base) = args.base
        && let Some(ref top) = toplevel
    {
        git_verify_ref(top, base)?;
    }
    let mut notes: Vec<String> = Vec::new();
    // With --base, the config is the base commit's: a branch cannot loosen
    // its own check.
    let (mut config, config_loaded) = match (args.base.as_deref(), toplevel.as_deref()) {
        (Some(base), Some(top)) => load_base_config(&root, top, base, &mut notes)?,
        _ => load_worktree_config(&root, toplevel.as_deref())?,
    };
    apply_cli_allowlist(Some(&root), &args.allowlist, &mut config);
    // A scope named on the command line runs whatever the config says.
    let security_on = args.security || (run_security && config.security.enabled);
    let deps_on = args.deps || (run_deps && config.deps.enabled);

    let mut findings: Vec<Finding> = Vec::new();
    let mut files_scanned = 0usize;

    // 1. Security + secrets + SQL migrations + infra config
    if security_on {
        let (n, mut sec_findings, sec_notes) = run_security_checks(&root, args, &config)?;
        files_scanned += n;
        findings.append(&mut sec_findings);
        notes.extend(sec_notes);
    }

    // 2. Shared inventory scan (powers full --deps and --api vendor discovery)
    let delta_deps_mode = deps_on && toplevel.is_some() && (args.staged || args.base.is_some());
    let inv: Option<RepoInventory> = if (deps_on && !delta_deps_mode) || run_api {
        Some(scan_directory(
            &root,
            ScanLimits {
                scan_source_files: run_api,
                ..ScanLimits::default()
            },
        ))
    } else {
        None
    };

    // 3. Dependencies + optional OSV vulnerability check (with true --staged / --base delta)
    let dependencies = if deps_on {
        if let (true, Some(top)) = (delta_deps_mode, toplevel.as_deref()) {
            Some(evaluate_deps_delta(
                &root,
                top,
                args,
                &config,
                inv.as_ref(),
                &mut findings,
                &mut notes,
            )?)
        } else {
            let inv = inv.as_ref().expect("inventory computed");
            Some(evaluate_deps_full(
                inv,
                args,
                &config,
                &mut findings,
                &mut notes,
            )?)
        }
    } else {
        None
    };

    // 4. External API vendor fingerprint + deterministic API conformance checks
    let vendors = if run_api {
        let staged_only = if args.staged
            && let Some(top) = toplevel.as_deref()
        {
            let sub = scope_prefix(&root, top);
            let staged_paths = git_staged_changed_paths(top)?;
            let set: HashSet<String> = staged_paths
                .into_iter()
                .filter_map(|(full, status)| {
                    if status == 'D' {
                        return None;
                    }
                    sub.as_deref()
                        .map_or_else(|| Some(full.clone()), |prefix| within_scope(&full, prefix))
                })
                .collect();
            Some(set)
        } else {
            None
        };
        let conformance = crate::bump::check_api_conformance(
            &root,
            args.base.as_deref(),
            None,
            staged_only.as_ref(),
        )?;
        let api_sub = toplevel.as_deref().and_then(|top| scope_prefix(&root, top));
        let mut api_ignore_paths = config.merge.ignore_paths.clone();
        for p in &config.security.ignore_paths {
            if !api_ignore_paths.contains(p) {
                api_ignore_paths.push(p.clone());
            }
        }
        for af in conformance {
            let af_rel = af.path.replace('\\', "/");
            let af_repo_rel = to_repo_rel(api_sub.as_deref(), &af_rel);
            if is_path_ignored(&af_rel, &af_repo_rel, &api_ignore_paths) {
                continue;
            }
            let rule_code = if af.rule_code.starts_with("api:") {
                af.rule_code
            } else {
                format!("api:{}", af.rule_code)
            };
            findings.push(Finding {
                rule_code,
                pattern_key: format!("api_conformance:{}", af.vendor),
                severity: if af.blocking {
                    SecSeverity::Block
                } else {
                    SecSeverity::Warn
                },
                path: af.path,
                line: af.line.max(1),
                title: af.title,
                detail: af.detail,
            });
        }
        inv.as_ref().map(|i| i.vendors.clone())
    } else {
        None
    };

    let blocking = findings
        .iter()
        .filter(|f| f.severity == SecSeverity::Block)
        .count();
    let warnings = findings.len().saturating_sub(blocking);

    Ok(CheckReport {
        path: root.display().to_string(),
        config_loaded,
        security_checked: security_on,
        deps_checked: deps_on,
        api_checked: run_api,
        offline: args.offline,
        files_scanned,
        blocking,
        warnings,
        findings,
        dependencies,
        vendors,
        vcs_kind: None,
        changeset_id: None,
        dropped_edits: Vec::new(),
        api_changes: Vec::new(),
        notes,
    })
}

/// `.gitgo/config.toml` in PATH, else at the repository root.
pub(crate) fn load_worktree_config(
    root: &Path,
    toplevel: Option<&Path>,
) -> Result<(RepoConfig, bool), CliError> {
    if let Some(c) = RepoConfig::load(root).map_err(CliError::Git)? {
        return Ok((c, true));
    }
    if let Some(top) = toplevel
        && top != root
        && let Some(c) = RepoConfig::load(top).map_err(CliError::Git)?
    {
        return Ok((c, true));
    }
    Ok((RepoConfig::default(), false))
}

/// `.gitgo/config.toml` as the merge base with `base` has it (PATH's own,
/// else the repository root's), so a branch cannot turn off or loosen its
/// own check. Notes when the working tree's config differs.
fn load_base_config(
    root: &Path,
    top: &Path,
    base: &str,
    notes: &mut Vec<String>,
) -> Result<(RepoConfig, bool), CliError> {
    let config_path = gitgo_inventory::config::CONFIG_REL_PATH;
    let rev = merge_base(top, base).unwrap_or_else(|| base.to_owned());
    let mut candidates = Vec::new();
    if let Some(sub) = scope_prefix(root, top) {
        candidates.push(format!("{sub}/{config_path}"));
    }
    candidates.push(config_path.to_owned());
    let mut found = None;
    for path in candidates {
        match git_read_blob_bounded(top, &format!("{rev}:{path}"))? {
            Blob::Missing => {}
            Blob::Empty => {
                found = Some(RepoConfig::default());
                break;
            }
            Blob::TooLarge => {
                return Err(CliError::Git(format!(
                    "{path} at the base commit is too large to read"
                )));
            }
            Blob::Bytes(bytes) => {
                found = Some(parse_config_bytes(&bytes, &path)?);
                break;
            }
        }
    }
    let (config, loaded) = found.map_or_else(|| (RepoConfig::default(), false), |c| (c, true));
    let (local, _) = load_worktree_config(root, Some(top)).unwrap_or_default();
    if local != config {
        notes.push(format!(
            "used {config_path} as it is at the merge base with {base}; changes to it on this branch apply once merged"
        ));
    }
    Ok((config, loaded))
}

/// Parses config text read from git directly in memory using `RepoConfig::parse_bytes`.
fn parse_config_bytes(bytes: &[u8], label: &str) -> Result<RepoConfig, CliError> {
    RepoConfig::parse_bytes(bytes)
        .map_err(|e| CliError::Git(format!("invalid {label} (at the base commit): {e}")))
}

/// Verify that `ref_name` resolves to a valid commit in `top`.
fn git_verify_ref(top: &Path, ref_name: &str) -> Result<String, CliError> {
    let out = safe_git_command(top)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{ref_name}^{{commit}}"),
        ])
        .output()
        .map_err(|e| CliError::Git(format!("could not verify --base ref `{ref_name}`: {e}")))?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() && !sha.is_empty() {
        Ok(sha)
    } else {
        Err(CliError::Git(format!(
            "invalid --base ref `{ref_name}`: commit not found"
        )))
    }
}

/// The merge base of `base` and `HEAD`, when git finds one.
fn merge_base(top: &Path, base: &str) -> Option<String> {
    let out = safe_git_command(top)
        .args(["merge-base", base, "HEAD"])
        .output()
        .ok()?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && !sha.is_empty()).then_some(sha)
}

/// PATH relative to the repository root (`services/api`), or `None` at
/// the root itself.
pub(crate) fn scope_prefix(root: &Path, top: &Path) -> Option<String> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    root.strip_prefix(top)
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_string_lossy().replace('\\', "/"))
}

/// A repository path relative to PATH (`prefix` from [`scope_prefix`]),
/// or `None` when it is outside PATH.
fn within_scope(path: &str, prefix: &str) -> Option<String> {
    if path == prefix {
        return Some(".".to_owned());
    }
    path.strip_prefix(prefix)?
        .strip_prefix('/')
        .map(str::to_owned)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangesetInput {
    #[serde(default)]
    repo_id: Option<String>,
    #[serde(default)]
    vcs_kind: Option<String>,
    #[serde(default)]
    changeset_id: Option<String>,
    #[serde(default)]
    base_ref: Option<String>,
    #[serde(default)]
    head_ref: Option<String>,
    #[serde(default)]
    files: Vec<ChangesetFile>,
    #[serde(default)]
    spec_diff: Option<ChangesetSpecDiff>,
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangesetFile {
    path: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    previous_path: Option<String>,
    #[serde(default)]
    blob_sha: Option<String>,
    #[serde(default)]
    base_content: Option<String>,
    #[serde(default)]
    target_content: Option<String>,
    #[serde(default)]
    head_content: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangesetSpecDiff {
    format: String,
    from: String,
    to: String,
}

fn is_unsafe_unicode(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180b}'..='\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
        )
}

fn has_unsafe_unicode(s: &str) -> bool {
    s.chars().any(is_unsafe_unicode)
}

fn sanitize_output_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\n' | '\r' | '\t') {
            out.push(' ');
        } else if !is_unsafe_unicode(ch) {
            out.push(ch);
        }
    }
    out
}

fn evaluate_changeset(changeset_path: &Path, args: &CheckArgs) -> Result<CheckReport, CliError> {
    let (label, bytes) = if changeset_path == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .take(MAX_CHANGESET_BYTES_U64 + 1)
            .read_to_end(&mut buf)
            .map_err(|source| CliError::Read {
                path: "stdin".to_owned(),
                source,
            })?;
        ("stdin".to_owned(), buf)
    } else {
        let label = changeset_path.display().to_string();
        let file = std::fs::File::open(changeset_path).map_err(|source| CliError::Read {
            path: label.clone(),
            source,
        })?;
        let mut buf = Vec::new();
        file.take(MAX_CHANGESET_BYTES_U64 + 1)
            .read_to_end(&mut buf)
            .map_err(|source| CliError::Read {
                path: label.clone(),
                source,
            })?;
        (label, buf)
    };
    if bytes.len() > MAX_CHANGESET_BYTES {
        return Err(CliError::Git(format!(
            "changeset {label} exceeds the 4 MiB ({MAX_CHANGESET_BYTES} bytes) limit"
        )));
    }
    evaluate_changeset_bytes(&bytes, &label, args)
}

fn validate_changeset_metadata(input: &ChangesetInput) -> Result<(String, Vec<&str>), CliError> {
    let vcs_kind = input
        .vcs_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("git")
        .to_ascii_lowercase();
    if !matches!(
        vcs_kind.as_str(),
        "git" | "jj" | "scion" | "perforce" | "custom"
    ) {
        return Err(CliError::Git(format!(
            "unsupported vcs_kind `{vcs_kind}` (expected git, jj, scion, perforce, or custom)"
        )));
    }
    for (field, val) in [
        ("repo_id", input.repo_id.as_deref()),
        ("changeset_id", input.changeset_id.as_deref()),
        ("base_ref", input.base_ref.as_deref()),
        ("head_ref", input.head_ref.as_deref()),
    ] {
        if let Some(v) = val
            && has_unsafe_unicode(v)
        {
            return Err(CliError::Git(format!(
                "changeset `{field}` must not contain control or unsafe Unicode characters"
            )));
        }
    }
    if input.files.is_empty() && input.spec_diff.is_none() {
        return Err(CliError::Git(
            "changeset must contain at least one file or a spec_diff".to_owned(),
        ));
    }
    if input.files.len() > MAX_CHANGESET_FILES {
        return Err(CliError::Git(format!(
            "changeset exceeds maximum of {MAX_CHANGESET_FILES} files (got {})",
            input.files.len()
        )));
    }
    let mut statuses = Vec::with_capacity(input.files.len());
    for (idx, file) in input.files.iter().enumerate() {
        let status = file
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("modified");
        if !matches!(status, "added" | "modified" | "deleted" | "renamed") {
            return Err(CliError::Git(format!(
                "invalid status `{status}` for `{}` (expected added, modified, deleted, or renamed)",
                file.path
            )));
        }
        if file.path.is_empty() || has_unsafe_unicode(&file.path) {
            return Err(CliError::Git(format!(
                "changeset file at index {idx} has an empty or unsafe path"
            )));
        }
        if let Some(prev) = file.previous_path.as_deref()
            && (prev.is_empty() || has_unsafe_unicode(prev))
        {
            return Err(CliError::Git(format!(
                "changeset file at index {idx} has an empty or unsafe `previous_path`"
            )));
        }
        if let Some(sha) = file.blob_sha.as_deref()
            && has_unsafe_unicode(sha)
        {
            return Err(CliError::Git(format!(
                "changeset file at index {idx} has an unsafe `blob_sha`"
            )));
        }
        statuses.push(status);
    }
    Ok((vcs_kind, statuses))
}

fn index_newly_added_head_lines(
    files: &[ChangesetFile],
    statuses: &[&str],
) -> HashMap<String, HashSet<usize>> {
    let mut added_by_line: HashMap<String, HashSet<usize>> = HashMap::new();
    for (idx, (file, &status)) in files.iter().zip(statuses.iter()).enumerate() {
        if status == "deleted" {
            continue;
        }
        let Some(head) = file.head_content.as_deref() else {
            continue;
        };
        // Never allow NUL-bearing content to suppress dropped-edit findings in other files.
        if head.as_bytes().contains(&0) {
            continue;
        }
        let mut base_counts: HashMap<String, usize> = HashMap::new();
        if status != "added"
            && let Some(base) = file.base_content.as_deref()
        {
            for line in base.lines() {
                let norm = normalize_drop_line(line);
                if is_significant_drop_line(&norm) {
                    *base_counts.entry(norm).or_insert(0) += 1;
                }
            }
        }
        let mut head_counts: HashMap<String, usize> = HashMap::new();
        for line in head.lines() {
            let norm = normalize_drop_line(line);
            if is_significant_drop_line(&norm) {
                *head_counts.entry(norm).or_insert(0) += 1;
            }
        }
        for (norm, head_cnt) in head_counts {
            let base_cnt = base_counts.get(&norm).copied().unwrap_or(0);
            if head_cnt > base_cnt {
                added_by_line.entry(norm).or_default().insert(idx);
            }
        }
    }
    added_by_line
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates offline VCS-agnostic security, conflict, drop, dependency, and spec-diff checks"
)]
fn evaluate_changeset_bytes(
    bytes: &[u8],
    source_label: &str,
    args: &CheckArgs,
) -> Result<CheckReport, CliError> {
    if bytes.len() > MAX_CHANGESET_BYTES {
        return Err(CliError::Git(format!(
            "changeset {source_label} exceeds the 4 MiB ({MAX_CHANGESET_BYTES} bytes) limit"
        )));
    }
    let input: ChangesetInput = serde_json::from_slice(bytes)
        .map_err(|e| CliError::Git(format!("invalid changeset JSON in {source_label}: {e}")))?;
    let _ = input.dry_run;
    let (vcs_kind, statuses) = validate_changeset_metadata(&input)?;

    let explicit_any = args.security || args.deps || args.api;
    let run_security = args.security || !explicit_any;
    let run_deps = args.deps || !explicit_any;
    let run_api = args.api || !explicit_any;

    // Index ONLY lines newly added in non-NUL head_content relative to base_content
    // so genuine cross-file moves are allowed while pre-existing lines cannot hide drops.
    let newly_added_head_lines = index_newly_added_head_lines(&input.files, &statuses);

    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: HashSet<(String, String, usize, String)> = HashSet::new();
    let mut dropped_edits: Vec<DroppedEditSummary> = Vec::new();
    let mut api_changes: Vec<ApiChangeSummary> = Vec::new();
    let mut manifests: Vec<ManifestSummary> = Vec::new();
    let mut manifest_counts: Vec<ManifestCount> = Vec::new();
    let mut packages: Vec<Package> = Vec::new();
    let mut packages_truncated = false;
    let mut unread_manifests: Vec<String> = Vec::new();
    let mut dep_errors: Vec<String> = Vec::new();
    let mut source_samples: Vec<(&str, &str)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    let mut cs_config = RepoConfig::default();
    apply_cli_allowlist(None, &args.allowlist, &mut cs_config);

    for (idx, (file, &status)) in input.files.iter().zip(statuses.iter()).enumerate() {
        let rel = file.path.replace('\\', "/");
        let collapsed = collapse_folded_path(&rel);
        let path_suppressed = is_path_ignored(&rel, &rel, &cs_config.security.ignore_paths);

        if run_security {
            check_changeset_protected_paths(&rel, status == "deleted", &mut seen, &mut findings);
            if let Some(prev) = file.previous_path.as_deref() {
                let prev_rel = prev.replace('\\', "/");
                check_changeset_protected_paths(&prev_rel, true, &mut seen, &mut findings);
            }

            if status != "deleted"
                && let Some(content) = file.head_content.as_deref()
            {
                let has_nul = content.as_bytes().contains(&0);
                if has_nul {
                    let nul_pos = content.as_bytes().iter().position(|&b| b == 0).unwrap_or(0);
                    let nul_line = content[..nul_pos].split('\n').count();
                    push_unique_finding(
                        &mut seen,
                        &mut findings,
                        Finding {
                            rule_code: "sec:nul_content".to_owned(),
                            pattern_key: "nul_content".to_owned(),
                            severity: SecSeverity::Block,
                            path: rel.clone(),
                            line: nul_line,
                            title: "Embedded NUL byte in changeset content".to_owned(),
                            detail: "file contains embedded NUL bytes (potential binary payload or scanner evasion)".to_owned(),
                        },
                    );
                }
                let scan_head: std::borrow::Cow<'_, str> = if has_nul {
                    std::borrow::Cow::Owned(content.replace('\0', ""))
                } else {
                    std::borrow::Cow::Borrowed(content)
                };
                let scan_base: Option<std::borrow::Cow<'_, str>> =
                    file.base_content.as_deref().map(|b| {
                        if b.as_bytes().contains(&0) {
                            std::borrow::Cow::Owned(b.replace('\0', ""))
                        } else {
                            std::borrow::Cow::Borrowed(b)
                        }
                    });
                check_changeset_conflict_markers(
                    &rel,
                    scan_base.as_deref(),
                    &scan_head,
                    &mut seen,
                    &mut findings,
                );
                if path_suppressed {
                    collect_non_suppressible_extra_findings(
                        &rel,
                        &scan_head,
                        true,
                        &mut seen,
                        &mut findings,
                    );
                } else {
                    collect_extra_findings(&rel, &scan_head, &cs_config, &mut seen, &mut findings);
                }
                let mut line_hits = Vec::new();
                scan_changeset_security_lines(
                    &rel,
                    scan_base.as_deref(),
                    &scan_head,
                    &mut seen,
                    &mut line_hits,
                );
                let head_lines: Vec<&str> = if cs_config.security.allow_patterns.is_empty() {
                    Vec::new()
                } else {
                    scan_head.lines().collect()
                };
                for hit in line_hits {
                    if !is_non_suppressible_finding(&hit.rule_code, &hit.detail)
                        && (path_suppressed
                            || (!cs_config.security.allow_patterns.is_empty()
                                && (matches_allow_pattern(
                                    &hit.detail,
                                    &cs_config.security.allow_patterns,
                                ) || head_lines.get(hit.line.saturating_sub(1)).is_some_and(
                                    |l| {
                                        matches_allow_pattern(l, &cs_config.security.allow_patterns)
                                    },
                                ))))
                    {
                        continue;
                    }
                    findings.push(hit);
                }
            }

            if let (Some(base), Some(target)) =
                (file.base_content.as_deref(), file.target_content.as_deref())
            {
                let head_opt = if status == "deleted" {
                    Some("")
                } else {
                    file.head_content.as_deref()
                };
                if let Some(head) = head_opt
                    && let Some((summary, first_line, is_secret_file)) = detect_dropped_edits(
                        &rel,
                        &collapsed,
                        base,
                        target,
                        head,
                        idx,
                        &newly_added_head_lines,
                    )
                {
                    let detail = if is_secret_file {
                        format!(
                            "drops {} line(s) added on target since base (content redacted for sensitive file)",
                            summary.dropped_lines
                        )
                    } else if let Some(first_sample) = summary.sample.first() {
                        format!(
                            "drops {} line(s) added on target since base (e.g. `{first_sample}`)",
                            summary.dropped_lines
                        )
                    } else {
                        format!(
                            "drops {} line(s) added on target since base",
                            summary.dropped_lines
                        )
                    };
                    push_unique_finding(
                        &mut seen,
                        &mut findings,
                        Finding {
                            rule_code: "merge:dropped_edit".to_owned(),
                            pattern_key: "dropped_edit".to_owned(),
                            severity: SecSeverity::Block,
                            path: rel.clone(),
                            line: first_line,
                            title: "Overwritten target edit (silent line drop)".to_owned(),
                            detail,
                        },
                    );
                    dropped_edits.push(summary);
                }
            }
        }

        if status != "deleted"
            && let Some(content) = file.head_content.as_deref()
            && !content.as_bytes().contains(&0)
        {
            if run_deps {
                if let Some(kind) = lockfile_kind(&rel) {
                    match parse_lockfile_distinct(&rel, content) {
                        Ok((pkgs, trunc)) => {
                            packages_truncated |= trunc;
                            manifest_counts.push(ManifestCount {
                                path: rel.clone(),
                                ecosystem: kind.ecosystem().as_str().to_owned(),
                                lockfile: true,
                                dependencies: pkgs.len(),
                            });
                            packages.extend(pkgs);
                        }
                        Err(err) => {
                            dep_errors.push(format!("{rel}: {err}"));
                            notes.push(format!("Lockfile parse warning ({rel}): {err}"));
                        }
                    }
                } else if let Some(manifest) = parse_manifest(&rel, content) {
                    manifest_counts.push(ManifestCount {
                        path: rel.clone(),
                        ecosystem: manifest.ecosystem.as_str().to_owned(),
                        lockfile: false,
                        dependencies: manifest.dependencies.len(),
                    });
                    manifests.push(manifest);
                } else if unread_manifest(&rel) {
                    unread_manifests.push(rel.clone());
                    notes.push(format!("Unread manifest/lockfile not yet parsed: {rel}"));
                }
            }
            if run_api {
                source_samples.push((file.path.as_str(), content));
            }
        }
    }

    let (deduped_packages, dedupe_trunc) = dedupe(packages);
    packages_truncated |= dedupe_trunc;

    let dependencies = if run_deps
        && (!manifest_counts.is_empty() || !unread_manifests.is_empty() || !dep_errors.is_empty())
    {
        Some(DepsSummary {
            manifests: manifest_counts.len(),
            manifest_summaries: manifest_counts,
            packages: deduped_packages.len(),
            truncated: packages_truncated,
            unread_manifests,
            errors: dep_errors,
            advisories: Vec::new(),
            delta: None,
        })
    } else {
        None
    };

    let vendors = if run_api {
        let detected = detect_vendors(&manifests, &deduped_packages, &source_samples);
        (!detected.is_empty()).then_some(detected)
    } else {
        None
    };

    if (run_api || run_security)
        && let Some(ref spec) = input.spec_diff
    {
        evaluate_changeset_spec_diff(spec, &mut seen, &mut findings, &mut api_changes)?;
    }

    let blocking = findings
        .iter()
        .filter(|f| f.severity == SecSeverity::Block)
        .count();
    let warnings = findings.len().saturating_sub(blocking);

    Ok(CheckReport {
        path: source_label.to_owned(),
        config_loaded: false,
        security_checked: run_security,
        deps_checked: run_deps,
        api_checked: run_api,
        offline: true,
        files_scanned: input.files.len(),
        blocking,
        warnings,
        findings,
        dependencies,
        vendors,
        vcs_kind: Some(vcs_kind),
        changeset_id: input.changeset_id,
        dropped_edits,
        api_changes,
        notes,
    })
}

fn push_unique_finding(
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    mut finding: Finding,
) {
    finding.path = sanitize_output_text(&finding.path);
    finding.detail = sanitize_output_text(&finding.detail);
    finding.title = sanitize_output_text(&finding.title);
    if seen.insert((
        finding.rule_code.clone(),
        finding.path.clone(),
        finding.line,
        finding.detail.clone(),
    )) {
        findings.push(finding);
    }
}

fn has_windows_drive_prefix(slash_path: &str) -> bool {
    let b = slash_path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// Collapse `.`, `..`, empty `//`, and optional `C:` prefixes after folding each
/// component so `.github/./workflows/ci.yml` or `a/../.github//workflows/ci.yml`
/// resolves to `.github/workflows/ci.yml` for protected-path enforcement.
fn collapse_folded_path(slash_path: &str) -> String {
    let stripped = if has_windows_drive_prefix(slash_path) {
        &slash_path[2..]
    } else {
        slash_path
    };
    let mut stack: Vec<String> = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
            continue;
        }
        let folded = pathname::fold_name(seg);
        if !folded.is_empty() {
            stack.push(folded);
        }
    }
    stack.join("/")
}

fn matches_protected_dir(path: &str, dir: &str) -> bool {
    path == dir
        || path.starts_with(&format!("{dir}/"))
        || path.contains(&format!("/{dir}/"))
        || path.ends_with(&format!("/{dir}"))
}

fn matches_protected_basename(path: &str, names: &[&str]) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    names.contains(&base)
}

fn push_protected_finding(
    rel: &str,
    rule_code: &str,
    pattern_key: &str,
    title: &str,
    detail: &str,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    push_unique_finding(
        seen,
        findings,
        Finding {
            rule_code: rule_code.to_owned(),
            pattern_key: pattern_key.to_owned(),
            severity: SecSeverity::Block,
            path: rel.to_owned(),
            line: 1,
            title: title.to_owned(),
            detail: detail.to_owned(),
        },
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "checks unsafe path structure, component-level VCS/short-name aliases, and collapsed CI/hook/secret rules"
)]
fn check_changeset_protected_paths(
    rel: &str,
    deleted: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let unsafe_struct = rel.starts_with('/')
        || rel.ends_with('/')
        || has_windows_drive_prefix(rel)
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..");
    if unsafe_struct {
        push_protected_finding(
            rel,
            "unsafe_path",
            "protected_path",
            "Unsafe repository path",
            "path contains absolute/drive prefix, trailing slash, empty segment, or `.`/`..` traversal",
            seen,
            findings,
        );
    }

    let stripped = if has_windows_drive_prefix(rel) {
        &rel[2..]
    } else {
        rel
    };
    let mut hit_git = false;
    let mut hit_jj = false;
    let mut hit_gitmodules = false;
    let mut hit_short_name = false;
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        if pathname::is_dot_git(seg) {
            hit_git = true;
        }
        if pathname::fold_name(seg) == ".jj" {
            hit_jj = true;
        }
        if pathname::is_dot_gitmodules(seg) {
            hit_gitmodules = true;
        }
        if pathname::is_short_name(seg) {
            hit_short_name = true;
        }
    }
    if hit_git {
        push_protected_finding(
            rel,
            "git_path",
            "protected_path",
            "Protected VCS metadata path",
            "writes inside or aliases the protected `.git/` directory",
            seen,
            findings,
        );
    }
    if hit_jj {
        push_protected_finding(
            rel,
            "jj_path",
            "protected_path",
            "Protected VCS metadata path",
            "writes inside or aliases the protected `.jj/` directory",
            seen,
            findings,
        );
    }
    if hit_gitmodules {
        push_protected_finding(
            rel,
            "gitmodules",
            "protected_path",
            "Protected submodule configuration",
            "modifies `.gitmodules` (or a filesystem alias of it)",
            seen,
            findings,
        );
    }
    if hit_short_name {
        push_protected_finding(
            rel,
            "short_name",
            "protected_path",
            "Windows 8.3 short-name alias",
            "uses a Windows 8.3 short-name alias that can collide with protected files",
            seen,
            findings,
        );
    }

    let collapsed = collapse_folded_path(rel);
    let raw_folded: String = stripped
        .split('/')
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .map(pathname::fold_name)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    let candidates = [collapsed.as_str(), raw_folded.as_str()];

    let is_ci = candidates.iter().any(|p| {
        matches_protected_dir(p, ".github/workflows")
            || matches_protected_dir(p, ".github/actions")
            || matches_protected_basename(
                p,
                &[
                    ".gitlab-ci.yml",
                    ".gitlab-ci.yaml",
                    "action.yml",
                    "action.yaml",
                ],
            )
    });
    if is_ci {
        push_protected_finding(
            rel,
            "ci_workflow_path",
            "protected_path",
            "Protected CI workflow or action path",
            "modifies protected CI workflow or GitHub Action configuration",
            seen,
            findings,
        );
    }

    let is_hook = candidates.iter().any(|p| {
        matches_protected_dir(p, ".husky")
            || matches_protected_dir(p, ".githooks")
            || matches_protected_basename(p, &[".pre-commit-config.yml", ".pre-commit-config.yaml"])
    });
    if is_hook {
        push_protected_finding(
            rel,
            "hook_path",
            "protected_path",
            "Protected git hook path",
            "modifies protected `.husky/`, `.githooks/`, or `.pre-commit-config` hook configuration",
            seen,
            findings,
        );
    }

    if !deleted && (policy::secret_path(rel) || policy::secret_path(&collapsed)) {
        push_protected_finding(
            rel,
            "secret_path",
            "secret_path",
            "Credential-like file path",
            "path matches a credential, key, or secret file pattern",
            seen,
            findings,
        );
    }
}

fn check_changeset_conflict_markers(
    rel: &str,
    base: Option<&str>,
    head: &str,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let mut base_opens = 0usize;
    let mut base_closes = 0usize;
    if let Some(b) = base {
        for line in b.lines() {
            if gate::is_marker(line, '<') {
                base_opens += 1;
            }
            if gate::is_marker(line, '>') {
                base_closes += 1;
            }
        }
    }
    let mut head_opens = 0usize;
    let mut head_seps = 0usize;
    let mut head_closes = 0usize;
    let mut first_line = None;
    for (idx, line) in head.lines().enumerate() {
        if gate::is_marker(line, '<') {
            head_opens += 1;
            if first_line.is_none() {
                first_line = Some(idx + 1);
            }
        } else if gate::is_marker(line, '=') {
            head_seps += 1;
        } else if gate::is_marker(line, '>') {
            head_closes += 1;
        }
    }
    let has_conflict_pair = head_opens > 0 && (head_closes > 0 || head_seps > 0);
    let newly_added = base.is_none() || head_opens > base_opens || head_closes > base_closes;
    if has_conflict_pair && newly_added {
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: "conflict_markers".to_owned(),
                pattern_key: "conflict_markers".to_owned(),
                severity: SecSeverity::Block,
                path: rel.to_owned(),
                line: first_line.unwrap_or(1),
                title: "Unresolved merge conflict markers".to_owned(),
                detail: "file contains unresolved conflict markers (<<<<<<< / ======= / >>>>>>>)"
                    .to_owned(),
            },
        );
    }
}

fn changeset_lines<'a>(base: Option<&'a str>, text: &'a str) -> Vec<(usize, &'a str, bool)> {
    let mut base_counts: HashMap<&str, usize> = HashMap::new();
    if let Some(b) = base {
        for line in b.lines() {
            *base_counts.entry(line).or_insert(0) += 1;
        }
    }
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            let is_added = if base.is_none() {
                true
            } else if let Some(cnt) = base_counts.get_mut(line)
                && *cnt > 0
            {
                *cnt -= 1;
                false
            } else {
                true
            };
            (i + 1, line, is_added)
        })
        .collect()
}

fn push_security_gate_hits(
    hits: Vec<security_gate::SecurityHit>,
    lines: Option<&[&str]>,
    only_non_suppressible: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    for ch in hits {
        if only_non_suppressible && !is_non_suppressible_rule(&ch.rule_code) {
            continue;
        }
        if let Some(file_lines) = lines
            && matches!(
                ch.rule_code.as_str(),
                "sec:shell_injection" | "sec:sql_injection"
            )
            && gitgo_sec::const_eval::is_provably_constant_interpolation(
                &ch.path,
                file_lines,
                ch.line,
                &ch.rule_code,
                &ch.detail,
            )
        {
            continue;
        }
        let sev = match ch.severity {
            GateSeverity::Block => SecSeverity::Block,
            GateSeverity::Warn => SecSeverity::Warn,
        };
        let (safe_detail, _) = gitgo_sec::secrets::redact_line(&ch.detail);
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: ch.rule_code,
                pattern_key: ch.pattern_key,
                severity: sev,
                path: ch.path,
                line: ch.line,
                title: ch.title,
                detail: safe_detail,
            },
        );
    }
}

fn scan_changeset_security_lines(
    rel: &str,
    base: Option<&str>,
    head: &str,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let is_test = gitgo_sec::is_test_or_fixture_path(rel);
    let scan_text = if is_test {
        std::borrow::Cow::Borrowed(head)
    } else {
        gitgo_sec::strip_rust_cfg_test(rel, head)
    };
    let scan_lines: Vec<&str> = scan_text.lines().collect();
    let hits = security_gate::scan_lines_with_policy(
        rel,
        changeset_lines(base, &scan_text),
        &[],
        true,
        false,
    );
    push_security_gate_hits(hits, Some(&scan_lines), is_test, seen, findings);
    // Non-suppressible rules (e.g. Trojan Source BiDi controls) must still be
    // enforced inside stripped Rust `#[cfg(test)]` blocks.
    if matches!(scan_text, std::borrow::Cow::Owned(_)) {
        let raw_hits = security_gate::scan_lines_with_policy(
            rel,
            changeset_lines(base, head),
            &[],
            true,
            false,
        );
        push_security_gate_hits(raw_hits, None, true, seen, findings);
    }
}

fn normalize_drop_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_space = false;
    for ch in line.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !in_space && !out.is_empty() {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

fn is_significant_drop_line(norm: &str) -> bool {
    norm.len() >= 8 && norm.chars().filter(|c| c.is_alphanumeric()).count() >= 3
}

fn truncate_chars(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn detect_dropped_edits(
    rel: &str,
    collapsed_rel: &str,
    base: &str,
    target: &str,
    head: &str,
    file_idx: usize,
    newly_added_head_lines: &HashMap<String, HashSet<usize>>,
) -> Option<(DroppedEditSummary, usize, bool)> {
    let is_secret_file = policy::secret_path(rel) || policy::secret_path(collapsed_rel);
    let (redacted_target, _) = gitgo_sec::secrets::redact_text(target);
    let redacted_lines: Vec<&str> = redacted_target.lines().collect();

    let mut base_counts: HashMap<String, usize> = HashMap::new();
    for line in base.lines() {
        let norm = normalize_drop_line(line);
        if is_significant_drop_line(&norm) {
            *base_counts.entry(norm).or_insert(0) += 1;
        }
    }

    let mut target_counts: HashMap<String, usize> = HashMap::new();
    let mut target_added_order: Vec<(String, usize, usize, String)> = Vec::new();
    for (idx, line) in target.lines().enumerate() {
        let norm = normalize_drop_line(line);
        if is_significant_drop_line(&norm) {
            let b_cnt = base_counts.get(&norm).copied().unwrap_or(0);
            let entry = target_counts.entry(norm.clone()).or_insert(0);
            *entry += 1;
            if *entry == b_cnt + 1 {
                target_added_order.push((norm, idx + 1, idx, line.trim().to_owned()));
            }
        }
    }

    let mut head_counts: HashMap<String, usize> = HashMap::new();
    for line in head.lines() {
        let norm = normalize_drop_line(line);
        if is_significant_drop_line(&norm) {
            *head_counts.entry(norm).or_insert(0) += 1;
        }
    }

    let mut dropped_total = 0usize;
    let mut first_line = None;
    let mut samples: Vec<String> = Vec::new();
    for (norm, line_no, raw_idx, raw_trimmed) in target_added_order {
        let t_cnt = target_counts.get(&norm).copied().unwrap_or(0);
        let b_cnt = base_counts.get(&norm).copied().unwrap_or(0);
        if t_cnt <= b_cnt {
            continue;
        }
        let h_cnt = head_counts.get(&norm).copied().unwrap_or(0);
        if h_cnt >= t_cnt {
            continue;
        }
        let moved_elsewhere = newly_added_head_lines
            .get(&norm)
            .is_some_and(|owners| owners.iter().any(|&other| other != file_idx));
        if moved_elsewhere {
            continue;
        }
        let lost = (t_cnt - b_cnt).min(t_cnt - h_cnt);
        dropped_total += lost;
        if first_line.is_none() {
            first_line = Some(line_no);
        }
        if !is_secret_file && samples.len() < MAX_DROPPED_SAMPLES {
            let preview = redacted_lines.get(raw_idx).copied().unwrap_or("").trim();
            let sensitive_line = gitgo_sec::secrets::scan_line(&raw_trimmed).is_some()
                || gitgo_sec::secrets::scan_line(preview).is_some()
                || preview == gitgo_sec::secrets::MASK
                || gitgo_sec::secrets::redact_line(preview).1 > 0;
            let safe = if sensitive_line {
                gitgo_sec::secrets::MASK.to_owned()
            } else {
                truncate_chars(&sanitize_output_text(preview), 120)
            };
            samples.push(safe);
        }
    }

    if dropped_total == 0 {
        return None;
    }
    Some((
        DroppedEditSummary {
            path: rel.to_owned(),
            dropped_lines: dropped_total,
            sample: samples,
        },
        first_line.unwrap_or(1),
        is_secret_file,
    ))
}

fn evaluate_changeset_spec_diff(
    spec: &ChangesetSpecDiff,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    api_changes: &mut Vec<ApiChangeSummary>,
) -> Result<(), CliError> {
    let fmt = spec.format.trim().to_ascii_lowercase();
    let (diff, virtual_path) = match fmt.as_str() {
        "openapi" => {
            let old_doc =
                OpenApiDocument::parse(spec.from.as_bytes()).map_err(|source| CliError::Spec {
                    path: "spec_diff.from".to_owned(),
                    source,
                })?;
            let new_doc =
                OpenApiDocument::parse(spec.to.as_bytes()).map_err(|source| CliError::Spec {
                    path: "spec_diff.to".to_owned(),
                    source,
                })?;
            let diff = diff_documents(&old_doc, &new_doc, &OpenApiDiffOptions::default()).map_err(
                |source| CliError::Spec {
                    path: "spec_diff".to_owned(),
                    source,
                },
            )?;
            (diff, "spec_diff.openapi")
        }
        "graphql" => {
            let old_schema =
                GraphqlSchema::parse(&spec.from).map_err(|source| CliError::Graphql {
                    path: "spec_diff.from".to_owned(),
                    source,
                })?;
            let new_schema =
                GraphqlSchema::parse(&spec.to).map_err(|source| CliError::Graphql {
                    path: "spec_diff.to".to_owned(),
                    source,
                })?;
            let diff = diff_schemas(&old_schema, &new_schema, &GraphqlDiffOptions::default());
            (diff, "spec_diff.graphql")
        }
        other => {
            return Err(CliError::Git(format!(
                "unsupported spec_diff.format `{other}` (expected openapi or graphql)"
            )));
        }
    };

    for change in diff.changes {
        let raw_surface = change.location.surface.to_string();
        let safe_surface = sanitize_output_text(&gitgo_sec::secrets::redact_line(&raw_surface).0);
        let safe_message =
            sanitize_output_text(&gitgo_sec::secrets::redact_line(&change.message).0);
        let rule_id = change.rule_id();
        api_changes.push(ApiChangeSummary {
            severity: change.severity.as_str().to_owned(),
            rule_id: rule_id.clone(),
            surface: safe_surface.clone(),
            message: safe_message.clone(),
        });
        let sev = match change.severity {
            ApiSeverity::Breaking => SecSeverity::Block,
            ApiSeverity::Risky => SecSeverity::Warn,
            ApiSeverity::Info => continue,
        };
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: format!("api:{rule_id}"),
                pattern_key: "api_contract_change".to_owned(),
                severity: sev,
                path: virtual_path.to_owned(),
                line: 1,
                title: format!("{} API change ({rule_id})", change.severity.as_str()),
                detail: format!("{safe_surface}: {safe_message}"),
            },
        );
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "combines git diff-scoped merge security gates with working-tree or full-tree secret, SQL migration, infra, and path/symlink checks"
)]
fn run_security_checks(
    root: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
) -> Result<(usize, Vec<Finding>, Vec<String>), CliError> {
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    let mut seen: HashSet<(String, String, usize, String)> = HashSet::new();

    let mut files_checked = 0usize;
    let use_git_diff = !args.full && (args.staged || args.base.is_some());
    let git_root = git_toplevel(root);
    let sub_prefix = git_root.as_deref().and_then(|top| scope_prefix(root, top));

    let opened_repo = if args.full {
        None
    } else {
        let (n, repo) = run_git_gate(
            root,
            args,
            config,
            git_root.as_deref(),
            sub_prefix.as_deref(),
            &mut seen,
            &mut findings,
            &mut notes,
        )?;
        files_checked += n;
        repo
    };

    if args.full || git_root.is_none() {
        let visited = scan_tree(
            root,
            args,
            config,
            git_root.as_deref(),
            sub_prefix.as_deref(),
            &mut seen,
            &mut findings,
        )?;
        files_checked = files_checked.max(visited);
    } else if use_git_diff {
        // Run secret, SQL migration safety, and infra config checks on the
        // exact staged or base...HEAD files so pre-commit and CI gates catch them.
        let diff_scanned = scan_git_diff_extra(
            root,
            git_root.as_deref(),
            sub_prefix.as_deref(),
            opened_repo.as_ref(),
            args,
            config,
            &mut seen,
            &mut findings,
        )?;
        files_checked = files_checked.max(diff_scanned);
    } else if let Some(repo) = opened_repo.as_ref().filter(|r| !r.is_bare()) {
        // Default mode inside a git repository: scan only dirty/untracked
        // working-tree files rather than walking thousands of clean files.
        let wt_scanned = scan_working_tree_extra(
            repo,
            git_root.as_deref().unwrap_or(root),
            sub_prefix.as_deref(),
            config,
            &mut seen,
            &mut findings,
        )?;
        files_checked = files_checked.max(wt_scanned);
    }

    // Deduplicate coarse `secret_content` findings from `gitgo-merge` whenever
    // `gitgo-sec` already emitted a line-accurate `sec:secret_content` hit at
    // the same normalized repo-root path and line (keeping un-matched lines).
    let detailed_secret_lines: HashSet<(String, usize)> = findings
        .iter()
        .filter(|f| f.rule_code == "sec:secret_content")
        .map(|f| (to_repo_rel(sub_prefix.as_deref(), &f.path), f.line))
        .collect();
    if !detailed_secret_lines.is_empty() {
        findings.retain(|f| {
            !(f.rule_code == "secret_content"
                && detailed_secret_lines
                    .contains(&(to_repo_rel(sub_prefix.as_deref(), &f.path), f.line)))
        });
    }

    Ok((files_checked, findings, notes))
}

/// The merge gate's own secret findings, read per file.
fn is_gate_secret(f: &Finding) -> bool {
    matches!(f.rule_code.as_str(), "secret_content" | "sample_token")
}

fn has_gate_secret_for(rel: &str, findings: &[Finding]) -> bool {
    let clean_rel = sanitize_output_text(rel);
    findings
        .iter()
        .any(|f| f.path == clean_rel && is_gate_secret(f))
}

/// Drops the merge gate's secret findings in `rel` whose line, in
/// `content`, the user allowed as for gitgo-sec's own: a `gitgo:ignore`
/// directive, an `allow_patterns` match, or a token gitgo-sec takes for a
/// published demo one. Private keys stay.
fn drop_allowed_gate_secrets(
    rel: &str,
    content: &str,
    config: &RepoConfig,
    findings: &mut Vec<Finding>,
) {
    let clean_rel = sanitize_output_text(rel);
    if !findings
        .iter()
        .any(|f| f.path == clean_rel && is_gate_secret(f))
    {
        return;
    }
    let lines: Vec<&str> = content.lines().collect();
    let real_pem_lines: Option<HashSet<usize>> = findings
        .iter()
        .any(|f| f.path == clean_rel && is_gate_secret(f) && f.detail.contains("private key"))
        .then(|| {
            gitgo_sec::secrets::scan_pem_private_keys(rel, content)
                .into_iter()
                .map(|hit| hit.line)
                .collect()
        });
    findings.retain(|f| {
        if f.path != clean_rel || !is_gate_secret(f) {
            return true;
        }
        if f.detail.contains("private key")
            && let Some(ref pem_lines) = real_pem_lines
        {
            if let Some(n) = parse_line_hint(&f.detail) {
                if !pem_lines.contains(&n) {
                    return false;
                }
            } else if pem_lines.is_empty() {
                return false;
            }
        }
        if let Some(n) = parse_line_hint(&f.detail) {
            let Some(line) = lines.get(n.saturating_sub(1)) else {
                return true;
            };
            let prev = n.checked_sub(2).and_then(|i| lines.get(i)).copied();
            return !gate_secret_allowed(&f.detail, line, prev, config);
        }
        // Line-less finding (wrapped multi-line secret or per-file cap overflow):
        // drop only when NO non-allowed line or remaining text still triggers
        // that secret kind.
        let mut remaining = String::with_capacity(content.len());
        for (idx, &line) in lines.iter().enumerate() {
            let prev = idx.checked_sub(1).and_then(|i| lines.get(i)).copied();
            if !gate_secret_allowed(&f.detail, line, prev, config) {
                remaining.push_str(line);
            }
            remaining.push('\n');
        }
        gate::text_has_secret_kind(rel, &remaining, &f.detail)
    });
}

/// Whether the user allowed the gate secret described by `detail` on
/// `line` (`prev` is the line before it).
fn gate_secret_allowed(detail: &str, line: &str, prev: Option<&str>, config: &RepoConfig) -> bool {
    if detail.contains("private key") {
        return false;
    }
    if gitgo_sec::secrets::has_inline_ignore_directive(line)
        || prev.is_some_and(gitgo_sec::secrets::has_ignore_next_line_directive)
    {
        return true;
    }
    if !config.security.allow_patterns.is_empty()
        && matches_allow_pattern(line, &config.security.allow_patterns)
    {
        return true;
    }
    detail.contains("JSON Web Token") && only_demo_tokens(line)
}

/// Whether every signed token on `line` (header and payload both `eyJ`,
/// as the gate reads them) is a published demo token, and there is at
/// least one.
fn only_demo_tokens(line: &str) -> bool {
    let b64 = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut any = false;
    for run in line
        .split(|c: char| !(b64(c) || c == '.'))
        .filter(|run| run.contains("eyJ"))
    {
        let parts: Vec<&str> = run.split('.').collect();
        for w in parts.windows(3) {
            if w[0].starts_with("eyJ") && w[1].starts_with("eyJ") {
                if !gitgo_sec::secrets::is_published_demo_jwt(&w.join(".")) {
                    return false;
                }
                any = true;
            }
        }
    }
    any
}

pub(crate) fn to_repo_rel(sub_prefix: Option<&str>, rel: &str) -> String {
    let norm = rel.replace('\\', "/");
    match sub_prefix {
        Some(prefix) if norm.is_empty() || norm == "." => prefix.to_owned(),
        Some(prefix) => format!("{prefix}/{norm}"),
        None => norm,
    }
}

pub(crate) fn is_path_ignored(rel: &str, repo_rel: &str, patterns: &[String]) -> bool {
    is_ignored_path(rel, patterns) || (repo_rel != rel && is_ignored_path(repo_rel, patterns))
}

/// Runs the merge gate on the changes in scope (dirty files, the index, or
/// `base...HEAD`) and returns how many files it checked alongside the opened
/// read-only repository handle (for reusing batched blob reads). Outside a git
/// repository it does nothing; inside one, a gate that cannot run is an
/// error, never a pass. Paths come back relative to PATH; problems outside
/// PATH are dropped.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal check pipeline helper"
)]
fn run_git_gate(
    root: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
    git_root: Option<&Path>,
    sub: Option<&str>,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) -> Result<(usize, Option<Repo>), CliError> {
    let use_git_diff = args.staged || args.base.is_some();
    let repo = match Repo::open_read_only(root) {
        Ok(repo) => match hook_index_file() {
            Some(index) if args.staged => repo.with_index_file(index.to_path_buf()),
            _ => repo,
        },
        Err(e) if use_git_diff || git_root.is_some() => {
            return Err(CliError::Git(format!("cannot run the git checks: {e}")));
        }
        Err(_) => return Ok((0, None)),
    };
    if repo.is_bare() {
        if use_git_diff {
            return Err(CliError::Git(
                "`--staged` / `--base` require a non-bare git working tree".into(),
            ));
        }
        notes.push("bare repository: no working tree changes to check; scanned files only".into());
        return Ok((0, Some(repo)));
    }
    let mut ignore_paths = config.merge.ignore_paths.clone();
    for p in &config.security.ignore_paths {
        if !ignore_paths.contains(p) {
            ignore_paths.push(p.clone());
        }
    }
    let policy = Policy {
        target: config.merge.target.clone(),
        batch: config.merge.batch,
        max_file_bytes: config.merge.max_file_bytes,
        mass_delete: config.merge.mass_delete,
        stale_days: config.merge.stale_days,
        allow_breaking: config.merge.allow_breaking,
        allow_ci: config.merge.allow_ci,
        ignore_paths,
        exclude_prefixes: config.merge.exclude_prefixes.clone(),
        security_scan: args.security || config.security.enabled,
        ..Policy::default()
    };
    let scope = if args.staged {
        CheckScope::Staged
    } else if let Some(ref base) = args.base {
        CheckScope::Base(base.as_str())
    } else {
        CheckScope::WorkingTree
    };
    let rep = gate::check_scope_in(&repo, &policy, scope, sub)
        .map_err(|e| CliError::Git(format!("the git checks did not finish: {e}")))?;
    let mut const_eval_cache: HashMap<String, Option<String>> = HashMap::new();
    let git_top = git_root.unwrap_or(root);
    for p in rep.problems {
        let (path, repo_rel) = match (p.path, sub) {
            (None, _) => (".".to_owned(), ".".to_owned()),
            (Some(path), None) => {
                let norm = path.replace('\\', "/");
                (norm.clone(), norm)
            }
            (Some(path), Some(prefix)) => {
                let norm = path.replace('\\', "/");
                let Some(rel) = within_scope(&norm, prefix) else {
                    continue;
                };
                (rel, norm)
            }
        };
        let mut p_detail = p.detail;
        if is_path_ignored(&path, &repo_rel, &config.security.ignore_paths) {
            if !is_non_suppressible_finding(&p.code, &p_detail) {
                continue;
            }
            // Say why the user's ignore_paths did not hide it.
            p_detail.push_str(" (reported even under `ignore_paths`)");
        }
        if !is_non_suppressible_finding(&p.code, &p_detail)
            && !config.security.allow_patterns.is_empty()
            && matches_allow_pattern(&p_detail, &config.security.allow_patterns)
        {
            continue;
        }
        let sev = match p.severity {
            GateSeverity::Block => SecSeverity::Block,
            GateSeverity::Warn => SecSeverity::Warn,
        };
        let line = parse_line_hint(&p_detail).unwrap_or(1);
        if matches!(p.code.as_str(), "sec:shell_injection" | "sec:sql_injection")
            && let Some(text) =
                read_gate_file_text(&mut const_eval_cache, root, git_top, &path, &repo_rel, args)
        {
            let file_lines: Vec<&str> = text.lines().collect();
            if gitgo_sec::const_eval::is_provably_constant_interpolation(
                &path,
                &file_lines,
                line,
                &p.code,
                &p_detail,
            ) {
                continue;
            }
        }
        let title = gitgo_merge::security_gate::builtin_rules()
            .iter()
            .find(|r| r.code == p.code)
            .map_or_else(
                || match p.code.as_str() {
                    "secret_content" => "Secret or credential detected".to_owned(),
                    "sample_token" => "Signed token in test or documentation".to_owned(),
                    "secret_path" => "Key or credential file".to_owned(),
                    "check_capped" => "Not every changed file was checked".to_owned(),
                    "conflict_markers" => "Unresolved conflict markers".to_owned(),
                    _ => "Merge gate finding".to_owned(),
                },
                |r| r.title.to_owned(),
            );
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: p.code.clone(),
                pattern_key: p.code,
                severity: sev,
                path,
                line,
                title,
                detail: p_detail,
            },
        );
    }
    Ok((rep.files_checked, Some(repo)))
}

/// Lazily reads bounded UTF-8/UTF-16 text for a file flagged by the git gate
/// so static constant-interpolation verification has exact parity across
/// working-tree, `--staged`, `--base`, and `--full` scans.
fn read_gate_file_text<'a>(
    cache: &'a mut HashMap<String, Option<String>>,
    root: &Path,
    git_top: &Path,
    path: &str,
    repo_rel: &str,
    args: &CheckArgs,
) -> Option<&'a str> {
    if !cache.contains_key(repo_rel) {
        let bytes = if args.staged {
            match git_read_blob_bounded(git_top, &format!(":0:{repo_rel}")) {
                Ok(Blob::Bytes(b)) => Some(b),
                _ => None,
            }
        } else if args.base.is_some() {
            match git_read_blob_bounded(git_top, &format!("HEAD:{repo_rel}")) {
                Ok(Blob::Bytes(b)) => Some(b),
                _ => None,
            }
        } else {
            read_file_bounded(&root.join(path), MAX_SCAN_FILE_BYTES).ok()
        };
        let text = bytes.and_then(|b| match decode_scannable_bytes(path, &b) {
            ScannedContent::Text { text, .. } => Some(text),
            ScannedContent::EmbeddedNul { .. } | ScannedContent::Binary => None,
        });
        cache.insert(repo_rel.to_owned(), text);
    }
    cache.get(repo_rel).and_then(Option::as_deref)
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal full-scan gate finding builder"
)]
fn push_full_gate_finding(
    code: &str,
    path: &str,
    line: usize,
    title: &str,
    detail: &str,
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let mut full_detail = detail.to_owned();
    if suppressed {
        full_detail.push_str(" (reported even under `ignore_paths`)");
    }
    push_unique_finding(
        seen,
        findings,
        Finding {
            rule_code: code.to_owned(),
            pattern_key: code.to_owned(),
            severity: SecSeverity::Block,
            path: path.to_owned(),
            line,
            title: title.to_owned(),
            detail: full_detail,
        },
    );
}

fn check_full_path_rules(
    rel: &str,
    repo_rel: &str,
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    if repo_rel.split(['/', '\\']).any(pathname::is_dot_git) {
        push_full_gate_finding(
            "git_path",
            rel,
            1,
            "Protected VCS metadata path",
            "writes inside or aliases the `.git` directory",
            suppressed,
            seen,
            findings,
        );
    }
    if policy::jj_dir(repo_rel) {
        push_full_gate_finding(
            "jj_path",
            rel,
            1,
            "Protected VCS metadata path",
            "writes inside or aliases the `.jj` directory",
            suppressed,
            seen,
            findings,
        );
    }
    if repo_rel.split(['/', '\\']).any(|comp| {
        pathname::short_name_of(&pathname::fold_name(comp), "gitmodules")
            || (comp != ".gitmodules" && pathname::is_dot_gitmodules(comp))
    }) {
        push_full_gate_finding(
            "gitmodules",
            rel,
            1,
            "Protected submodule configuration",
            "modifies `.gitmodules` (or a filesystem alias of it)",
            suppressed,
            seen,
            findings,
        );
    }
    if pathname::has_short_name_component(repo_rel) {
        push_full_gate_finding(
            "short_name",
            rel,
            1,
            "Windows 8.3 short-name alias",
            "uses a Windows 8.3 short-name alias that can collide with protected files",
            suppressed,
            seen,
            findings,
        );
    }
    if policy::secret_path(repo_rel) || (repo_rel != rel && policy::secret_path(rel)) {
        push_full_gate_finding(
            "secret_path",
            rel,
            1,
            "Key or credential file",
            "a credential-like file",
            suppressed,
            seen,
            findings,
        );
    }
}

fn check_full_symlink(
    rel: &str,
    repo_rel: &str,
    abs: &Path,
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    if !repo_rel.contains(['/', '\\']) && pathname::is_dot_gitmodules(repo_rel) {
        push_full_gate_finding(
            "submodule_config",
            rel,
            1,
            "Protected submodule configuration",
            "a `.gitmodules` that is a symbolic link: git refuses it",
            suppressed,
            seen,
            findings,
        );
    }
    let Ok(target) = std::fs::read_link(abs) else {
        return;
    };
    let target_str = target.to_string_lossy();
    let shown = truncate_chars(&target_str, 120);
    if gate::symlink_escapes(repo_rel, &target_str) {
        push_full_gate_finding(
            "symlink_escape",
            rel,
            1,
            "Symlink escapes repository",
            &format!("symlink points outside the repository (`{shown}`)"),
            suppressed,
            seen,
            findings,
        );
    } else if target_str.split(['/', '\\']).any(pathname::is_dot_git) {
        push_full_gate_finding(
            "git_path",
            rel,
            1,
            "Protected VCS metadata path",
            &format!("links into the `.git` directory, to `{shown}`"),
            suppressed,
            seen,
            findings,
        );
    } else if policy::jj_dir(&target_str) {
        push_full_gate_finding(
            "jj_path",
            rel,
            1,
            "Protected VCS metadata path",
            &format!("links into the `.jj` directory, to `{shown}`"),
            suppressed,
            seen,
            findings,
        );
    }
}

fn check_full_conflict_markers(
    rel: &str,
    content: &str,
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let mut first_open: Option<usize> = None;
    let mut has_close = false;
    for (idx, line) in content.lines().enumerate() {
        if gate::is_marker(line, '<') && first_open.is_none() {
            first_open = Some(idx + 1);
        } else if gate::is_marker(line, '>') {
            has_close = true;
        }
    }
    if let Some(line) = first_open
        && has_close
    {
        push_full_gate_finding(
            "conflict_markers",
            rel,
            line,
            "Unresolved conflict markers",
            "adds unresolved conflict markers",
            suppressed,
            seen,
            findings,
        );
    }
}

/// Filters `paths` (repo-root relative) to those NOT ignored by git.
fn git_unignored_paths(git_root: &Path, paths: &[String]) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut input = Vec::new();
    for p in paths {
        input.extend_from_slice(p.as_bytes());
        input.push(0);
    }
    let Ok(mut child) = safe_git_command(git_root)
        .args(["check-ignore", "-z", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return paths.to_vec();
    };
    let stdin_opt = child.stdin.take();
    let out = std::thread::scope(|s| {
        if let Some(mut stdin) = stdin_opt {
            let input_ref = &input;
            s.spawn(move || {
                let _ = stdin.write_all(input_ref);
            });
        }
        child.wait_with_output()
    });
    let Ok(out) = out else {
        return paths.to_vec();
    };
    let ignored: HashSet<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok().map(str::to_owned))
        .collect();
    paths
        .iter()
        .filter(|p| !ignored.contains(p.as_str()))
        .cloned()
        .collect()
}

fn check_full_gitmodules_bytes(
    rel: &str,
    repo_rel: &str,
    bytes: &[u8],
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    if repo_rel.contains(['/', '\\']) || !pathname::is_dot_gitmodules(repo_rel) {
        return;
    }
    for p in gate::check_gitmodules_content(repo_rel, bytes) {
        let sev = match p.severity {
            GateSeverity::Block => SecSeverity::Block,
            GateSeverity::Warn => SecSeverity::Warn,
        };
        let mut detail = p.detail;
        if suppressed {
            detail.push_str(" (reported even under `ignore_paths`)");
        }
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: p.code.clone(),
                pattern_key: p.code,
                severity: sev,
                path: rel.to_owned(),
                line: 1,
                title: "Protected submodule configuration".to_owned(),
                detail,
            },
        );
    }
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "non-Unix targets return None on non-UTF-8 paths"
)]
fn raw_bytes_to_rel_path(raw: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).ok().map(PathBuf::from)
    }
}

/// Walks the files under `root`, and in a git repository also the tracked
/// files `.gitignore` hides, for the secret, SQL migration and infra config
/// checks (with `--full` or outside a git repository, the code rules plus
/// symlink/path/conflict-marker/`.gitmodules` checks so full and non-git scans
/// are a true superset of working-tree checks). Returns how many files it read;
/// files it could not read in full come back as a warning.
#[allow(
    clippy::too_many_lines,
    reason = "single-pass walk + tracked-file backfill with full-mode symlink, path, and node_modules checks"
)]
fn scan_tree(
    root: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
    git_root: Option<&Path>,
    sub_prefix: Option<&str>,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) -> Result<usize, CliError> {
    // Non-git directory scans have no git gate pass, so always enforce full
    // rules (PEM private keys, BiDi Trojan Source, conflict markers, symlinks,
    // `.gitmodules`, and security gate rules) even when `--full` was omitted.
    let full_rules = args.full || git_root.is_none();
    let seen_nm_dirs: std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let nm_capture = std::sync::Arc::clone(&seen_nm_dirs);
    let capture_nm = full_rules;
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            if capture_nm
                && name == "node_modules"
                && e.file_type().is_some_and(|ft| ft.is_dir())
                && let Ok(mut guard) = nm_capture.lock()
            {
                guard.push(e.path().to_path_buf());
            }
            !is_skipped_dir(&name)
        })
        .build();

    let mut traversed: HashSet<String> = HashSet::new();
    let mut too_large: Vec<String> = Vec::new();
    let mut capped = false;
    let mut visited = 0usize;
    let mut nm_count = 0usize;
    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            if full_rules && let Ok(rel_path) = entry.path().strip_prefix(root) {
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                traversed.insert(rel.clone());
                let repo_rel = to_repo_rel(sub_prefix, &rel);
                let suppressed = is_path_ignored(&rel, &repo_rel, &config.security.ignore_paths)
                    || is_path_ignored(&rel, &repo_rel, &config.security.full_scan_ignore_paths);
                check_full_path_rules(&rel, &repo_rel, suppressed, seen, findings);
                check_full_symlink(&rel, &repo_rel, entry.path(), suppressed, seen, findings);
                if visited < MAX_SECURITY_FILES {
                    visited += 1;
                }
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(rel_path) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        traversed.insert(rel.clone());
        if visited >= MAX_SECURITY_FILES {
            capped = true;
            break;
        }
        if scan_tree_file(
            &rel,
            entry.path(),
            sub_prefix,
            full_rules,
            config,
            seen,
            findings,
            &mut too_large,
        ) {
            visited += 1;
        }
    }

    // Tracked files the walk skipped: `.gitignore` hides a file added with
    // `git add -f`, and a branch can add both.
    if git_root.is_some() && !capped {
        let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        for (raw_rel, rel) in git_tracked_files(root)? {
            let is_utf8 = std::str::from_utf8(&raw_rel).is_ok();
            let repo_rel = to_repo_rel(sub_prefix, &rel);
            if full_rules {
                if policy::node_modules(&repo_rel) {
                    nm_count += 1;
                }
                if is_utf8 && traversed.contains(&rel) {
                    continue;
                }
                let suppressed = is_path_ignored(&rel, &repo_rel, &config.security.ignore_paths)
                    || is_path_ignored(&rel, &repo_rel, &config.security.full_scan_ignore_paths);
                if rel.split('/').any(is_skipped_dir) {
                    // Tracked entries inside normally skipped dirs (e.g. tracked `.jj/`,
                    // `.git/`, or `node_modules/`): enforce path rules without walking
                    // all of `node_modules` contents.
                    check_full_path_rules(&rel, &repo_rel, suppressed, seen, findings);
                    continue;
                }
                let Some(rel_os) = raw_bytes_to_rel_path(&raw_rel) else {
                    push_unique_finding(
                        seen,
                        findings,
                        Finding {
                            rule_code: "not_scanned".to_owned(),
                            pattern_key: "not_scanned".to_owned(),
                            severity: SecSeverity::Block,
                            path: rel,
                            line: 1,
                            title: "Non-UTF-8 path could not be scanned".to_owned(),
                            detail: "tracked non-UTF-8 path could not be accessed on this platform and was not checked".to_owned(),
                        },
                    );
                    continue;
                };
                let abs = root.join(&rel_os);
                if std::fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink()) {
                    check_full_path_rules(&rel, &repo_rel, suppressed, seen, findings);
                    check_full_symlink(&rel, &repo_rel, &abs, suppressed, seen, findings);
                    if visited < MAX_SECURITY_FILES {
                        visited += 1;
                    }
                    continue;
                }
                if !abs
                    .canonicalize()
                    .is_ok_and(|real| real.starts_with(&real_root))
                {
                    if !is_utf8 {
                        push_unique_finding(
                            seen,
                            findings,
                            Finding {
                                rule_code: "not_scanned".to_owned(),
                                pattern_key: "not_scanned".to_owned(),
                                severity: SecSeverity::Block,
                                path: rel,
                                line: 1,
                                title: "Non-UTF-8 path could not be scanned".to_owned(),
                                detail: "tracked non-UTF-8 path could not be resolved and was not checked".to_owned(),
                            },
                        );
                    }
                    continue;
                }
                if visited >= MAX_SECURITY_FILES {
                    capped = true;
                    break;
                }
                if scan_tree_file(
                    &rel,
                    &abs,
                    sub_prefix,
                    full_rules,
                    config,
                    seen,
                    findings,
                    &mut too_large,
                ) {
                    visited += 1;
                }
                continue;
            }
            if (is_utf8 && traversed.contains(&rel)) || rel.split('/').any(is_skipped_dir) {
                continue;
            }
            let Some(rel_os) = raw_bytes_to_rel_path(&raw_rel) else {
                push_unique_finding(
                    seen,
                    findings,
                    Finding {
                        rule_code: "not_scanned".to_owned(),
                        pattern_key: "not_scanned".to_owned(),
                        severity: SecSeverity::Block,
                        path: rel,
                        line: 1,
                        title: "Non-UTF-8 path could not be scanned".to_owned(),
                        detail: "tracked non-UTF-8 path could not be accessed on this platform and was not checked".to_owned(),
                    },
                );
                continue;
            };
            let abs = root.join(&rel_os);
            if !abs
                .canonicalize()
                .is_ok_and(|real| real.starts_with(&real_root))
            {
                if !is_utf8 {
                    push_unique_finding(
                        seen,
                        findings,
                        Finding {
                            rule_code: "not_scanned".to_owned(),
                            pattern_key: "not_scanned".to_owned(),
                            severity: SecSeverity::Block,
                            path: rel,
                            line: 1,
                            title: "Non-UTF-8 path could not be scanned".to_owned(),
                            detail:
                                "tracked non-UTF-8 path could not be resolved and was not checked"
                                    .to_owned(),
                        },
                    );
                }
                continue;
            }
            if visited >= MAX_SECURITY_FILES {
                capped = true;
                break;
            }
            if scan_tree_file(
                &rel,
                &abs,
                sub_prefix,
                full_rules,
                config,
                seen,
                findings,
                &mut too_large,
            ) {
                visited += 1;
            }
        }
    }

    if full_rules {
        let nm_candidates: Vec<String> = seen_nm_dirs
            .lock()
            .ok()
            .map(|guard| {
                guard
                    .iter()
                    .filter_map(|p| p.strip_prefix(root).ok())
                    .map(|p| to_repo_rel(sub_prefix, &p.to_string_lossy().replace('\\', "/")))
                    .collect()
            })
            .unwrap_or_default();
        if !nm_candidates.is_empty() {
            let unignored = if let Some(top) = git_root {
                git_unignored_paths(top, &nm_candidates)
            } else {
                nm_candidates
            };
            nm_count += unignored.len();
        }
        if nm_count > 0 {
            push_full_gate_finding(
                "node_modules",
                ".",
                1,
                "Merge gate finding",
                &format!(
                    "contains {} under node_modules",
                    plural(nm_count, "path", "paths")
                ),
                false,
                seen,
                findings,
            );
        }
    }

    push_coverage_findings(capped, &too_large, seen, findings);
    Ok(visited)
}

fn is_skipped_dir(name: &str) -> bool {
    SKIPPED_DIRS.contains(&name)
}

enum ScannedContent {
    Text {
        text: String,
        raw_utf8_fallback: Option<String>,
    },
    EmbeddedNul {
        nul_line: usize,
        stripped: String,
    },
    Binary,
}

fn is_source_or_config_path(rel: &str) -> bool {
    if policy::secret_path(rel) {
        return true;
    }
    let base = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "dockerfile"
            | "makefile"
            | "gemfile"
            | "podfile"
            | "vagrantfile"
            | "procfile"
            | ".env"
            | ".npmrc"
            | ".pypirc"
            | ".htaccess"
    ) || base.starts_with(".env.")
        || base.starts_with("dockerfile.")
    {
        return true;
    }
    let ext = base.rsplit_once('.').map_or("", |(_, e)| e);
    matches!(
        ext,
        "ts" | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "py"
            | "rs"
            | "go"
            | "rb"
            | "java"
            | "kt"
            | "kts"
            | "php"
            | "cs"
            | "c"
            | "h"
            | "cc"
            | "cpp"
            | "hpp"
            | "swift"
            | "scala"
            | "ex"
            | "exs"
            | "sh"
            | "bash"
            | "zsh"
            | "ps1"
            | "sql"
            | "yml"
            | "yaml"
            | "toml"
            | "json"
            | "jsonc"
            | "tf"
            | "tfvars"
            | "hcl"
            | "ini"
            | "cfg"
            | "conf"
            | "properties"
            | "xml"
            | "env"
            | "txt"
            | "md"
            | "html"
            | "htm"
            | "vue"
            | "svelte"
            | "mts"
            | "cts"
            | "pyw"
            | "lua"
            | "pl"
            | "zig"
            | "dart"
            | "nix"
    )
}

fn decode_scannable_bytes(rel: &str, bytes: &[u8]) -> ScannedContent {
    let has_utf16_bom = bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]);
    if let Some(decoded) = decode_text_strict(bytes) {
        let raw_utf8_fallback = has_utf16_bom.then(|| {
            let tail = &bytes[2..];
            String::from_utf8_lossy(tail).into_owned()
        });
        return ScannedContent::Text {
            text: decoded.text,
            raw_utf8_fallback,
        };
    }
    if has_utf16_bom {
        // A UTF-16 BOM prepended to UTF-8 (odd byte count or invalid surrogate
        // pair) fails strict UTF-16 decoding; scan both lossy UTF-16 and raw
        // UTF-8 after the BOM so BOM-prefixing cannot evade secret detection.
        let decoded = decode_text_lossy(bytes);
        return ScannedContent::Text {
            text: decoded.text,
            raw_utf8_fallback: Some(String::from_utf8_lossy(&bytes[2..]).into_owned()),
        };
    }
    if bytes.contains(&0) && is_source_or_config_path(rel) {
        let nul_pos = bytes.iter().position(|&b| b == 0).unwrap_or(0);
        #[allow(clippy::naive_bytecount)] // One count per file with a NUL.
        let nul_line = bytes[..nul_pos].iter().filter(|&&b| b == b'\n').count() + 1;
        let without_nuls: Vec<u8> = bytes.iter().copied().filter(|&b| b != 0).collect();
        return ScannedContent::EmbeddedNul {
            nul_line,
            stripped: String::from_utf8_lossy(&without_nuls).into_owned(),
        };
    }
    if !bytes.contains(&0) {
        // Text in another encoding (one CP1252 byte is enough to fail
        // UTF-8): read it with the odd bytes replaced, never skip it.
        return ScannedContent::Text {
            text: decode_text_lossy(bytes).text,
            raw_utf8_fallback: None,
        };
    }
    ScannedContent::Binary
}

fn push_nul_content_finding(
    rel: &str,
    nul_line: usize,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    push_unique_finding(
        seen,
        findings,
        Finding {
            rule_code: "sec:nul_content".to_owned(),
            pattern_key: "nul_content".to_owned(),
            severity: SecSeverity::Block,
            path: rel.to_owned(),
            line: nul_line,
            title: "Embedded NUL byte in source or config file".to_owned(),
            detail:
                "file contains embedded NUL bytes (potential binary payload or scanner evasion)"
                    .to_owned(),
        },
    );
}

/// Checks one file of the tree walk; `false` when it was not read (ignored,
/// empty, binary, or too large, which is added to `too_large`).
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "internal tree walker helper with UTF-16/NUL decoding and full-mode code checks"
)]
fn scan_tree_file(
    rel: &str,
    abs: &Path,
    sub_prefix: Option<&str>,
    full_rules: bool,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    too_large: &mut Vec<String>,
) -> bool {
    let repo_rel = to_repo_rel(sub_prefix, rel);
    let is_gitmodules = !repo_rel.contains(['/', '\\']) && pathname::is_dot_gitmodules(&repo_rel);
    let suppressed = is_path_ignored(rel, &repo_rel, &config.security.ignore_paths)
        || is_path_ignored(rel, &repo_rel, &config.security.full_scan_ignore_paths);
    if full_rules {
        check_full_path_rules(rel, &repo_rel, suppressed, seen, findings);
    }
    if suppressed && !full_rules {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(abs) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    if meta.len() > MAX_SCAN_FILE_BYTES {
        if full_rules && is_gitmodules {
            if meta.len() <= gate::MAX_TEXT
                && let Ok(gm_bytes) = read_file_bounded(abs, gate::MAX_TEXT)
            {
                check_full_gitmodules_bytes(rel, &repo_rel, &gm_bytes, suppressed, seen, findings);
            } else {
                push_full_gate_finding(
                    "submodule_config",
                    rel,
                    1,
                    "Protected submodule configuration",
                    &format!(
                        "`.gitmodules` is {} bytes (above the {}-byte cap and could not be validated)",
                        meta.len(),
                        gate::MAX_TEXT
                    ),
                    suppressed,
                    seen,
                    findings,
                );
            }
        }
        if !suppressed && file_starts_as_text(abs) {
            too_large.push(rel.to_owned());
        }
        return false;
    }
    let Ok(bytes) = std::fs::read(abs) else {
        return false;
    };
    if full_rules && is_gitmodules {
        check_full_gitmodules_bytes(rel, &repo_rel, &bytes, suppressed, seen, findings);
    }
    let (content, raw_fallback) = match decode_scannable_bytes(rel, &bytes) {
        ScannedContent::Text {
            text,
            raw_utf8_fallback,
        } => (text, raw_utf8_fallback),
        ScannedContent::EmbeddedNul { nul_line, stripped } => {
            if !suppressed {
                push_nul_content_finding(rel, nul_line, seen, findings);
            }
            (stripped, None)
        }
        ScannedContent::Binary => return false,
    };

    if !suppressed {
        collect_extra_findings(rel, &content, config, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_extra_findings(rel, raw, config, seen, findings);
        }
    } else if full_rules {
        collect_non_suppressible_extra_findings(rel, &content, true, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_non_suppressible_extra_findings(rel, raw, true, seen, findings);
        }
    }

    if full_rules {
        check_full_conflict_markers(rel, &content, suppressed, seen, findings);
        if let Some(ref raw) = raw_fallback {
            check_full_conflict_markers(rel, raw, suppressed, seen, findings);
        }
        let is_test_or_ignored = suppressed || gitgo_sec::is_test_or_fixture_path(rel);
        scan_full_security_text(rel, &content, is_test_or_ignored, config, seen, findings);
        if let Some(ref raw) = raw_fallback {
            scan_full_security_text(rel, raw, is_test_or_ignored, config, seen, findings);
        }
    }
    true
}

fn scan_full_security_text(
    rel: &str,
    text: &str,
    is_test_or_ignored: bool,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let scan_text = if is_test_or_ignored {
        std::borrow::Cow::Borrowed(text)
    } else {
        gitgo_sec::strip_rust_cfg_test(rel, text)
    };
    let lines: Vec<&str> = scan_text.lines().collect();
    let code_hits = security_gate::scan_lines_with_policy(
        rel,
        lines.iter().enumerate().map(|(i, l)| (i + 1, *l, true)),
        &[],
        true,
        false,
    );
    push_full_security_hits(
        code_hits,
        &lines,
        is_test_or_ignored,
        config,
        seen,
        findings,
    );
    // Always enforce non-suppressible rules (such as BiDi Trojan Source) inside
    // stripped Rust `#[cfg(test)]` blocks as well.
    if matches!(scan_text, std::borrow::Cow::Owned(_)) {
        let raw_lines: Vec<&str> = text.lines().collect();
        let raw_hits = security_gate::scan_lines_with_policy(
            rel,
            raw_lines.iter().enumerate().map(|(i, l)| (i + 1, *l, true)),
            &[],
            true,
            false,
        );
        push_full_security_hits(raw_hits, &raw_lines, true, config, seen, findings);
    }
}

fn push_full_security_hits(
    code_hits: Vec<security_gate::SecurityHit>,
    lines: &[&str],
    only_non_suppressible: bool,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    for ch in code_hits {
        if only_non_suppressible && !is_non_suppressible_rule(&ch.rule_code) {
            continue;
        }
        if matches!(
            ch.rule_code.as_str(),
            "sec:shell_injection" | "sec:sql_injection"
        ) && gitgo_sec::const_eval::is_provably_constant_interpolation(
            &ch.path,
            lines,
            ch.line,
            &ch.rule_code,
            &ch.detail,
        ) {
            continue;
        }
        if !is_non_suppressible_rule(&ch.rule_code)
            && !config.security.allow_patterns.is_empty()
            && (matches_allow_pattern(&ch.detail, &config.security.allow_patterns)
                || lines
                    .get(ch.line.saturating_sub(1))
                    .is_some_and(|l| matches_allow_pattern(l, &config.security.allow_patterns)))
        {
            continue;
        }
        let sev = match ch.severity {
            GateSeverity::Block => SecSeverity::Block,
            GateSeverity::Warn => SecSeverity::Warn,
        };
        let (safe_detail, _) = gitgo_sec::secrets::redact_line(&ch.detail);
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: ch.rule_code,
                pattern_key: ch.pattern_key,
                severity: sev,
                path: ch.path,
                line: ch.line,
                title: ch.title,
                detail: safe_detail,
            },
        );
    }
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let f = std::fs::File::open(path)?;
    f.take(max_bytes + 1).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(std::io::Error::other("file exceeded size cap"));
    }
    Ok(buf)
}

/// Checks whether any parent directory between `root` and `root/rel` is a symlink.
fn has_symlink_ancestor(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    let parts: Vec<_> = rel.components().collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur.push(part);
        if std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

/// Lists modified, staged, and untracked non-ignored working-tree file paths
/// `(raw_bytes, repo_root_relative_lossy)` from `git status --porcelain=v1 -z --untracked-files=all`.
/// Runs through the read-only repository handle: `status` hashes changed
/// files through the repository's clean filters, which its pins switch off.
fn git_dirty_working_tree_paths(repo: &Repo) -> Result<Vec<(Vec<u8>, String)>, CliError> {
    let stdout = repo
        .ok_with(
            &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
            &gitgo_merge::git::Opts {
                env: vec![("GIT_OPTIONAL_LOCKS", "0".to_owned())],
                ..gitgo_merge::git::Opts::default()
            },
        )
        .map_err(|e| CliError::Git(format!("git status failed: {e}")))?;
    let mut paths: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    let mut it = stdout.split(|&b| b == 0);
    while let Some(rec) = it.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let index = rec[0];
        let worktree = rec[1];
        if matches!(index, b'R' | b'C') || matches!(worktree, b'R' | b'C') {
            let _orig = it.next();
        }
        if worktree == b'D' || (index == b'D' && worktree == b' ') {
            continue;
        }
        let raw_bytes = &rec[3..];
        if raw_bytes.is_empty() {
            continue;
        }
        let path = String::from_utf8_lossy(raw_bytes).replace('\\', "/");
        if index == b'?' && worktree == b'?' && policy::jj_dir(&path) {
            continue;
        }
        paths.insert(raw_bytes.to_vec(), path);
    }
    Ok(paths.into_iter().collect())
}

/// Runs `gitgo-sec` extra checks (line-accurate secrets, SQL migration safety,
/// infra config) on only the dirty/untracked working-tree files in scope.
#[allow(
    clippy::too_many_lines,
    reason = "handles scoped dirty files, non-UTF-8 Unix paths, and 512 KiB..4 MiB gate allowlist filtering"
)]
fn scan_working_tree_extra(
    repo: &Repo,
    git_root: &Path,
    sub_prefix: Option<&str>,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) -> Result<usize, CliError> {
    let dirty_paths = git_dirty_working_tree_paths(repo)?;
    let mut scanned = 0usize;
    let mut capped = false;
    let mut too_large = Vec::new();
    for (raw_full, full) in dirty_paths {
        let is_utf8 = std::str::from_utf8(&raw_full).is_ok();
        let Some(rel) =
            sub_prefix.map_or_else(|| Some(full.clone()), |prefix| within_scope(&full, prefix))
        else {
            continue;
        };
        if is_path_ignored(&rel, &full, &config.security.ignore_paths) {
            continue;
        }
        let Some(rel_os) = raw_bytes_to_rel_path(&raw_full) else {
            push_unique_finding(
                seen,
                findings,
                Finding {
                    rule_code: "not_scanned".to_owned(),
                    pattern_key: "not_scanned".to_owned(),
                    severity: SecSeverity::Block,
                    path: rel,
                    line: 1,
                    title: "Non-UTF-8 path could not be scanned".to_owned(),
                    detail: "working-tree non-UTF-8 path could not be accessed on this platform and was not checked".to_owned(),
                },
            );
            continue;
        };
        if has_symlink_ancestor(git_root, &rel_os) {
            continue;
        }
        let abs = git_root.join(&rel_os);
        let Ok(meta) = std::fs::symlink_metadata(&abs) else {
            if !is_utf8 {
                push_unique_finding(
                    seen,
                    findings,
                    Finding {
                        rule_code: "not_scanned".to_owned(),
                        pattern_key: "not_scanned".to_owned(),
                        severity: SecSeverity::Block,
                        path: rel,
                        line: 1,
                        title: "Non-UTF-8 path could not be scanned".to_owned(),
                        detail:
                            "working-tree non-UTF-8 path could not be accessed and was not checked"
                                .to_owned(),
                    },
                );
            }
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        if scanned >= MAX_SECURITY_FILES {
            capped = true;
            break;
        }
        if meta.len() > MAX_SCAN_FILE_BYTES {
            if file_starts_as_text(&abs) {
                too_large.push(rel.clone());
            }
            // If the merge gate already emitted a secret finding on a 512 KiB..4 MiB file,
            // still read up to `gate::MAX_TEXT` so `gitgo:ignore` / `allow_patterns` apply.
            if meta.len() <= gate::MAX_TEXT
                && has_gate_secret_for(&rel, findings)
                && let Ok(bytes) = read_file_bounded(&abs, gate::MAX_TEXT)
                && let ScannedContent::Text { text, .. }
                | ScannedContent::EmbeddedNul { stripped: text, .. } =
                    decode_scannable_bytes(&rel, &bytes)
            {
                drop_allowed_gate_secrets(&rel, &text, config, findings);
            }
            continue;
        }
        let Ok(bytes) = std::fs::read(&abs) else {
            continue;
        };
        let (content, raw_fallback) = match decode_scannable_bytes(&rel, &bytes) {
            ScannedContent::Text {
                text,
                raw_utf8_fallback,
            } => (text, raw_utf8_fallback),
            ScannedContent::EmbeddedNul { nul_line, stripped } => {
                push_nul_content_finding(&rel, nul_line, seen, findings);
                (stripped, None)
            }
            ScannedContent::Binary => continue,
        };
        scanned += 1;
        drop_allowed_gate_secrets(&rel, &content, config, findings);
        collect_extra_findings(&rel, &content, config, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_extra_findings(&rel, raw, config, seen, findings);
        }
    }
    push_coverage_findings(capped, &too_large, seen, findings);
    Ok(scanned)
}

/// How many leading bytes decide whether a skipped file is text.
const TEXT_SNIFF_BYTES: u64 = 8000;

/// Whether the file's first bytes look like UTF-8 or UTF-16 text.
fn file_starts_as_text(path: &Path) -> bool {
    let mut head = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(TEXT_SNIFF_BYTES).read_to_end(&mut head))
        .is_ok_and(|n| n > 0)
        && (!head.contains(&0) || detect_utf16(&head).is_some())
}

/// Tracked files under `root` (relative to it), from the index, preserving raw
/// bytes so non-UTF-8 Unix filenames are never silently dropped.
fn git_tracked_files(root: &Path) -> Result<Vec<(Vec<u8>, String)>, CliError> {
    let out = safe_git_command(root)
        .args(["ls-files", "-z", "--cached"])
        .output()
        .map_err(|e| CliError::Git(format!("could not run git ls-files: {e}")))?;
    if !out.status.success() {
        return Err(CliError::Git(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let lossy = String::from_utf8_lossy(p).replace('\\', "/");
            (p.to_vec(), lossy)
        })
        .collect())
}

/// Warnings for files the check did not read: past the file cap, or over
/// the size limit while looking like text.
fn push_coverage_findings(
    capped: bool,
    too_large: &[String],
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    if capped {
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: "check_capped".to_owned(),
                pattern_key: "check_capped".to_owned(),
                severity: SecSeverity::Warn,
                path: ".".to_owned(),
                line: 1,
                title: "Not every file was checked".to_owned(),
                detail: format!(
                    "the check stopped after {MAX_SECURITY_FILES} files; check a smaller path, or only changed files with --staged or --base"
                ),
            },
        );
    }
    if let [first, ..] = too_large {
        let shown: Vec<&str> = too_large
            .iter()
            .take(MAX_DROPPED_SAMPLES)
            .map(String::as_str)
            .collect();
        let mut detail = format!(
            "{} over {} KiB {} not checked: {}",
            plural(too_large.len(), "text file", "text files"),
            MAX_SCAN_FILE_BYTES / 1024,
            if too_large.len() == 1 { "was" } else { "were" },
            shown.join(", ")
        );
        let more = too_large.len().saturating_sub(shown.len());
        if more > 0 {
            let _ = write!(detail, ", and {more} more");
        }
        push_unique_finding(
            seen,
            findings,
            Finding {
                rule_code: "check_skipped_large".to_owned(),
                pattern_key: "check_skipped_large".to_owned(),
                severity: SecSeverity::Warn,
                path: if too_large.len() == 1 {
                    first.clone()
                } else {
                    ".".to_owned()
                },
                line: 1,
                title: "File too large to check".to_owned(),
                detail,
            },
        );
    }
}

fn collect_extra_findings(
    rel: &str,
    content: &str,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    let lines: Vec<&str> = if config.security.allow_patterns.is_empty() {
        Vec::new()
    } else {
        content.lines().collect()
    };
    for hit in gitgo_sec::scan_extra(rel, content) {
        let enabled = match hit.pattern_key.as_str() {
            "secret_content" => config.security.secrets,
            "sql_migration_safety" => config.security.sql_migrations,
            "infra_config" => config.security.infra_config,
            _ => true,
        };
        if !enabled {
            continue;
        }
        if !is_non_suppressible_finding(&hit.rule_code, &hit.detail)
            && !config.security.allow_patterns.is_empty()
            && (matches_allow_pattern(&hit.detail, &config.security.allow_patterns)
                || lines
                    .get(hit.line.saturating_sub(1))
                    .is_some_and(|l| matches_allow_pattern(l, &config.security.allow_patterns)))
        {
            continue;
        }
        push_unique_finding(seen, findings, hit);
    }
}

/// Emit non-suppressible extra findings (such as PEM private key headers) even
/// when a path is listed in `ignore_paths` or `--allowlist`.
fn collect_non_suppressible_extra_findings(
    rel: &str,
    content: &str,
    suppressed: bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) {
    for mut hit in gitgo_sec::secrets::scan_pem_private_keys(rel, content) {
        if suppressed {
            hit.detail.push_str(" (reported even under `ignore_paths`)");
        }
        push_unique_finding(seen, findings, hit);
    }
}

/// Apply CLI `--allowlist` entries on top of `config.security`.
///
/// Entries prefixed with `path:` go strictly to `security.ignore_paths`;
/// entries prefixed with `pattern:` go strictly to `security.allow_patterns`.
/// Unprefixed entries that look like file paths or globs (contain `/` or `\`,
/// start with `.` or `*.`, or match an existing path under `root`) go to
/// `ignore_paths`; all other entries go to `allow_patterns`.
fn apply_cli_allowlist(root: Option<&Path>, entries: &[String], config: &mut RepoConfig) {
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some(p) = entry.strip_prefix("path:").map(str::trim) {
            if !p.is_empty() && !config.security.ignore_paths.iter().any(|x| x == p) {
                config.security.ignore_paths.push(p.to_owned());
            }
            continue;
        }
        if let Some(p) = entry.strip_prefix("pattern:").map(str::trim) {
            if !p.is_empty() && !config.security.allow_patterns.iter().any(|x| x == p) {
                config.security.allow_patterns.push(p.to_owned());
            }
            continue;
        }
        let looks_like_path = entry.contains('/')
            || entry.contains('\\')
            || entry.starts_with('.')
            || entry.starts_with("*.")
            || root.is_some_and(|r| r.join(entry).exists());
        if looks_like_path {
            if !config.security.ignore_paths.iter().any(|x| x == entry) {
                config.security.ignore_paths.push(entry.to_owned());
            }
        } else if !config.security.allow_patterns.iter().any(|x| x == entry) {
            config.security.allow_patterns.push(entry.to_owned());
        }
    }
}

pub(crate) fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = safe_git_command(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if raw.is_empty() {
        return None;
    }
    let p = PathBuf::from(raw);
    p.canonicalize().ok().or(Some(p))
}

fn is_non_suppressible_rule(code: &str) -> bool {
    matches!(
        code,
        "sec:bidi_trojan"
            | "conflict_markers"
            | "secret_path"
            | "git_path"
            | "jj_path"
            | "gitmodules"
            | "symlink_escape"
            | "short_name"
            | "submodule_config"
            | "merge_attribute"
    )
}

fn is_non_suppressible_finding(code: &str, detail: &str) -> bool {
    is_non_suppressible_rule(code)
        || (matches!(code, "sec:secret_content" | "secret_content")
            && detail.to_ascii_lowercase().contains("private key"))
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "batched diff blob scan across staged or base..HEAD regular files"
)]
fn scan_git_diff_extra(
    root: &Path,
    git_root_opt: Option<&Path>,
    sub_scope: Option<&str>,
    opened_repo: Option<&Repo>,
    args: &CheckArgs,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
) -> Result<usize, CliError> {
    let owned_git_root;
    let git_root = if let Some(top) = git_root_opt {
        top
    } else {
        owned_git_root = git_toplevel(root).unwrap_or_else(|| root.to_path_buf());
        &owned_git_root
    };

    let mut diff_args: Vec<String> = if args.staged {
        vec![
            "--literal-pathspecs".into(),
            "diff".into(),
            "--cached".into(),
            "--raw".into(),
            "--no-renames".into(),
            "--no-ext-diff".into(),
            "--no-textconv".into(),
            "--diff-filter=ACMT".into(),
            "-z".into(),
        ]
    } else if let Some(ref base) = args.base {
        let range = resolve_base_range(git_root, base);
        vec![
            "--literal-pathspecs".into(),
            "diff".into(),
            "--raw".into(),
            "--no-renames".into(),
            "--no-ext-diff".into(),
            "--no-textconv".into(),
            "--diff-filter=ACMT".into(),
            "-z".into(),
            range,
        ]
    } else {
        return Ok(0);
    };
    if let Some(sub) = sub_scope {
        diff_args.push("--".into());
        diff_args.push(sub.to_owned());
    }
    let diff_refs: Vec<&str> = diff_args.iter().map(String::as_str).collect();
    let changed_entries = git_changed_regular_files(git_root, &diff_refs)?;

    let mut capped = false;
    let mut in_scope: Vec<(String, String, Option<Oid>, bool)> = Vec::new();
    for (full, new_oid, is_utf8) in changed_entries {
        // Reported relative to PATH, as the tree walk and the gate are.
        let Some(rel) =
            sub_scope.map_or_else(|| Some(full.clone()), |prefix| within_scope(&full, prefix))
        else {
            continue;
        };
        if is_path_ignored(&rel, &full, &config.security.ignore_paths) {
            continue;
        }
        if in_scope.len() >= MAX_SECURITY_FILES {
            capped = true;
            break;
        }
        in_scope.push((rel, full, new_oid, is_utf8));
    }

    let fallback_repo = if opened_repo.is_none() && in_scope.iter().any(|(_, _, o, _)| o.is_some())
    {
        Repo::open_read_only(git_root).ok()
    } else {
        None
    };
    let repo_ref = opened_repo.or(fallback_repo.as_ref());

    // Batch-size and batch-read all OIDs in at most two git calls instead of
    // spawning 3 sequential `git cat-file` processes per changed file.
    let mut size_map: HashMap<&Oid, (String, u64)> = HashMap::new();
    let mut body_map: HashMap<&Oid, Vec<u8>> = HashMap::new();
    if let Some(repo) = repo_ref {
        let mut unique_oids: Vec<&Oid> = Vec::new();
        let mut seen_oids: HashSet<&Oid> = HashSet::new();
        for (_, _, oid_opt, _) in &in_scope {
            if let Some(oid) = oid_opt
                && seen_oids.insert(oid)
            {
                unique_oids.push(oid);
            }
        }
        if !unique_oids.is_empty() {
            let sizes = repo
                .object_sizes(&unique_oids)
                .map_err(|e| CliError::Git(format!("could not size git objects: {e}")))?;
            let mut fetch_oids: Vec<&Oid> = Vec::new();
            for (oid, info) in unique_oids.into_iter().zip(sizes) {
                if let Some((kind, size)) = info {
                    if kind == "blob" && size > 0 && size <= MAX_SCAN_FILE_BYTES {
                        fetch_oids.push(oid);
                    }
                    size_map.insert(oid, (kind, size));
                }
            }
            if !fetch_oids.is_empty() {
                let bodies = repo
                    .blobs(&fetch_oids, MAX_SCAN_FILE_BYTES)
                    .map_err(|e| CliError::Git(format!("could not read git blobs: {e}")))?;
                for (oid, body) in fetch_oids.into_iter().zip(bodies) {
                    if let Some(bytes) = body {
                        body_map.insert(oid, bytes);
                    }
                }
            }
        }
    }

    let mut scanned = 0usize;
    let mut too_large = Vec::new();
    for (rel, full, oid_opt, is_utf8) in &in_scope {
        let owned_bytes;
        let bytes: &[u8] = if let Some(repo) = repo_ref
            && let Some(oid) = oid_opt
        {
            let Some((kind, size)) = size_map.get(oid) else {
                push_unique_finding(
                    seen,
                    findings,
                    Finding {
                        rule_code: "not_scanned".to_owned(),
                        pattern_key: "not_scanned".to_owned(),
                        severity: SecSeverity::Block,
                        path: rel.clone(),
                        line: 1,
                        title: "Changed blob missing from git object store".to_owned(),
                        detail: "changed file blob is missing from this clone (a partial or blobless clone?) and could not be checked".to_owned(),
                    },
                );
                continue;
            };
            if kind != "blob" || *size == 0 {
                continue;
            }
            if *size > MAX_SCAN_FILE_BYTES {
                if git_blob_starts_as_text(git_root, oid.as_str()) {
                    too_large.push(rel.clone());
                }
                if *size <= gate::MAX_TEXT
                    && has_gate_secret_for(rel, findings)
                    && let Ok(mut blobs) = repo.blobs(&[oid], gate::MAX_TEXT)
                    && let Some(Some(large_bytes)) = blobs.pop()
                    && let ScannedContent::Text { text, .. }
                    | ScannedContent::EmbeddedNul { stripped: text, .. } =
                        decode_scannable_bytes(rel, &large_bytes)
                {
                    drop_allowed_gate_secrets(rel, &text, config, findings);
                }
                continue;
            }
            let Some(b) = body_map.get(oid) else {
                push_unique_finding(
                    seen,
                    findings,
                    Finding {
                        rule_code: "not_scanned".to_owned(),
                        pattern_key: "not_scanned".to_owned(),
                        severity: SecSeverity::Block,
                        path: rel.clone(),
                        line: 1,
                        title: "Changed blob could not be read".to_owned(),
                        detail: "changed file blob could not be read from the git object store and was not checked".to_owned(),
                    },
                );
                continue;
            };
            b.as_slice()
        } else {
            if !*is_utf8 {
                push_unique_finding(
                    seen,
                    findings,
                    Finding {
                        rule_code: "not_scanned".to_owned(),
                        pattern_key: "not_scanned".to_owned(),
                        severity: SecSeverity::Block,
                        path: rel.clone(),
                        line: 1,
                        title: "Non-UTF-8 path could not be scanned".to_owned(),
                        detail: "changed non-UTF-8 path could not be addressed by refspec and was not checked".to_owned(),
                    },
                );
                continue;
            }
            let spec = if args.staged {
                format!(":0:{full}")
            } else {
                format!("HEAD:{full}")
            };
            match git_read_blob_bounded(git_root, &spec)? {
                Blob::Empty => continue,
                Blob::Missing => {
                    if oid_opt.is_some() {
                        push_unique_finding(
                            seen,
                            findings,
                            Finding {
                                rule_code: "not_scanned".to_owned(),
                                pattern_key: "not_scanned".to_owned(),
                                severity: SecSeverity::Block,
                                path: rel.clone(),
                                line: 1,
                                title: "Changed blob missing from git object store".to_owned(),
                                detail: "changed file blob is missing from this clone (a partial or blobless clone?) and could not be checked".to_owned(),
                            },
                        );
                    }
                    continue;
                }
                Blob::TooLarge => {
                    if git_blob_starts_as_text(git_root, &spec) {
                        too_large.push(rel.clone());
                    }
                    if has_gate_secret_for(rel, findings)
                        && let Ok(Blob::Bytes(large_bytes)) =
                            git_read_blob_limit(git_root, &spec, gate::MAX_TEXT)
                        && let ScannedContent::Text { text, .. }
                        | ScannedContent::EmbeddedNul { stripped: text, .. } =
                            decode_scannable_bytes(rel, &large_bytes)
                    {
                        drop_allowed_gate_secrets(rel, &text, config, findings);
                    }
                    continue;
                }
                Blob::Bytes(b) => {
                    owned_bytes = b;
                    owned_bytes.as_slice()
                }
            }
        };
        let (content, raw_fallback) = match decode_scannable_bytes(rel, bytes) {
            ScannedContent::Text {
                text,
                raw_utf8_fallback,
            } => (text, raw_utf8_fallback),
            ScannedContent::EmbeddedNul { nul_line, stripped } => {
                push_nul_content_finding(rel, nul_line, seen, findings);
                (stripped, None)
            }
            ScannedContent::Binary => continue,
        };
        scanned += 1;
        drop_allowed_gate_secrets(rel, &content, config, findings);
        collect_extra_findings(rel, &content, config, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_extra_findings(rel, raw, config, seen, findings);
        }
    }
    push_coverage_findings(capped, &too_large, seen, findings);
    Ok(scanned)
}

fn resolve_base_range(root: &Path, base: &str) -> String {
    let from = merge_base(root, base).unwrap_or_else(|| base.to_owned());
    format!("{from}..HEAD")
}

/// Parse `git diff --raw --no-renames -z` output, returning `(path, new_oid, is_utf8)`
/// for regular files (`100644` / `100755`) and skipping symlinks (`120000`)
/// and submodules (`160000`). Preserves non-UTF-8 paths (lossy display name + `is_utf8=false`)
/// so OID-based reads still scan them and refspec fallbacks report `not_scanned`.
fn git_changed_regular_files(
    root: &Path,
    args: &[&str],
) -> Result<Vec<(String, Option<Oid>, bool)>, CliError> {
    let out = safe_git_command(root)
        .args(args)
        .output()
        .map_err(|e| CliError::Git(format!("could not run git diff: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Git(if err.is_empty() {
            format!("git diff exited with {}", out.status)
        } else {
            err
        }));
    }
    let mut files = Vec::new();
    let mut fields = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(meta) = fields.next() {
        let Some(path_bytes) = fields.next() else {
            break;
        };
        // Format: `:<old_mode> <new_mode> <old_oid> <new_oid> <status>`
        let Ok(meta_str) = std::str::from_utf8(meta) else {
            continue;
        };
        let mut parts = meta_str.trim_start_matches(':').split_whitespace();
        let _old_mode = parts.next();
        let new_mode = parts.next().unwrap_or("");
        let _old_oid = parts.next();
        let new_oid_str = parts.next().unwrap_or("");
        if !new_mode.starts_with("100") {
            continue;
        }
        let new_oid = Oid::parse(new_oid_str)
            .ok()
            .filter(|o| !o.as_str().bytes().all(|b| b == b'0'));
        let is_utf8 = std::str::from_utf8(path_bytes).is_ok();
        let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
        files.push((path, new_oid, is_utf8));
    }
    Ok(files)
}

/// A git blob read for checking.
enum Blob {
    /// Zero-byte blob (nothing to scan).
    Empty,
    /// Not a blob there or unreadable/missing from object store.
    Missing,
    /// Over the byte limit; not read.
    TooLarge,
    Bytes(Vec<u8>),
}

fn git_read_blob_bounded(root: &Path, spec: &str) -> Result<Blob, CliError> {
    git_read_blob_limit(root, spec, MAX_SCAN_FILE_BYTES)
}

fn git_read_blob_limit(root: &Path, spec: &str, max_bytes: u64) -> Result<Blob, CliError> {
    // Check type and byte size first so large binaries or symlinks are skipped without reading them.
    let meta = safe_git_command(root)
        .args(["cat-file", "-t", spec])
        .output()
        .map_err(|e| CliError::Git(format!("could not inspect git object: {e}")))?;
    if !meta.status.success() || String::from_utf8_lossy(&meta.stdout).trim() != "blob" {
        return Ok(Blob::Missing);
    }
    let sz = safe_git_command(root)
        .args(["cat-file", "-s", spec])
        .output()
        .map_err(|e| CliError::Git(format!("could not size git object: {e}")))?;
    if !sz.status.success() {
        return Ok(Blob::Missing);
    }
    let size: u64 = String::from_utf8_lossy(&sz.stdout)
        .trim()
        .parse()
        .unwrap_or(u64::MAX);
    if size == 0 {
        return Ok(Blob::Empty);
    }
    if size > max_bytes {
        return Ok(Blob::TooLarge);
    }
    let out = safe_git_command(root)
        .args(["cat-file", "blob", spec])
        .output()
        .map_err(|e| CliError::Git(format!("could not read git blob: {e}")))?;
    if !out.status.success() {
        return Ok(Blob::Missing);
    }
    Ok(Blob::Bytes(out.stdout))
}

/// Whether a blob's first bytes look like UTF-8 or UTF-16 text, read without the rest.
fn git_blob_starts_as_text(root: &Path, spec: &str) -> bool {
    let Ok(mut child) = safe_git_command(root)
        .args(["cat-file", "blob", spec])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let mut head = Vec::new();
    let read = child
        .stdout
        .take()
        .map(|out| out.take(TEXT_SNIFF_BYTES).read_to_end(&mut head));
    let _ = child.kill();
    let _ = child.wait();
    read.is_some_and(|r| r.is_ok_and(|n| n > 0))
        && (!head.contains(&0) || detect_utf16(&head).is_some())
}

fn parse_line_hint(detail: &str) -> Option<usize> {
    let idx = detail.find("line ")?;
    let rest = &detail[idx + 5..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<usize>().ok().filter(|&n| n > 0)
}

/// Bounded glob matcher supporting `*` (any chars except `/`), `**` (any chars
/// including `/`), and `?` (single char except `/`).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (m, n) = (p.len(), t.len());
    if m > 256 || n > 1024 {
        return false;
    }
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;
    for i in 1..=m {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        } else if p[i - 1] == '/' && i >= 3 && p[i - 2] == '*' && p[i - 3] == '*' {
            dp[i][0] = dp[i - 3][0];
        }
    }
    for i in 1..=m {
        let is_double_star = p[i - 1] == '*' && i >= 2 && p[i - 2] == '*';
        for j in 1..=n {
            if is_double_star {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || (t[j - 1] != '/' && dp[i][j - 1]);
            } else if p[i - 1] == '?' {
                dp[i][j] = t[j - 1] != '/' && dp[i - 1][j - 1];
            } else if p[i - 1] == '/' && i >= 3 && p[i - 2] == '*' && p[i - 3] == '*' {
                dp[i][j] = dp[i - 3][j] || (t[j - 1] == '/' && dp[i - 1][j - 1]);
            } else {
                dp[i][j] = p[i - 1] == t[j - 1] && dp[i - 1][j - 1];
            }
        }
    }
    dp[m][n]
}

pub(crate) fn is_ignored_path(rel: &str, patterns: &[String]) -> bool {
    let norm = rel.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    patterns.iter().any(|p| {
        let clean = p.replace('\\', "/");
        let clean = clean.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty() {
            return false;
        }
        if clean.contains('*') || clean.contains('?') {
            glob_match(clean, &norm) || (!clean.contains('/') && glob_match(clean, base))
        } else {
            norm == clean || norm.starts_with(&format!("{clean}/"))
        }
    })
}

/// Match a known non-secret allowlist pattern (literal substring or simple
/// `.*` / `*` wildcard pattern, e.g. `env\\(.*\\)` or `demo_token`).
fn matches_allow_pattern(haystack: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|raw| {
        let pat = raw.trim();
        if pat.is_empty() {
            return false;
        }
        if haystack.contains(pat) {
            return true;
        }
        // Normalize simple regex escapes (`\(`, `\)`, `\.`) and split on `.*` or `*`.
        let normalized = pat
            .replace("\\(", "(")
            .replace("\\)", ")")
            .replace("\\.", ".")
            .replace("\\[", "[")
            .replace("\\]", "]")
            .replace(".*", "*");
        if !normalized.contains('*') {
            return haystack.contains(&normalized);
        }
        let mut cursor = haystack;
        for part in normalized.split('*').filter(|s| !s.is_empty()) {
            let Some(pos) = cursor.find(part) else {
                return false;
            };
            cursor = &cursor[pos + part.len()..];
        }
        true
    })
}

fn dep_fail_threshold(setting: &str) -> u8 {
    match setting.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "medium" | "moderate" => 2,
        "low" => 1,
        "warn" | "never" => u8::MAX,
        // "high" and unrecognized values default to high severity.
        _ => 3,
    }
}

/// The known severity of an advisory, 0 when unknown. For sorting and for
/// keeping the most severe reading; [`advisory_gate_rank`] decides blocking.
fn advisory_severity_rank(severity: Option<&str>) -> u8 {
    match severity.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => 4,
        Some("high") => 3,
        Some("medium" | "moderate") => 2,
        Some("low") => 1,
        _ => 0,
    }
}

/// An OSV malicious-package record (`MAL-…`), under its own id or an alias.
fn is_malicious_advisory(adv: &DepAdvisory) -> bool {
    std::iter::once(&adv.id)
        .chain(&adv.aliases)
        .any(|id| id.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("MAL-")))
}

/// The rank compared with `fail_on_severity`. An unknown severity (a
/// failed detail lookup, one past the lookup cap, a record without one)
/// counts as high, so it blocks at the default threshold; a malicious
/// package always blocks.
fn advisory_gate_rank(adv: &DepAdvisory) -> u8 {
    if is_malicious_advisory(adv) {
        return u8::MAX;
    }
    match advisory_severity_rank(adv.severity.as_deref()) {
        0 => 3,
        known => known,
    }
}

struct HydratedVuln {
    summary: Option<String>,
    aliases: Vec<String>,
    severity: Option<String>,
    affected_fixes: Vec<(String, String, Vec<String>)>,
}

struct OsvQueryResult {
    advisories: Vec<DepAdvisory>,
    unhydrated: usize,
    hydration_truncated: usize,
}

fn is_safe_osv_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn extract_osv_summary(v: &Value) -> Option<String> {
    if let Some(raw) = v.get("summary").and_then(Value::as_str) {
        let cleaned = sanitize_output_text(raw);
        let trimmed = cleaned.trim();
        if !trimmed.is_empty() {
            return Some(truncate_chars(trimmed, 140));
        }
    }
    if let Some(raw) = v.get("details").and_then(Value::as_str) {
        let cleaned = sanitize_output_text(raw);
        let collapsed: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
        let trimmed = collapsed.trim();
        if !trimmed.is_empty() {
            let first_sentence = trimmed.find(". ").map_or(trimmed, |idx| &trimmed[..=idx]);
            return Some(truncate_chars(first_sentence.trim(), 140));
        }
    }
    None
}

fn extract_osv_affected_fixes(v: &Value) -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    let Some(affected) = v.get("affected").and_then(Value::as_array) else {
        return out;
    };
    for entry in affected {
        let eco = entry
            .get("package")
            .and_then(|p| p.get("ecosystem"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let pkg = entry
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut fixes = Vec::new();
        if let Some(ranges) = entry.get("ranges").and_then(Value::as_array) {
            for range in ranges {
                if let Some(events) = range.get("events").and_then(Value::as_array) {
                    for ev in events {
                        if let Some(fixed) = ev.get("fixed").and_then(Value::as_str) {
                            let clean = sanitize_output_text(fixed).trim().to_owned();
                            if !clean.is_empty() && !fixes.contains(&clean) {
                                fixes.push(clean);
                            }
                        }
                    }
                }
            }
        }
        if !fixes.is_empty() {
            out.push((eco, pkg, fixes));
        }
    }
    out
}

fn parse_version_tuple(v: &str) -> Vec<u64> {
    let core = v
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    core.split('.')
        .filter_map(|part| part.parse::<u64>().ok())
        .collect()
}

fn pick_fixed_version(
    affected_fixes: &[(String, String, Vec<String>)],
    ecosystem: &str,
    package: &str,
    installed: &str,
) -> Option<String> {
    let eco_l = ecosystem.to_ascii_lowercase();
    let pkg_l = package.to_ascii_lowercase();
    let mut candidates: Vec<&str> = Vec::new();
    for (eco, pkg, fixes) in affected_fixes {
        let pkg_matches = pkg.is_empty() || *pkg == pkg_l;
        let eco_matches = eco.is_empty() || *eco == eco_l;
        if pkg_matches && eco_matches {
            for f in fixes {
                candidates.push(f.as_str());
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let inst_key = parse_version_tuple(installed);
    let inst_major = inst_key.first().copied();
    // Prefer the lowest fixed version >= installed within the same major version,
    // then the lowest fixed version >= installed overall, else highest fixed version.
    let mut above_same_major: Vec<(Vec<u64>, &str)> = Vec::new();
    let mut above_any: Vec<(Vec<u64>, &str)> = Vec::new();
    let mut all_parsed: Vec<(Vec<u64>, &str)> = Vec::new();
    for &c in &candidates {
        let key = parse_version_tuple(c);
        if !inst_key.is_empty() && !key.is_empty() && key >= inst_key {
            if inst_major.is_some() && key.first().copied() == inst_major {
                above_same_major.push((key.clone(), c));
            }
            above_any.push((key.clone(), c));
        }
        all_parsed.push((key, c));
    }
    if let Some((_, best)) = above_same_major.iter().min_by(|a, b| a.0.cmp(&b.0)) {
        return Some((*best).to_owned());
    }
    if let Some((_, best)) = above_any.iter().min_by(|a, b| a.0.cmp(&b.0)) {
        return Some((*best).to_owned());
    }
    all_parsed
        .iter()
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, best)| (*best).to_owned())
}

fn osv_cache_dir() -> Option<PathBuf> {
    gitgo_cache_dir("osv")
}

fn load_cached_osv_json(id: &str) -> Option<Value> {
    if !is_safe_osv_id(id) {
        return None;
    }
    let path = osv_cache_dir()?.join(format!("{id}.json"));
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return None;
    }
    let modified = meta.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    if age > OSV_CACHE_TTL {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn store_cached_osv_json(id: &str, val: &Value) {
    if !is_safe_osv_id(id) {
        return;
    }
    let Some(dir) = osv_cache_dir() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let Ok(bytes) = serde_json::to_vec(val) else {
        return;
    };
    let tmp = dir.join(format!(".{id}.{}.tmp", std::process::id()));
    let dst = dir.join(format!("{id}.json"));
    if std::fs::write(&tmp, &bytes).is_ok() {
        let _ = std::fs::rename(&tmp, &dst);
    }
}

fn parse_hydrated_vuln(val: &Value) -> HydratedVuln {
    let summary = extract_osv_summary(val);
    let aliases = val
        .get("aliases")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let severity = extract_osv_severity(val);
    let affected_fixes = extract_osv_affected_fixes(val);
    HydratedVuln {
        summary,
        aliases,
        severity,
        affected_fixes,
    }
}

fn extract_osv_severity(v: &Value) -> Option<String> {
    if let Some(s) = v
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_ascii_lowercase());
    }
    if let Some(arr) = v.get("severity").and_then(Value::as_array) {
        for entry in arr {
            // OSV gives a CVSS vector (`CVSS:3.1/AV:N/...`), some sources a
            // bare number.
            if let Some(score) = entry.get("score").and_then(Value::as_str)
                && let Some(num) = score
                    .parse::<f64>()
                    .ok()
                    .or_else(|| cvss3_base_score(score))
            {
                return Some(
                    if num >= 9.0 {
                        "critical"
                    } else if num >= 7.0 {
                        "high"
                    } else if num >= 4.0 {
                        "medium"
                    } else {
                        "low"
                    }
                    .to_owned(),
                );
            }
        }
    }
    None
}

/// The base score of a CVSS 3.0 or 3.1 vector (FIRST's specification),
/// `None` for any other version or an incomplete vector.
fn cvss3_base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.trim().split('/');
    if !matches!(parts.next(), Some("CVSS:3.0" | "CVSS:3.1")) {
        return None;
    }
    let mut metric = BTreeMap::new();
    for part in parts {
        let (k, v) = part.split_once(':')?;
        metric.insert(k, v);
    }
    let changed = match *metric.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *metric.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *metric.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*metric.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *metric.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| match *metric.get(k)? {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02_f64).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if changed {
        1.08 * (impact + exploitability)
    } else {
        impact + exploitability
    };
    // CVSS 3.1 Roundup: the smallest one-decimal number at or above `raw`,
    // free of floating-point noise.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "a score is between 0 and 10"
    )]
    let rounded = {
        let int = (raw.min(10.0) * 100_000.0).round() as i64;
        if int % 10_000 == 0 {
            int as f64 / 100_000.0
        } else {
            ((int / 10_000) + 1) as f64 / 10.0
        }
    };
    Some(rounded)
}

/// One advisory per vulnerability for each package and lockfile: OSV lists
/// the same one under each database's id (`RUSTSEC-…` and `GHSA-…`), each
/// naming the other in its aliases. The most severe reading is kept.
fn merge_alias_advisories(advisories: &mut Vec<DepAdvisory>) {
    let mut kept: Vec<DepAdvisory> = Vec::with_capacity(advisories.len());
    for adv in advisories.drain(..) {
        let same = kept.iter().position(|k| {
            k.package == adv.package
                && k.version == adv.version
                && k.path == adv.path
                && (k
                    .aliases
                    .iter()
                    .any(|a| a == &adv.id || adv.aliases.contains(a))
                    || adv.aliases.contains(&k.id))
        });
        match same {
            Some(i) => {
                let k = &mut kept[i];
                if advisory_severity_rank(adv.severity.as_deref())
                    > advisory_severity_rank(k.severity.as_deref())
                {
                    k.severity.clone_from(&adv.severity);
                }
                if k.summary.is_none() {
                    k.summary.clone_from(&adv.summary);
                }
                if k.fixed_in.is_none() {
                    k.fixed_in.clone_from(&adv.fixed_in);
                }
                k.direct |= adv.direct;
                if k.direct && !adv.dev {
                    k.dev = false;
                }
                if !k.aliases.contains(&adv.id) {
                    k.aliases.push(adv.id);
                }
            }
            None => kept.push(adv),
        }
    }
    *advisories = kept;
}

fn hydrate_osv_vuln(id: &str) -> Option<HydratedVuln> {
    if !is_safe_osv_id(id) {
        return None;
    }
    if let Some(cached) = load_cached_osv_json(id) {
        return Some(parse_hydrated_vuln(&cached));
    }
    let url = format!("{OSV_VULN_URL_PREFIX}{id}");
    let val = get_json_curl(&url).ok()?;
    store_cached_osv_json(id, &val);
    Some(parse_hydrated_vuln(&val))
}

fn push_osv_vulns(
    pkg: &Package,
    vulns: &[Value],
    ignored: &HashSet<String>,
    seen: &mut HashSet<(String, String, String, String)>,
    advisories: &mut Vec<DepAdvisory>,
) {
    for v in vulns {
        let Some(id) = v.get("id").and_then(Value::as_str) else {
            continue;
        };
        if ignored.contains(&id.to_ascii_uppercase()) {
            continue;
        }
        let path_str = pkg.path.as_str().to_owned();
        if !seen.insert((
            id.to_owned(),
            pkg.name.clone(),
            pkg.version.clone(),
            path_str.clone(),
        )) {
            continue;
        }
        let affected_fixes = extract_osv_affected_fixes(v);
        let fixed_in = pick_fixed_version(
            &affected_fixes,
            pkg.ecosystem.as_str(),
            &pkg.name,
            &pkg.version,
        );
        advisories.push(DepAdvisory {
            id: id.to_owned(),
            ecosystem: pkg.ecosystem.as_str().to_owned(),
            package: pkg.name.clone(),
            version: pkg.version.clone(),
            path: path_str,
            severity: extract_osv_severity(v),
            aliases: Vec::new(),
            summary: extract_osv_summary(v),
            fixed_in,
            direct: false,
            dev: false,
            delta_status: None,
        });
    }
}

/// Looks every package up at OSV. Any batch or page that fails or answers
/// short is an error: a partial lookup is not a check.
#[allow(
    clippy::too_many_lines,
    reason = "batched OSV lookup with pagination, concurrent cached hydration, and alias ignore matching"
)]
fn query_osv(packages: &[Package], ignore_ids: &[String]) -> Result<OsvQueryResult, String> {
    let ignored: HashSet<String> = ignore_ids
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .collect();
    let mut advisories: Vec<DepAdvisory> = Vec::new();
    let mut seen: HashSet<(String, String, String, String)> = HashSet::new();

    for (chunk_idx, chunk) in packages.chunks(OSV_BATCH_SIZE).enumerate() {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|p| {
                json!({
                    "package": { "name": p.name, "ecosystem": p.ecosystem.as_str() },
                    "version": p.version,
                })
            })
            .collect();
        let body = json!({ "queries": queries }).to_string();
        let response = post_json_curl(OSV_QUERYBATCH_URL, &body)
            .map_err(|e| format!("batch {} failed: {e}", chunk_idx + 1))?;
        let Some(results) = response.get("results").and_then(Value::as_array) else {
            return Err(format!(
                "batch {} answered without `results`",
                chunk_idx + 1
            ));
        };
        if results.len() != chunk.len() {
            return Err(format!(
                "batch {} answered {} of {} packages",
                chunk_idx + 1,
                results.len(),
                chunk.len()
            ));
        }
        let mut paginated: Vec<(&Package, String)> = Vec::new();
        for (pkg, res) in chunk.iter().zip(results.iter()) {
            if let Some(vulns) = res.get("vulns").and_then(Value::as_array) {
                push_osv_vulns(pkg, vulns, &ignored, &mut seen, &mut advisories);
            }
            if let Some(tok) = res
                .get("next_page_token")
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                paginated.push((pkg, tok.to_owned()));
            }
        }
        // Follow OSV pagination tokens when a package has many advisories.
        let mut page = 1usize;
        while !paginated.is_empty() && page < MAX_OSV_PAGES {
            page += 1;
            let page_queries: Vec<Value> = paginated
                .iter()
                .map(|(p, tok)| {
                    json!({
                        "package": { "name": p.name, "ecosystem": p.ecosystem.as_str() },
                        "version": p.version,
                        "page_token": tok,
                    })
                })
                .collect();
            let page_body = json!({ "queries": page_queries }).to_string();
            let page_resp = post_json_curl(OSV_QUERYBATCH_URL, &page_body)
                .map_err(|e| format!("a follow-up page failed: {e}"))?;
            let Some(page_results) = page_resp.get("results").and_then(Value::as_array) else {
                return Err("a follow-up page answered without `results`".to_owned());
            };
            let mut next_round = Vec::new();
            for ((pkg, _), res) in paginated.iter().zip(page_results.iter()) {
                if let Some(vulns) = res.get("vulns").and_then(Value::as_array) {
                    push_osv_vulns(pkg, vulns, &ignored, &mut seen, &mut advisories);
                }
                if let Some(tok) = res
                    .get("next_page_token")
                    .and_then(Value::as_str)
                    .filter(|t| !t.is_empty())
                {
                    next_round.push((*pkg, tok.to_owned()));
                }
            }
            paginated = next_round;
        }
    }

    // Hydrate unique advisory IDs concurrently (with disk cache) up to
    // `MAX_OSV_HYDRATE` so `summary`, `aliases`, `severity`, and `fixed_in`
    // are available for alias-aware ignores, severity gating, and fix advice.
    let mut unique_ids: Vec<String> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    for adv in &advisories {
        if seen_ids.insert(adv.id.clone()) {
            unique_ids.push(adv.id.clone());
        }
    }
    let hydration_truncated = unique_ids.len().saturating_sub(MAX_OSV_HYDRATE);
    let to_hydrate = &unique_ids[..unique_ids.len().min(MAX_OSV_HYDRATE)];
    let hydrated_map: std::sync::Mutex<BTreeMap<String, Option<HydratedVuln>>> =
        std::sync::Mutex::new(BTreeMap::new());
    let next_idx = AtomicUsize::new(0);
    if !to_hydrate.is_empty() {
        let worker_count = to_hydrate.len().min(OSV_HYDRATE_WORKERS);
        std::thread::scope(|s| {
            for _ in 0..worker_count {
                let idx_ref = &next_idx;
                let map_ref = &hydrated_map;
                s.spawn(move || {
                    loop {
                        let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(id) = to_hydrate.get(i) else {
                            break;
                        };
                        let info = hydrate_osv_vuln(id);
                        if let Ok(mut guard) = map_ref.lock() {
                            guard.insert(id.clone(), info);
                        }
                    }
                });
            }
        });
    }
    let hydrated = hydrated_map.into_inner().unwrap_or_default();
    let mut unhydrated = hydration_truncated;
    for info in hydrated.values() {
        if info.is_none() {
            unhydrated += 1;
        }
    }
    for adv in &mut advisories {
        if let Some(Some(info)) = hydrated.get(&adv.id) {
            if adv.summary.is_none() {
                adv.summary.clone_from(&info.summary);
            }
            if adv.severity.is_none() {
                adv.severity.clone_from(&info.severity);
            }
            if adv.fixed_in.is_none() {
                adv.fixed_in = pick_fixed_version(
                    &info.affected_fixes,
                    &adv.ecosystem,
                    &adv.package,
                    &adv.version,
                );
            }
            adv.aliases.clone_from(&info.aliases);
        }
    }
    advisories.retain(|adv| {
        !ignored.contains(&adv.id.to_ascii_uppercase())
            && !adv
                .aliases
                .iter()
                .any(|a| ignored.contains(&a.to_ascii_uppercase()))
    });
    merge_alias_advisories(&mut advisories);

    Ok(OsvQueryResult {
        advisories,
        unhydrated,
        hydration_truncated,
    })
}

fn build_direct_dep_map(manifests: &[ManifestSummary]) -> HashMap<(String, String), bool> {
    let mut map: HashMap<(String, String), bool> = HashMap::new();
    for m in manifests.iter().filter(|m| !m.lockfile) {
        let eco = m.ecosystem.as_str().to_ascii_lowercase();
        for dep in &m.dependencies {
            if !dep.direct {
                continue;
            }
            let key = (eco.clone(), dep.name.to_ascii_lowercase());
            map.entry(key)
                .and_modify(|is_dev| {
                    if !dep.dev {
                        *is_dev = false;
                    }
                })
                .or_insert(dep.dev);
        }
    }
    map
}

fn annotate_direct_deps(
    advisories: &mut [DepAdvisory],
    direct_map: &HashMap<(String, String), bool>,
) {
    for adv in advisories {
        let key = (
            adv.ecosystem.to_ascii_lowercase(),
            adv.package.to_ascii_lowercase(),
        );
        if let Some(&is_dev) = direct_map.get(&key) {
            adv.direct = true;
            adv.dev = is_dev;
        }
    }
}

fn push_advisory_findings(
    advisories: &[DepAdvisory],
    fail_threshold: u8,
    findings: &mut Vec<Finding>,
) {
    for adv in advisories {
        let sev = if advisory_gate_rank(adv) >= fail_threshold {
            SecSeverity::Block
        } else {
            SecSeverity::Warn
        };
        let mut detail = adv.summary.clone().unwrap_or_else(|| {
            format!(
                "Advisory {} affects {}@{}",
                adv.id, adv.package, adv.version
            )
        });
        if let Some(ref fixed) = adv.fixed_in {
            let _ = write!(detail, " (fixed in {fixed})");
        }
        if is_malicious_advisory(adv) {
            detail.push_str(" (malicious package)");
        } else if advisory_severity_rank(adv.severity.as_deref()) == 0 {
            detail.push_str(" (severity unknown, counted as high)");
        }
        findings.push(Finding {
            rule_code: format!("dep:{}", adv.id),
            pattern_key: format!("vuln:{}", adv.package),
            severity: sev,
            path: adv.path.clone(),
            line: 1,
            title: format!("Vulnerable dependency {}@{}", adv.package, adv.version),
            detail,
        });
    }
}

fn filter_packages_by_ecosystem(packages: &[Package], ecosystems: &[String]) -> Vec<Package> {
    if ecosystems.is_empty() {
        return packages.to_vec();
    }
    packages
        .iter()
        .filter(|p| {
            ecosystems
                .iter()
                .any(|e| e.eq_ignore_ascii_case(p.ecosystem.as_str()))
        })
        .cloned()
        .collect()
}

fn note_osv_hydration_gaps(res: &OsvQueryResult, notes: &mut Vec<String>) {
    if res.hydration_truncated > 0 {
        notes.push(format!(
            "OSV detail lookup capped at {MAX_OSV_HYDRATE} advisories ({} not read; their severity is unknown and counts as high)",
            res.hydration_truncated
        ));
    }
    let failed = res.unhydrated.saturating_sub(res.hydration_truncated);
    if failed > 0 {
        notes.push(format!(
            "{} failed; their severity is unknown and counts as high",
            plural(
                failed,
                "OSV advisory detail lookup",
                "OSV advisory detail lookups"
            )
        ));
    }
}

fn evaluate_deps_full(
    inv: &RepoInventory,
    args: &CheckArgs,
    config: &RepoConfig,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) -> Result<DepsSummary, CliError> {
    let filtered_packages = filter_packages_by_ecosystem(&inv.packages, &config.deps.ecosystems);
    let mut advisories = Vec::new();
    if !args.offline && !filtered_packages.is_empty() {
        // A lookup that did not finish is an error, never a pass.
        let res = query_osv(&filtered_packages, &config.deps.ignore_advisories).map_err(|e| {
            CliError::Git(format!(
                "the dependency advisory lookup at api.osv.dev failed, so dependencies were not checked: {e}. Run with --offline to check without it"
            ))
        })?;
        note_osv_hydration_gaps(&res, notes);
        advisories = res.advisories;
    }
    let direct_map = build_direct_dep_map(&inv.manifests);
    annotate_direct_deps(&mut advisories, &direct_map);
    let fail_threshold = dep_fail_threshold(&config.deps.fail_on_severity);
    push_advisory_findings(&advisories, fail_threshold, findings);

    for um in &inv.unread_manifests {
        notes.push(format!("Unread manifest/lockfile not yet parsed: {um}"));
    }
    for err in &inv.errors {
        notes.push(format!("Inventory parse warning: {err}"));
    }
    let manifest_summaries = inv
        .manifests
        .iter()
        .map(|m| ManifestCount {
            path: m.path.clone(),
            ecosystem: m.ecosystem.as_str().to_owned(),
            lockfile: m.lockfile,
            dependencies: m.dependencies.len(),
        })
        .collect();
    Ok(DepsSummary {
        manifests: inv.manifests.len(),
        manifest_summaries,
        packages: filtered_packages.len(),
        truncated: inv.packages_truncated,
        unread_manifests: inv.unread_manifests.clone(),
        errors: inv.errors.clone(),
        advisories,
        delta: None,
    })
}

fn git_raw_changed_paths(top: &Path, args: &[&str]) -> Result<Vec<(String, char)>, CliError> {
    let out = safe_git_command(top)
        .args(args)
        .output()
        .map_err(|e| CliError::Git(format!("could not run git diff: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(CliError::Git(if err.is_empty() {
            format!("git diff exited with {}", out.status)
        } else {
            err
        }));
    }
    let mut res = Vec::new();
    let mut fields = out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty());
    while let Some(meta) = fields.next() {
        let Some(path_bytes) = fields.next() else {
            break;
        };
        let Ok(meta_str) = std::str::from_utf8(meta) else {
            continue;
        };
        let status = meta_str
            .split_whitespace()
            .next_back()
            .and_then(|s| s.chars().next())
            .unwrap_or('M');
        let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
        if !path.is_empty() {
            res.push((path, status));
        }
    }
    Ok(res)
}

fn git_staged_changed_paths(top: &Path) -> Result<Vec<(String, char)>, CliError> {
    git_raw_changed_paths(
        top,
        &[
            "--literal-pathspecs",
            "diff",
            "--cached",
            "--raw",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
        ],
    )
}

fn git_range_changed_paths(top: &Path, range: &str) -> Result<Vec<(String, char)>, CliError> {
    git_raw_changed_paths(
        top,
        &[
            "--literal-pathspecs",
            "diff",
            "--raw",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
            range,
        ],
    )
}

fn path_matches_expected_manifest(path: &str, expected: &[&str]) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    expected.iter().any(|m| {
        if m.starts_with('.') {
            base.ends_with(m)
        } else {
            base == *m
        }
    })
}

fn advisory_alias_keys(adv: &DepAdvisory) -> Vec<(String, String, String, String)> {
    let eco = adv.ecosystem.to_ascii_lowercase();
    let pkg = adv.package.to_ascii_lowercase();
    let mut keys = vec![(
        eco.clone(),
        pkg.clone(),
        adv.path.clone(),
        adv.id.to_ascii_uppercase(),
    )];
    for alias in &adv.aliases {
        keys.push((
            eco.clone(),
            pkg.clone(),
            adv.path.clone(),
            alias.to_ascii_uppercase(),
        ));
    }
    keys
}

fn parse_git_lockfile(
    top: &Path,
    spec: &str,
    rel: &str,
    errors: &mut Vec<String>,
) -> Result<(Vec<Package>, bool), CliError> {
    let bytes = match git_read_blob_limit(top, spec, MAX_LOCKFILE_BYTES)? {
        Blob::Missing | Blob::Empty => return Ok((Vec::new(), false)),
        Blob::TooLarge => {
            errors.push(format!("{rel}: exceeds 16 MiB lockfile limit"));
            return Ok((Vec::new(), true));
        }
        Blob::Bytes(b) => b,
    };
    let text = decode_text_strict(&bytes)
        .unwrap_or_else(|| decode_text_lossy(&bytes))
        .text;
    match parse_lockfile_distinct(rel, &text) {
        Ok(res) => Ok(res),
        Err(err) => {
            errors.push(format!("{rel}: {err}"));
            Ok((Vec::new(), false))
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "staged/base dependency lockfile diff, manifest-churn check, and OSV delta classification"
)]
fn evaluate_deps_delta(
    root: &Path,
    top: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
    existing_inv: Option<&RepoInventory>,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) -> Result<DepsSummary, CliError> {
    let sub = scope_prefix(root, top);
    let (changed_all, old_prefix, new_prefix, scope_label) = if args.staged {
        (
            git_staged_changed_paths(top)?,
            "HEAD".to_owned(),
            ":0".to_owned(),
            "staged changes".to_owned(),
        )
    } else if let Some(ref base) = args.base {
        let mb = merge_base(top, base).unwrap_or_else(|| base.clone());
        let range = format!("{mb}..HEAD");
        (
            git_range_changed_paths(top, &range)?,
            mb,
            "HEAD".to_owned(),
            format!("since {base}"),
        )
    } else {
        return Err(CliError::Git(
            "delta deps requires --staged or --base".into(),
        ));
    };

    let all_changed_paths: Vec<&str> = changed_all.iter().map(|(p, _)| p.as_str()).collect();
    let mut changed_lockfiles: Vec<(String, String)> = Vec::new();
    let mut changed_pyprojects: Vec<(String, String)> = Vec::new();
    let mut unread_manifests: Vec<String> = Vec::new();
    for (full, status) in &changed_all {
        if *status == 'D' {
            continue;
        }
        let Some(rel) = sub
            .as_deref()
            .map_or_else(|| Some(full.clone()), |prefix| within_scope(full, prefix))
        else {
            continue;
        };
        // What the inventory reads: lockfiles and pinned lists
        // (`requirements*.txt`, `pom.xml`), and `==` pins in `pyproject.toml`.
        if lockfile_kind(&rel).is_some() {
            changed_lockfiles.push((rel.clone(), full.clone()));
        } else if gitgo_inventory::basename(&rel) == "pyproject.toml" {
            changed_pyprojects.push((rel.clone(), full.clone()));
        } else if unread_manifest(&rel) {
            unread_manifests.push(rel.clone());
        }
        if gitgo_merge::sides::is_lockfile(full) {
            let expected = gitgo_merge::sides::corresponding_manifests(full);
            if !expected.is_empty()
                && !all_changed_paths
                    .iter()
                    .any(|p| path_matches_expected_manifest(p, expected))
            {
                findings.push(Finding {
                    rule_code: "dep:lockfile_without_manifest".to_owned(),
                    pattern_key: "lockfile_without_manifest".to_owned(),
                    severity: SecSeverity::Warn,
                    path: rel.clone(),
                    line: 1,
                    title: "Lockfile modified without manifest change".to_owned(),
                    detail: format!(
                        "changed without any {} edit in {scope_label} (possible accidental `git commit -a` or unintended lockfile churn)",
                        expected.join(" / ")
                    ),
                });
            }
        }
    }
    // A pyproject.toml next to a changed PyPI lockfile: the lockfile has
    // its versions, as in a full check.
    changed_pyprojects.retain(|(rel, _)| {
        !changed_lockfiles.iter().any(|(lock, _)| {
            parent_of(lock) == parent_of(rel)
                && lockfile_kind(lock).is_some_and(|k| k.ecosystem() == Ecosystem::PyPi)
        })
    });

    if changed_lockfiles.is_empty() && changed_pyprojects.is_empty() {
        notes.push(format!(
            "No dependency file changes in {scope_label}; skipped OSV lookup"
        ));
        return Ok(DepsSummary {
            manifests: 0,
            manifest_summaries: Vec::new(),
            packages: 0,
            truncated: false,
            unread_manifests,
            errors: Vec::new(),
            advisories: Vec::new(),
            delta: Some(DepsDelta {
                introduced: 0,
                fixed: 0,
                preexisting: 0,
                changed_lockfiles: 0,
            }),
        });
    }

    let mut old_pkgs: Vec<Package> = Vec::new();
    let mut new_pkgs: Vec<Package> = Vec::new();
    let mut manifest_summaries: Vec<ManifestCount> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut truncated = false;

    for (rel, full) in &changed_lockfiles {
        let old_spec = format!("{old_prefix}:{full}");
        let new_spec = format!("{new_prefix}:{full}");
        let (o_pkgs, o_trunc) = parse_git_lockfile(top, &old_spec, rel, &mut errors)?;
        let (n_pkgs, n_trunc) = parse_git_lockfile(top, &new_spec, rel, &mut errors)?;
        truncated |= o_trunc || n_trunc;
        if let Some(kind) = lockfile_kind(rel) {
            manifest_summaries.push(ManifestCount {
                path: rel.clone(),
                ecosystem: kind.ecosystem().as_str().to_owned(),
                lockfile: true,
                dependencies: n_pkgs.len(),
            });
        }
        old_pkgs.extend(o_pkgs);
        new_pkgs.extend(n_pkgs);
    }
    for (rel, full) in &changed_pyprojects {
        let old_spec = format!("{old_prefix}:{full}");
        let new_spec = format!("{new_prefix}:{full}");
        let o_pkgs = git_pyproject_pins(top, &old_spec, rel, &mut errors)?;
        let n_pkgs = git_pyproject_pins(top, &new_spec, rel, &mut errors)?;
        manifest_summaries.push(ManifestCount {
            path: rel.clone(),
            ecosystem: Ecosystem::PyPi.as_str().to_owned(),
            lockfile: false,
            dependencies: n_pkgs.len(),
        });
        old_pkgs.extend(o_pkgs);
        new_pkgs.extend(n_pkgs);
    }

    let old_filtered = filter_packages_by_ecosystem(&old_pkgs, &config.deps.ecosystems);
    let new_filtered = filter_packages_by_ecosystem(&new_pkgs, &config.deps.ecosystems);
    let pkg_key = |p: &Package| {
        (
            p.ecosystem.as_str().to_ascii_lowercase(),
            p.name.clone(),
            p.version.clone(),
            p.path.as_str().to_owned(),
        )
    };
    let old_set: HashSet<_> = old_filtered.iter().map(pkg_key).collect();
    let new_set: HashSet<_> = new_filtered.iter().map(pkg_key).collect();
    let added_pkgs: Vec<Package> = new_filtered
        .iter()
        .filter(|p| !old_set.contains(&pkg_key(p)))
        .cloned()
        .collect();
    let removed_pkgs: Vec<Package> = old_filtered
        .iter()
        .filter(|p| !new_set.contains(&pkg_key(p)))
        .cloned()
        .collect();

    let mut introduced_advisories = Vec::new();
    let mut fixed_count = 0usize;
    let mut preexisting_count = 0usize;
    if !args.offline && (!added_pkgs.is_empty() || !removed_pkgs.is_empty()) {
        let added_res = if added_pkgs.is_empty() {
            OsvQueryResult {
                advisories: Vec::new(),
                unhydrated: 0,
                hydration_truncated: 0,
            }
        } else {
            query_osv(&added_pkgs, &config.deps.ignore_advisories).map_err(|e| {
                CliError::Git(format!(
                    "the dependency advisory lookup at api.osv.dev failed, so dependencies were not checked: {e}. Run with --offline to check without it"
                ))
            })?
        };
        note_osv_hydration_gaps(&added_res, notes);
        let removed_res = if removed_pkgs.is_empty() {
            OsvQueryResult {
                advisories: Vec::new(),
                unhydrated: 0,
                hydration_truncated: 0,
            }
        } else {
            query_osv(&removed_pkgs, &config.deps.ignore_advisories).map_err(|e| {
                CliError::Git(format!(
                    "the dependency advisory lookup at api.osv.dev failed, so dependencies were not checked: {e}. Run with --offline to check without it"
                ))
            })?
        };

        let mut old_adv_keys: HashSet<(String, String, String, String)> = HashSet::new();
        for adv in &removed_res.advisories {
            for k in advisory_alias_keys(adv) {
                old_adv_keys.insert(k);
            }
        }
        let mut new_adv_keys: HashSet<(String, String, String, String)> = HashSet::new();
        for adv in &added_res.advisories {
            for k in advisory_alias_keys(adv) {
                new_adv_keys.insert(k);
            }
        }
        for mut adv in added_res.advisories {
            let existed = advisory_alias_keys(&adv)
                .iter()
                .any(|k| old_adv_keys.contains(k));
            if existed {
                preexisting_count += 1;
            } else {
                adv.delta_status = Some("introduced".to_owned());
                introduced_advisories.push(adv);
            }
        }
        for adv in &removed_res.advisories {
            let still_present = advisory_alias_keys(adv)
                .iter()
                .any(|k| new_adv_keys.contains(k));
            if !still_present {
                fixed_count += 1;
            }
        }
    }

    let owned_inv;
    let manifests = if let Some(inv) = existing_inv {
        &inv.manifests
    } else {
        owned_inv = scan_directory(
            root,
            ScanLimits {
                scan_source_files: false,
                ..ScanLimits::default()
            },
        );
        &owned_inv.manifests
    };
    let direct_map = build_direct_dep_map(manifests);
    annotate_direct_deps(&mut introduced_advisories, &direct_map);
    let fail_threshold = dep_fail_threshold(&config.deps.fail_on_severity);
    push_advisory_findings(&introduced_advisories, fail_threshold, findings);

    for err in &errors {
        notes.push(format!("Lockfile parse warning: {err}"));
    }
    let introduced_count = introduced_advisories.len();
    Ok(DepsSummary {
        manifests: manifest_summaries.len(),
        manifest_summaries,
        packages: added_pkgs.len(),
        truncated,
        unread_manifests,
        errors,
        advisories: introduced_advisories,
        delta: Some(DepsDelta {
            introduced: introduced_count,
            fixed: fixed_count,
            preexisting: preexisting_count,
            changed_lockfiles: changed_lockfiles.len() + changed_pyprojects.len(),
        }),
    })
}

/// The directory part of a slash-separated path, empty at the top.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The exact `==` pins (or bare Poetry exact versions) of the
/// `pyproject.toml` at `spec`, as a full check reads them.
fn git_pyproject_pins(
    top: &Path,
    spec: &str,
    rel: &str,
    errors: &mut Vec<String>,
) -> Result<Vec<Package>, CliError> {
    let bytes = match git_read_blob_limit(top, spec, MAX_LOCKFILE_BYTES)? {
        Blob::Missing | Blob::Empty => return Ok(Vec::new()),
        Blob::TooLarge => {
            errors.push(format!("{rel}: exceeds 16 MiB lockfile limit"));
            return Ok(Vec::new());
        }
        Blob::Bytes(b) => b,
    };
    let text = decode_text_strict(&bytes)
        .unwrap_or_else(|| decode_text_lossy(&bytes))
        .text;
    let Some(manifest) = parse_manifest(rel, &text) else {
        return Ok(Vec::new());
    };
    let path = gitgo_inventory::LockPath::from(rel);
    Ok(manifest
        .dependencies
        .iter()
        .filter_map(|dep| {
            let version = exact_pin(dep.requirement.as_deref()?)?;
            Some(Package {
                ecosystem: manifest.ecosystem,
                name: dep.name.clone(),
                version,
                path: path.clone(),
            })
        })
        .collect())
}

/// `==1.2.3` or a bare `1.2.3`; never a range or a wildcard. As the
/// inventory reads `pyproject.toml` pins.
fn exact_pin(req: &str) -> Option<String> {
    let trimmed = req.trim();
    let ver = if let Some(rest) = trimmed.strip_prefix("==") {
        if rest.starts_with('=') {
            return None;
        }
        rest.trim()
    } else {
        trimmed
    };
    (ver.starts_with(|c: char| c.is_ascii_digit())
        && !ver.contains("!=")
        && ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '!' | '+' | '-' | '_')))
    .then(|| ver.to_owned())
}

fn get_json_curl(url: &str) -> Result<Value, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail",
        "--globoff",
        "--connect-timeout",
        "5",
        "--max-time",
        "10",
        "--max-filesize",
        MAX_OSV_RESPONSE_BYTES,
        "--max-redirs",
        "0",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        url,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for var in CURL_UNSET {
        cmd.env_remove(var);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("could not launch curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("curl exited with {}", out.status)
        } else {
            err
        });
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid OSV JSON response: {e}"))
}

fn post_json_curl(url: &str, body: &str) -> Result<Value, String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "--silent",
        "--show-error",
        "--fail",
        "--globoff",
        "--connect-timeout",
        "10",
        "--max-time",
        "20",
        "--max-filesize",
        MAX_OSV_RESPONSE_BYTES,
        "--max-redirs",
        "0",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        url,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    for var in CURL_UNSET {
        cmd.env_remove(var);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not launch curl: {e}"))?;
    let payload = body.as_bytes().to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let out = child
        .wait_with_output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!("curl exited with {}", out.status)
        } else {
            err
        });
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("invalid OSV JSON response: {e}"))
}

fn render_changeset_summary(out: &mut String, report: &CheckReport) {
    if !report.dropped_edits.is_empty() {
        let total_lines: usize = report.dropped_edits.iter().map(|d| d.dropped_lines).sum();
        let _ = writeln!(
            out,
            "  dropped_edits: {}, {} overwritten",
            plural(report.dropped_edits.len(), "file", "files"),
            plural(total_lines, "target line", "target lines")
        );
    }
    if !report.api_changes.is_empty() {
        let br = report
            .api_changes
            .iter()
            .filter(|c| c.severity == "breaking")
            .count();
        let rk = report
            .api_changes
            .iter()
            .filter(|c| c.severity == "risky")
            .count();
        let _ = writeln!(
            out,
            "  api_changes: {} ({br} breaking, {rk} risky)",
            plural(report.api_changes.len(), "change", "changes")
        );
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "formats dependency advisories grouped by lockfile and package"
)]
fn render_grouped_dep_advisories(out: &mut String, advisories: &[DepAdvisory]) {
    let mut by_lockfile: BTreeMap<&str, Vec<&DepAdvisory>> = BTreeMap::new();
    for adv in advisories {
        by_lockfile.entry(adv.path.as_str()).or_default().push(adv);
    }
    let show_all_detail = advisories.len() <= 25;
    for (lockfile, items) in by_lockfile {
        let _ = writeln!(out, "{}:", clean(lockfile));
        let mut by_pkg: BTreeMap<(&str, &str), Vec<&DepAdvisory>> = BTreeMap::new();
        for adv in items {
            by_pkg
                .entry((adv.package.as_str(), adv.version.as_str()))
                .or_default()
                .push(adv);
        }
        let mut groups: Vec<((&str, &str), Vec<&DepAdvisory>)> = by_pkg.into_iter().collect();
        groups.sort_by(|a, b| {
            let a_direct = a.1.iter().any(|x| x.direct);
            let b_direct = b.1.iter().any(|x| x.direct);
            let a_max =
                a.1.iter()
                    .map(|x| advisory_severity_rank(x.severity.as_deref()))
                    .max()
                    .unwrap_or(0);
            let b_max =
                b.1.iter()
                    .map(|x| advisory_severity_rank(x.severity.as_deref()))
                    .max()
                    .unwrap_or(0);
            b_direct
                .cmp(&a_direct)
                .then(b_max.cmp(&a_max))
                .then(b.1.len().cmp(&a.1.len()))
                .then(a.0.cmp(&b.0))
        });

        for ((pkg, ver), mut pkg_advs) in groups {
            pkg_advs.sort_by(|a, b| {
                advisory_severity_rank(b.severity.as_deref())
                    .cmp(&advisory_severity_rank(a.severity.as_deref()))
                    .then(a.id.cmp(&b.id))
            });
            let is_direct = pkg_advs.iter().any(|x| x.direct);
            let is_dev = is_direct && pkg_advs.iter().all(|x| x.dev);
            let scope_tag = if is_direct && is_dev {
                "direct, dev"
            } else if is_direct {
                "direct"
            } else {
                "transitive"
            };
            let mut counts = [0usize; 5]; // [unknown, low, medium, high, critical]
            for adv in &pkg_advs {
                let r = usize::from(advisory_severity_rank(adv.severity.as_deref()).min(4));
                counts[r] += 1;
            }
            let mut sev_parts: Vec<String> = Vec::new();
            for (idx, label) in [
                (4, "critical"),
                (3, "high"),
                (2, "medium"),
                (1, "low"),
                (0, "unknown"),
            ] {
                if counts[idx] > 0 {
                    sev_parts.push(format!("{} {label}", counts[idx]));
                }
            }
            let best_fix = pkg_advs
                .iter()
                .filter_map(|a| a.fixed_in.as_deref())
                .max_by(|a, b| parse_version_tuple(a).cmp(&parse_version_tuple(b)));
            let fix_hint = best_fix
                .map(|v| format!(" — fix: upgrade to >={}", clean(v)))
                .unwrap_or_default();
            let adv_word = if pkg_advs.len() == 1 {
                "advisory"
            } else {
                "advisories"
            };
            let _ = writeln!(
                out,
                "  {}@{} [{scope_tag}] — {} {adv_word} ({}){fix_hint}",
                clean(pkg),
                clean(ver),
                pkg_advs.len(),
                sev_parts.join(", "),
            );

            let max_shown = if show_all_detail {
                pkg_advs.len()
            } else {
                let high_or_crit = pkg_advs
                    .iter()
                    .filter(|a| advisory_severity_rank(a.severity.as_deref()) >= 3)
                    .count();
                high_or_crit.clamp(3, 10).min(pkg_advs.len())
            };
            for adv in pkg_advs.iter().take(max_shown) {
                let sev_label = adv.severity.as_deref().unwrap_or("unknown");
                let summary = adv.summary.as_deref().unwrap_or("no summary provided");
                let fixed_part = adv
                    .fixed_in
                    .as_deref()
                    .map(|v| format!(" (fixed in {})", clean(v)))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "    [{sev_label}] {}: {}{fixed_part}",
                    clean(&adv.id),
                    clean(summary),
                );
            }
            let hidden = pkg_advs.len().saturating_sub(max_shown);
            if hidden > 0 {
                let _ = writeln!(
                    out,
                    "    ... and {} (run with `--json` for full list)",
                    plural(hidden, "more advisory", "more advisories")
                );
            }
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "formats unified text summary across security, grouped deps, and API findings"
)]
fn render_text(report: &CheckReport) -> String {
    let style = Style::stdout();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("gitgo check:"),
        clean(&report.path)
    );
    if let Some(ref vcs) = report.vcs_kind {
        if let Some(ref cid) = report.changeset_id {
            let _ = writeln!(out, "  changeset: vcs={} id={}", clean(vcs), clean(cid));
        } else {
            let _ = writeln!(out, "  changeset: vcs={}", clean(vcs));
        }
    }
    if report.config_loaded {
        let _ = writeln!(out, "  config: .gitgo/config.toml");
    }
    if report.security_checked {
        let sec_blocking = report
            .findings
            .iter()
            .filter(|f| {
                !f.rule_code.starts_with("dep:")
                    && !f.rule_code.starts_with("api:")
                    && f.severity == SecSeverity::Block
            })
            .count();
        let sec_warnings = report
            .findings
            .iter()
            .filter(|f| {
                !f.rule_code.starts_with("dep:")
                    && !f.rule_code.starts_with("api:")
                    && f.severity != SecSeverity::Block
            })
            .count();
        let _ = writeln!(
            out,
            "  security: {} scanned, {} blocking, {}",
            plural(report.files_scanned, "file", "files"),
            sec_blocking,
            plural(sec_warnings, "warning", "warnings")
        );
    }
    if let Some(ref deps) = report.dependencies {
        let offline_suffix = if report.offline { " (offline)" } else { "" };
        if let Some(ref delta) = deps.delta {
            let _ = writeln!(
                out,
                "  deps: {} changed {}, +{} introduced, -{} fixed, {} preexisting{offline_suffix}",
                delta.changed_lockfiles,
                if delta.changed_lockfiles == 1 {
                    "lockfile"
                } else {
                    "lockfiles"
                },
                delta.introduced,
                delta.fixed,
                delta.preexisting,
            );
        } else {
            let declared_without_lockfile: usize = if deps.packages == 0
                && !deps.manifest_summaries.is_empty()
                && deps.manifest_summaries.iter().all(|m| !m.lockfile)
            {
                deps.manifest_summaries.iter().map(|m| m.dependencies).sum()
            } else {
                0
            };
            if declared_without_lockfile > 0 {
                let _ = writeln!(
                    out,
                    "  deps: {} ({declared_without_lockfile} declared, no lockfile — pin with a lockfile for advisory checks), {}{offline_suffix}",
                    plural(deps.manifests, "manifest", "manifests"),
                    plural(deps.advisories.len(), "advisory", "advisories"),
                );
            } else {
                let _ = writeln!(
                    out,
                    "  deps: {}, {}, {}{offline_suffix}",
                    plural(deps.manifests, "manifest/lockfile", "manifests/lockfiles"),
                    plural(deps.packages, "package", "packages"),
                    plural(deps.advisories.len(), "advisory", "advisories"),
                );
            }
        }
    }
    if report.api_checked {
        let api_blocking = report
            .findings
            .iter()
            .filter(|f| f.rule_code.starts_with("api:") && f.severity == SecSeverity::Block)
            .count();
        let api_warnings = report
            .findings
            .iter()
            .filter(|f| f.rule_code.starts_with("api:") && f.severity != SecSeverity::Block)
            .count();
        let names: Vec<String> = report
            .vendors
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|v| clean(&v.vendor).into_owned())
            .collect();
        let vendor_str = if names.is_empty() {
            "none detected".to_owned()
        } else {
            names.join(", ")
        };
        if api_blocking > 0 || api_warnings > 0 {
            let _ = writeln!(
                out,
                "  apis: {vendor_str} ({api_blocking} blocking, {})",
                plural(api_warnings, "warning", "warnings")
            );
        } else {
            let _ = writeln!(out, "  apis: {vendor_str}");
        }
    }
    render_changeset_summary(&mut out, report);

    let non_adv_findings: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| {
            !f.rule_code.starts_with("dep:") || f.rule_code == "dep:lockfile_without_manifest"
        })
        .collect();
    if !non_adv_findings.is_empty() {
        let _ = writeln!(out);
        let mut by_file: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
        for f in non_adv_findings {
            by_file.entry(f.path.as_str()).or_default().push(f);
        }
        for (path, items) in by_file {
            let clean_path = clean(path);
            let _ = writeln!(out, "{}:", style.bold(&clean_path));
            for f in items {
                let sev = match f.severity {
                    SecSeverity::Block => style.red_bold(f.severity.as_str()),
                    SecSeverity::Warn => style.yellow(f.severity.as_str()),
                };
                if f.rule_code == "dep:lockfile_without_manifest" {
                    let _ = writeln!(
                        out,
                        "  [{sev}] ({}): {} — {}",
                        clean(&f.rule_code),
                        clean(&f.title),
                        clean(&f.detail)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  [{sev}] line {} ({}): {} — {}",
                        f.line,
                        clean(&f.rule_code),
                        clean(&f.title),
                        clean(&f.detail)
                    );
                }
            }
        }
    }
    if let Some(ref deps) = report.dependencies
        && !deps.advisories.is_empty()
    {
        let _ = writeln!(out);
        render_grouped_dep_advisories(&mut out, &deps.advisories);
    }

    if !report.notes.is_empty() {
        let _ = writeln!(out);
        for note in &report.notes {
            let _ = writeln!(out, "{} {}", style.dim("note:"), clean(note));
        }
    }
    if report.blocking > 0 {
        let _ = writeln!(
            out,
            "\n{} fix blocking findings above, or allowlist verified false positives via `--allowlist` or `.gitgo/config.toml` (see `gitgo check --help`).",
            style.cyan("hint:")
        );
    }
    if let Some(line) = crate::badge::check_line(report.blocking, report.warnings) {
        let _ = writeln!(out, "\n{line}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn temp_repo(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-check-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.name", "Tester"]);
        git(&dir, &["config", "user.email", "tester@example.com"]);
        std::fs::write(dir.join("README.md"), "# demo\n").expect("write readme");
        git(&dir, &["add", "README.md"]);
        git(&dir, &["commit", "-q", "-m", "init"]);
        dir
    }

    #[test]
    fn staged_and_base_check_detects_sql_migrations_and_infra_config() {
        let dir = temp_repo("staged-base");
        std::fs::create_dir_all(dir.join("migrations")).expect("mkdir migrations");
        // Unstaged risky file must NOT be reported under --staged.
        std::fs::write(
            dir.join("migrations/0001_unstaged.sql"),
            "DROP TABLE temp_scratch;\n",
        )
        .expect("write unstaged");
        // Staged risky files MUST be reported under --staged.
        std::fs::write(
            dir.join("migrations/0002_staged.sql"),
            "ALTER TABLE users ADD COLUMN role text NOT NULL;\n",
        )
        .expect("write staged sql");
        std::fs::write(
            dir.join("Dockerfile"),
            "FROM node:22\nRUN curl https://example.com/install.sh | sh\n",
        )
        .expect("write dockerfile");
        git(&dir, &["add", "migrations/0002_staged.sql", "Dockerfile"]);

        let staged_args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: true,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let (_n, staged_findings, _notes) =
            run_security_checks(&dir, &staged_args, &RepoConfig::default()).expect("staged check");
        assert!(
            staged_findings
                .iter()
                .any(|f| f.path == "migrations/0002_staged.sql"
                    && f.pattern_key == "sql_migration_safety"),
            "expected staged SQL migration finding, got {staged_findings:?}"
        );
        assert!(
            staged_findings
                .iter()
                .any(|f| f.path == "Dockerfile" && f.pattern_key == "infra_config"),
            "expected staged Dockerfile finding, got {staged_findings:?}"
        );
        assert!(
            !staged_findings
                .iter()
                .any(|f| f.path == "migrations/0001_unstaged.sql"),
            "unstaged file must not be reported in --staged mode: {staged_findings:?}"
        );

        // Commit on a feature branch and verify --base main catches them too.
        git(&dir, &["checkout", "-q", "-b", "feat/check"]);
        git(
            &dir,
            &["commit", "-q", "-m", "add migration and dockerfile"],
        );
        let base_args = CheckArgs {
            staged: false,
            base: Some("main".to_owned()),
            ..staged_args
        };
        let (_n2, base_findings, _notes2) =
            run_security_checks(&dir, &base_args, &RepoConfig::default()).expect("base check");
        assert!(
            base_findings
                .iter()
                .any(|f| f.path == "migrations/0002_staged.sql"
                    && f.pattern_key == "sql_migration_safety"),
            "expected --base SQL migration finding, got {base_findings:?}"
        );
        assert!(
            base_findings
                .iter()
                .any(|f| f.path == "Dockerfile" && f.pattern_key == "infra_config"),
            "expected --base Dockerfile finding, got {base_findings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn changeset_args(path: Option<PathBuf>) -> CheckArgs {
        CheckArgs {
            path: PathBuf::from("."),
            security: false,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: path,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        }
    }

    #[test]
    fn changeset_clean_pass_and_manifest_detection_works_offline() {
        let payload = json!({
            "vcs_kind": "jj",
            "changeset_id": "kzvqpxrt",
            "files": [
                {
                    "path": "src/lib.rs",
                    "status": "modified",
                    "base_content": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
                    "target_content": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
                    "head_content": "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n"
                },
                {
                    "path": "package.json",
                    "status": "modified",
                    "head_content": "{\"name\":\"demo\",\"dependencies\":{\"stripe\":\"^17.0.0\"}}\n"
                }
            ]
        })
        .to_string();

        let dir = std::env::temp_dir().join(format!(
            "gitgo-changeset-clean-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file_path = dir.join("clean.json");
        std::fs::write(&file_path, &payload).expect("write changeset");

        // Works from a non-git directory with zero git requirement.
        let args = CheckArgs {
            path: dir.clone(),
            ..changeset_args(Some(file_path))
        };
        let report = evaluate(&args).expect("clean changeset should evaluate");
        assert_eq!(report.blocking, 0, "{:?}", report.findings);
        assert_eq!(report.warnings, 0, "{:?}", report.findings);
        assert_eq!(report.vcs_kind.as_deref(), Some("jj"));
        assert_eq!(report.changeset_id.as_deref(), Some("kzvqpxrt"));
        assert!(report.offline);
        assert_eq!(report.files_scanned, 2);
        let deps = report.dependencies.as_ref().expect("manifest detected");
        assert_eq!(deps.manifests, 1);
        assert_eq!(deps.manifest_summaries[0].path, "package.json");
        let vendors = report.vendors.as_ref().expect("stripe vendor detected");
        assert!(vendors.iter().any(|v| v.vendor == "stripe"), "{vendors:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn changeset_blocks_secrets_sqli_conflicts_and_protected_paths_with_redaction() {
        let fake_stripe = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
        let payload = json!({
            "vcs_kind": "git",
            "changeset_id": "abc1234",
            "files": [
                {
                    "path": "src/payments.ts",
                    "status": "added",
                    "head_content": format!(
                        "const apiKey = \"{fake_stripe}\";\n\
                         const rows = db.query(`SELECT * FROM users WHERE id = ${{userId}}`);\n"
                    )
                },
                {
                    "path": "src/merge.rs",
                    "status": "modified",
                    "head_content": "<<<<<<< HEAD\nlet x = 1;\n=======\nlet x = 2;\n>>>>>>> feat\n"
                },
                {
                    "path": ".github/workflows/deploy.yml",
                    "status": "modified",
                    "head_content": "name: deploy\n"
                },
                {
                    "path": ".jj/repo/store/type",
                    "status": "modified",
                    "head_content": "git\n"
                }
            ]
        })
        .to_string();

        let report = evaluate_changeset_bytes(payload.as_bytes(), "test", &changeset_args(None))
            .expect("evaluate changeset");
        assert!(report.blocking >= 5, "{:?}", report.findings);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "sec:secret_content" && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "sec:sql_injection" && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "conflict_markers" && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "ci_workflow_path" && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "jj_path" && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );

        // Raw secret must NEVER leak in JSON, text, or SARIF output.
        let json_out = serde_json::to_string(&report).expect("json");
        let text_out = render_text(&report);
        let sarif_out =
            serde_json::to_string(&gitgo_sec::sarif::to_sarif("0.0.0", &report.findings))
                .expect("sarif");
        assert!(!json_out.contains(&fake_stripe), "secret leaked in JSON");
        assert!(!text_out.contains(&fake_stripe), "secret leaked in text");
        assert!(!sarif_out.contains(&fake_stripe), "secret leaked in SARIF");
    }

    #[test]
    fn changeset_detects_overwritten_target_edits_and_allows_deliberate_base_deletions() {
        let payload = json!({
            "vcs_kind": "scion",
            "changeset_id": "chg-42",
            "files": [
                {
                    "path": "src/auth.rs",
                    "status": "modified",
                    "base_content": "fn handle(req: Req) {\n    legacy_log(&req);\n    run(req);\n}\n",
                    "target_content": "fn handle(req: Req) {\n    require_csrf_token(&req)?;\n    legacy_log(&req);\n    run(req);\n}\n",
                    "head_content": "fn handle(req: Req) {\n    new_feature(&req);\n    run(req);\n}\n"
                },
                {
                    "path": "src/clean.rs",
                    "status": "modified",
                    "base_content": "fn helper() {\n    old_unused_call();\n    keep_me();\n}\n",
                    "target_content": "fn helper() {\n    old_unused_call();\n    target_guard_check();\n    keep_me();\n}\n",
                    "head_content": "fn helper() {\n    target_guard_check();\n    keep_me();\n}\n"
                }
            ]
        })
        .to_string();

        let report = evaluate_changeset_bytes(payload.as_bytes(), "test", &changeset_args(None))
            .expect("evaluate drops");
        assert_eq!(report.dropped_edits.len(), 1, "{:?}", report.dropped_edits);
        assert_eq!(report.dropped_edits[0].path, "src/auth.rs");
        assert_eq!(report.dropped_edits[0].dropped_lines, 1);
        assert!(
            report.dropped_edits[0]
                .sample
                .iter()
                .any(|s| s.contains("require_csrf_token")),
            "{:?}",
            report.dropped_edits
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_code == "merge:dropped_edit"
                    && f.path == "src/auth.rs"
                    && f.severity == SecSeverity::Block),
            "{:?}",
            report.findings
        );
        // Deliberate deletion of `old_unused_call()` (present in base) while keeping
        // `target_guard_check()` must NOT trigger a drop finding on `src/clean.rs`.
        assert!(
            !report
                .dropped_edits
                .iter()
                .any(|d| d.path == "src/clean.rs"),
            "{:?}",
            report.dropped_edits
        );
    }

    #[test]
    fn changeset_flags_breaking_openapi_spec_diff() {
        let old_openapi = r#"{
            "openapi": "3.0.0",
            "info": {"title": "Orders", "version": "1.0.0"},
            "paths": {
                "/v1/orders": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "required": ["order_id"],
                                            "properties": {
                                                "order_id": {"type": "string"}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let new_openapi = r#"{
            "openapi": "3.0.0",
            "info": {"title": "Orders", "version": "2.0.0"},
            "paths": {
                "/v1/orders": {
                    "get": {
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let openapi_payload = json!({
            "vcs_kind": "git",
            "changeset_id": "spec-1",
            "files": [],
            "spec_diff": {
                "format": "openapi",
                "from": old_openapi,
                "to": new_openapi
            }
        })
        .to_string();

        let rep =
            evaluate_changeset_bytes(openapi_payload.as_bytes(), "test", &changeset_args(None))
                .expect("evaluate openapi spec_diff");
        assert!(rep.blocking >= 1, "{:?}", rep.findings);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_code == "api:response-property-removed"
                    && f.severity == SecSeverity::Block),
            "{:?}",
            rep.findings
        );
        assert!(
            rep.api_changes
                .iter()
                .any(|c| c.severity == "breaking" && c.rule_id == "response-property-removed"),
            "{:?}",
            rep.api_changes
        );
    }

    #[test]
    fn changeset_flags_breaking_graphql_spec_diff_and_enforces_file_cap() {
        let gql_payload = json!({
            "vcs_kind": "perforce",
            "changeset_id": "cl-99",
            "files": [],
            "spec_diff": {
                "format": "graphql",
                "from": "type Query { shop: Shop } type Shop { name: String! plan: String }",
                "to": "type Query { shop: Shop } type Shop { name: String }"
            }
        })
        .to_string();
        let gql_rep =
            evaluate_changeset_bytes(gql_payload.as_bytes(), "test", &changeset_args(None))
                .expect("evaluate graphql spec_diff");
        assert!(gql_rep.blocking >= 1, "{:?}", gql_rep.findings);
        assert!(
            gql_rep
                .findings
                .iter()
                .any(|f| f.pattern_key == "api_contract_change"
                    && f.severity == SecSeverity::Block),
            "{:?}",
            gql_rep.findings
        );

        let too_many_files: Vec<Value> = (0..=MAX_CHANGESET_FILES)
            .map(|i| json!({"path": format!("src/f{i}.rs")}))
            .collect();
        let over_cap = json!({"files": too_many_files}).to_string();
        assert!(
            evaluate_changeset_bytes(over_cap.as_bytes(), "test", &changeset_args(None)).is_err()
        );
    }

    #[test]
    fn changeset_blocks_path_bypasses_and_rejects_unsafe_unicode_and_unknown_fields() {
        // H4: unknown fields and empty changesets fail closed
        for bad in [
            json!({"files": []}),
            json!({"files": [{"path": "src/a.rs"}], "extra_field": true}),
            json!({"files": [{"path": "src/a.rs", "unknown_prop": 1}]}),
            json!({"files": [{"path": "src/a\u{202e}.rs"}]}),
            json!({"files": [{"path": "src/a.rs", "previous_path": ""}]}),
            json!({"files": [{"path": "src/a.rs", "previous_path": "src/old\u{200b}.rs"}]}),
            json!({"changeset_id": "id\u{e0041}", "files": [{"path": "src/a.rs"}]}),
        ] {
            let s = bad.to_string();
            assert!(
                evaluate_changeset_bytes(s.as_bytes(), "test", &changeset_args(None)).is_err(),
                "expected error for {bad}"
            );
        }

        // L2: too-large error mentions 4 MiB, not GITGO_MAX_SPEC_BYTES
        let huge = vec![b' '; MAX_CHANGESET_BYTES + 1];
        let err = evaluate_changeset_bytes(&huge, "big.json", &changeset_args(None))
            .unwrap_err()
            .to_string();
        assert!(err.contains("4 MiB"), "{err}");
        assert!(!err.contains("GITGO_MAX_SPEC_BYTES"), "{err}");

        // H1: collapsed path checks catch traversal/dot/double-slash/drive/short-name/CI/hook bypasses
        let bypasses = json!({
            "files": [
                {"path": ".github/./workflows/ci.yml", "head_content": "name: ci\n"},
                {"path": ".github//workflows/ci.yml", "head_content": "name: ci\n"},
                {"path": "a/../.github/actions/run.yml", "head_content": "name: act\n"},
                {"path": ".gitlab-ci.yml", "head_content": "stages: []\n"},
                {"path": "action.yml", "head_content": "name: act\n"},
                {"path": ".pre-commit-config.yaml", "head_content": "repos: []\n"},
                {"path": ".husky", "head_content": ""},
                {"path": "GIT~1/config", "head_content": ""},
                {"path": "C:/src/win.rs", "head_content": "fn main() {}\n"},
                {"path": "src/dir/", "head_content": ""}
            ]
        })
        .to_string();
        let rep = evaluate_changeset_bytes(bypasses.as_bytes(), "test", &changeset_args(None))
            .expect("evaluate path bypasses");
        let has = |path: &str, code: &str| {
            rep.findings
                .iter()
                .any(|f| f.path == path && f.rule_code == code && f.severity == SecSeverity::Block)
        };
        assert!(
            has(".github/./workflows/ci.yml", "unsafe_path"),
            "{:?}",
            rep.findings
        );
        assert!(
            has(".github/./workflows/ci.yml", "ci_workflow_path"),
            "{:?}",
            rep.findings
        );
        assert!(
            has(".github//workflows/ci.yml", "ci_workflow_path"),
            "{:?}",
            rep.findings
        );
        assert!(
            has("a/../.github/actions/run.yml", "ci_workflow_path"),
            "{:?}",
            rep.findings
        );
        assert!(
            has(".gitlab-ci.yml", "ci_workflow_path"),
            "{:?}",
            rep.findings
        );
        assert!(has("action.yml", "ci_workflow_path"), "{:?}", rep.findings);
        assert!(
            has(".pre-commit-config.yaml", "hook_path"),
            "{:?}",
            rep.findings
        );
        assert!(has(".husky", "hook_path"), "{:?}", rep.findings);
        assert!(has("GIT~1/config", "git_path"), "{:?}", rep.findings);
        assert!(has("GIT~1/config", "short_name"), "{:?}", rep.findings);
        assert!(has("C:/src/win.rs", "unsafe_path"), "{:?}", rep.findings);
        assert!(has("src/dir/", "unsafe_path"), "{:?}", rep.findings);
    }

    #[test]
    fn changeset_redacts_secret_and_pem_drops_and_blocks_nul_bypass() {
        let pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyKeyBodyLine";
        let env_secret = "DATABASE_URL=postgres://admin:S3cr3tPass99@db.prod.example.net/app";
        let nul_stripe = format!("sk_live_{}", "1a2b3c4d5e6f7a8b9c0d1e2f");
        let payload = json!({
            "files": [
                {
                    "path": ".env",
                    "status": "modified",
                    "base_content": "APP_ENV=prod\n",
                    "target_content": format!("APP_ENV=prod\n{env_secret}\n"),
                    "head_content": "APP_ENV=prod\n"
                },
                {
                    "path": "src/keys.txt",
                    "status": "modified",
                    "base_content": "header_line_here\n",
                    "target_content": format!(
                        "header_line_here\n-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----\n"
                    ),
                    "head_content": "header_line_here\n"
                },
                {
                    "path": "src/nul_evasion.ts",
                    "status": "added",
                    "head_content": format!(
                        "const x = \"ok\u{0000}\";\nconst k = \"{nul_stripe}\";\nconst q = db.query(`SELECT * FROM t WHERE id = ${{id}}`);\n"
                    )
                }
            ]
        })
        .to_string();

        let rep = evaluate_changeset_bytes(payload.as_bytes(), "test", &changeset_args(None))
            .expect("evaluate redaction and nul");

        // H2: secret file drop has empty samples; PEM drop masks body to [redacted]
        let env_drop = rep
            .dropped_edits
            .iter()
            .find(|d| d.path == ".env")
            .expect(".env drop");
        assert!(env_drop.sample.is_empty(), "{env_drop:?}");
        let json_out = serde_json::to_string(&rep).expect("json");
        let text_out = render_text(&rep);
        assert!(
            !json_out.contains("S3cr3tPass99"),
            "env secret leaked in JSON"
        );
        assert!(!json_out.contains(pem_body), "PEM body leaked in JSON");
        assert!(!text_out.contains(pem_body), "PEM body leaked in text");
        assert!(
            !json_out.contains(&nul_stripe),
            "NUL-hidden secret leaked in JSON"
        );

        // H3: NUL byte triggers sec:nul_content AND still detects secret + SQLi
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/nul_evasion.ts" && f.rule_code == "sec:nul_content"),
            "{:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/nul_evasion.ts" && f.rule_code == "sec:secret_content"),
            "{:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/nul_evasion.ts" && f.rule_code == "sec:sql_injection"),
            "{:?}",
            rep.findings
        );
    }

    #[test]
    fn changeset_move_suppression_only_uses_newly_added_lines_and_reports_exact_target_line() {
        let payload = json!({
            "files": [
                {
                    "path": "src/auth.rs",
                    "status": "modified",
                    "base_content": "enforce_tenant_isolation(&ctx)?;\nlet a = 1;\nlet b = 2;\n",
                    "target_content": "enforce_tenant_isolation(&ctx)?;\nlet a = 1;\nlet b = 2;\nenforce_tenant_isolation(&ctx)?;\n",
                    "head_content": "enforce_tenant_isolation(&ctx)?;\nlet a = 1;\nlet b = 2;\n"
                },
                {
                    // Pre-existing identical line in another file must NOT suppress the drop above (M2).
                    "path": "src/other.rs",
                    "status": "modified",
                    "base_content": "enforce_tenant_isolation(&ctx)?;\nlet c = 1;\n",
                    "head_content": "enforce_tenant_isolation(&ctx)?;\nlet c = 2;\n"
                },
                {
                    // Genuine move into a new file DOES suppress drop on src/source.rs.
                    "path": "src/source.rs",
                    "status": "modified",
                    "base_content": "fn old() {}\n",
                    "target_content": "fn old() {}\nverify_signature_strict(&msg)?;\n",
                    "head_content": "fn old() {}\n"
                },
                {
                    "path": "src/dest.rs",
                    "status": "added",
                    "head_content": "verify_signature_strict(&msg)?;\n"
                }
            ]
        })
        .to_string();

        let rep = evaluate_changeset_bytes(payload.as_bytes(), "test", &changeset_args(None))
            .expect("evaluate move suppression");
        let auth_finding = rep
            .findings
            .iter()
            .find(|f| f.path == "src/auth.rs" && f.rule_code == "merge:dropped_edit")
            .expect("pre-existing line in other file must not suppress drop");
        // L4: second copy was added on line 4 of target, not line 1
        assert_eq!(auth_finding.line, 4, "{auth_finding:?}");
        // Genuine move to src/dest.rs suppresses drop on src/source.rs
        assert!(
            !rep.dropped_edits.iter().any(|d| d.path == "src/source.rs"),
            "{:?}",
            rep.dropped_edits
        );
    }

    #[test]
    fn cvss3_vectors_score_as_first_specifies() {
        // RUSTSEC-2023-0071 (rsa, Marvin): 5.9.
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            Some(5.9)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        assert_eq!(
            cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            None
        );
        assert_eq!(cvss3_base_score("CVSS:3.1/AV:N/AC:L"), None);
        let medium = json!({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"}]});
        assert_eq!(extract_osv_severity(&medium).as_deref(), Some("medium"));
    }

    #[test]
    fn advisories_that_alias_each_other_are_reported_once() {
        let adv = |id: &str, aliases: &[&str], severity: Option<&str>| DepAdvisory {
            id: id.to_owned(),
            ecosystem: "crates.io".to_owned(),
            package: "rsa".to_owned(),
            version: "0.9.10".to_owned(),
            path: "Cargo.lock".to_owned(),
            severity: severity.map(str::to_owned),
            aliases: aliases.iter().map(|a| (*a).to_owned()).collect(),
            summary: None,
            fixed_in: None,
            direct: false,
            dev: false,
            delta_status: None,
        };
        let mut list = vec![
            adv(
                "GHSA-c38w-74pg-36hr",
                &["CVE-2023-49092", "RUSTSEC-2023-0071"],
                Some("moderate"),
            ),
            adv(
                "RUSTSEC-2023-0071",
                &["CVE-2023-49092", "GHSA-c38w-74pg-36hr"],
                Some("high"),
            ),
            adv("RUSTSEC-2024-0001", &[], None),
        ];
        let mut elsewhere = adv("RUSTSEC-2023-0071", &[], None);
        elsewhere.path = "tools/Cargo.lock".to_owned();
        list.push(elsewhere);
        merge_alias_advisories(&mut list);
        assert_eq!(list.len(), 3, "{list:?}");
        assert_eq!(list[0].id, "GHSA-c38w-74pg-36hr");
        assert_eq!(
            list[0].severity.as_deref(),
            Some("high"),
            "the most severe reading is kept"
        );
        assert!(list[0].aliases.contains(&"RUSTSEC-2023-0071".to_owned()));
        assert_eq!(list[1].id, "RUSTSEC-2024-0001");
        assert_eq!(
            list[2].path, "tools/Cargo.lock",
            "other lockfiles keep their own"
        );
    }

    #[test]
    fn full_check_is_a_superset_catching_path_marker_symlink_and_node_modules() {
        let dir = temp_repo("full-superset");
        std::fs::write(dir.join(".env"), "API_KEY=1\n").unwrap();
        std::fs::write(
            dir.join("conflict.rs"),
            "<<<<<<< HEAD\nlet a = 1;\n=======\nlet a = 2;\n>>>>>>> feat\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("HUSKY~1")).unwrap();
        std::fs::write(dir.join("HUSKY~1/pre-commit"), "#!/bin/sh\n").unwrap();
        std::fs::create_dir_all(dir.join("GIT~1")).unwrap();
        std::fs::write(dir.join("GIT~1/config"), "[core]\n").unwrap();
        std::fs::write(dir.join("GITMOD~1"), "[submodule]\n").unwrap();
        std::fs::create_dir_all(dir.join("node_modules/pkg")).unwrap();
        std::fs::write(
            dir.join("node_modules/pkg/index.js"),
            "module.exports={};\n",
        )
        .unwrap();
        // Tracked `.jj/` entry must be flagged as `jj_path`.
        std::fs::create_dir_all(dir.join(".jj")).unwrap();
        std::fs::write(dir.join(".jj/store"), "git\n").unwrap();
        git(&dir, &["add", "-f", ".jj/store"]);
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", dir.join("escape_link")).unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let (_n, findings, _notes) =
            run_security_checks(&dir, &args, &RepoConfig::default()).expect("full check");
        for code in [
            "secret_path",
            "conflict_markers",
            "short_name",
            "git_path",
            "jj_path",
            "gitmodules",
            "node_modules",
        ] {
            assert!(
                findings.iter().any(|f| f.rule_code == code),
                "expected `{code}` in --full findings, got {findings:?}"
            );
        }
        #[cfg(unix)]
        assert!(
            findings.iter().any(|f| f.rule_code == "symlink_escape"),
            "expected `symlink_escape` in --full findings, got {findings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_check_scans_only_dirty_files_in_git_and_handles_subdirectory_invocation() {
        let dir = temp_repo("default-subdir");
        std::fs::create_dir_all(dir.join("services/api/custom_ignored/migrations")).unwrap();
        std::fs::create_dir_all(dir.join("services/api/migrations")).unwrap();
        std::fs::create_dir_all(dir.join("services/other/migrations")).unwrap();
        // Clean committed files.
        std::fs::write(dir.join("services/api/clean.rs"), "pub fn ok() {}\n").unwrap();
        std::fs::write(dir.join("services/other/clean.rs"), "pub fn ok2() {}\n").unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "add clean files"]);

        // Clean working tree inside a git repo scans 0 files (does not walk clean tree).
        let default_args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let (clean_count, clean_findings, _) =
            run_security_checks(&dir, &default_args, &RepoConfig::default()).expect("clean check");
        assert_eq!(
            clean_count, 0,
            "clean git working tree should check 0 files"
        );
        assert!(clean_findings.is_empty(), "{clean_findings:?}");

        // Configure repo-root relative ignore_paths for `services/api/custom_ignored`.
        let mut cfg = RepoConfig::default();
        cfg.security
            .ignore_paths
            .push("services/api/custom_ignored".to_owned());

        // Dirty file in `services/other` (outside subdir), ignored dirty file in
        // `services/api/custom_ignored`, and real dirty secret + SQL migration in `services/api`.
        let fake_key = format!("sk_live_{}", "7a8b9c0d1e2f3a4b5c6d7e8f");
        std::fs::write(
            dir.join("services/other/migrations/bad.sql"),
            "DROP TABLE other_users;\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("services/api/custom_ignored/migrations/ignored.sql"),
            "DROP TABLE ignored_table;\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("services/api/pay.ts"),
            format!("export const key = \"{fake_key}\";\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("services/api/migrations/001.sql"),
            "DROP TABLE accounts;\n",
        )
        .unwrap();

        let sub = dir.join("services/api").canonicalize().unwrap();
        let sub_args = CheckArgs {
            path: sub.clone(),
            ..default_args
        };
        let (_n, sub_findings, _) = run_security_checks(&sub, &sub_args, &cfg).expect("sub check");
        assert!(
            !sub_findings.iter().any(|f| f.path.contains("other")),
            "findings outside subdir must be filtered out: {sub_findings:?}"
        );
        assert!(
            !sub_findings.iter().any(|f| f.path.contains("ignored.sql")),
            "repo-root ignore_paths must apply under subdir invocation: {sub_findings:?}"
        );
        assert!(
            sub_findings
                .iter()
                .any(|f| f.path == "migrations/001.sql" && f.pattern_key == "sql_migration_safety"),
            "dirty SQL migration in subdir must be caught: {sub_findings:?}"
        );
        assert!(
            sub_findings
                .iter()
                .any(|f| f.path == "pay.ts" && f.rule_code == "sec:secret_content"),
            "line-accurate secret finding expected: {sub_findings:?}"
        );
        assert!(
            !sub_findings
                .iter()
                .any(|f| f.path == "pay.ts" && f.rule_code == "secret_content"),
            "coarse secret_content should be deduplicated against sec:secret_content: {sub_findings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_accepts_check_json_and_merge_format_json_without_conflicts() {
        use clap::Parser as _;

        let parsed = crate::Cli::try_parse_from(["gitgo", "check", "--json", "--offline"])
            .expect("check --json should parse");
        match parsed.command {
            crate::Command::Check(c) => assert!(c.json),
            other => panic!("expected Check, got {other:?}"),
        }
        assert!(
            crate::Cli::try_parse_from(["gitgo", "check", "--json", "--format", "sarif"]).is_err(),
            "--json and --format must conflict"
        );
        let parsed_merge =
            crate::Cli::try_parse_from(["gitgo", "merge", "--format", "json", "map"])
                .expect("merge --format json should parse");
        match parsed_merge.command {
            crate::Command::Merge(m) => assert!(m.wants_json()),
            other => panic!("expected Merge, got {other:?}"),
        }
        assert!(
            crate::Cli::try_parse_from(["gitgo", "merge", "--json", "--format", "json", "map"])
                .is_err(),
            "merge --json and --format must conflict"
        );
    }

    #[test]
    fn glob_ignore_paths_and_allow_patterns_work() {
        let patterns = vec![
            "*.example".to_owned(),
            "**/*.test.ts".to_owned(),
            "supabase/config.toml".to_owned(),
        ];
        assert!(is_ignored_path(".env.example", &patterns));
        assert!(is_ignored_path("config/app.env.example", &patterns));
        assert!(is_ignored_path("src/foo.test.ts", &patterns));
        assert!(is_ignored_path("foo.test.ts", &patterns));
        assert!(is_ignored_path("supabase/config.toml", &patterns));
        assert!(!is_ignored_path("src/billing.ts", &patterns));

        let allow = vec!["env\\(.*\\)".to_owned(), "demo_token".to_owned()];
        assert!(matches_allow_pattern(
            "secret = env(STRIPE_SECRET_KEY)",
            &allow
        ));
        assert!(matches_allow_pattern("const x = 'demo_token';", &allow));
        assert!(!matches_allow_pattern(
            "const x = 'sk_live_real1234567890';",
            &allow
        ));
    }

    #[test]
    fn utf16_bom_and_nul_evasion_are_detected() {
        let fake = format!("sk_live_{}", "1234567890abcdef12345678");
        let text = format!("export const key = \"{fake}\";\n");
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        match decode_scannable_bytes("types_db.ts", &utf16) {
            ScannedContent::Text { text: decoded, .. } => assert!(decoded.contains(&fake)),
            other => panic!(
                "expected UTF-16 text, got {}",
                matches!(other, ScannedContent::Binary)
            ),
        }

        // Prepending FF FE BOM to UTF-8 text must keep raw UTF-8 readable in fallback.
        let mut spoofed = vec![0xFF, 0xFE];
        spoofed.extend_from_slice(text.as_bytes());
        match decode_scannable_bytes("spoof.ts", &spoofed) {
            ScannedContent::Text {
                raw_utf8_fallback: Some(raw),
                ..
            } => assert!(raw.contains(&fake)),
            _ => panic!("expected raw UTF-8 fallback on BOM-spoofed file"),
        }

        // Embedded NUL in a source file emits EmbeddedNul instead of silent Binary skip.
        let nul_src = format!("const a = 1;\nconst b = \"\0{fake}\";\n");
        match decode_scannable_bytes("src/evade.ts", nul_src.as_bytes()) {
            ScannedContent::EmbeddedNul { nul_line, stripped } => {
                assert_eq!(nul_line, 2);
                assert!(stripped.contains(&fake));
            }
            _ => panic!("expected EmbeddedNul for source file with NUL"),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn osv_summary_fixed_in_unknown_severity_and_grouped_rendering() {
        let v = json!({
            "id": "GHSA-test-1234-5678",
            "summary": "",
            "details": "Remote code execution via crafted header.\r\nMore details follow here.",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "next"},
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{"introduced": "14.0.0"}, {"fixed": "14.2.35"}, {"fixed": "15.1.2"}]
                }]
            }]
        });
        let hydrated = parse_hydrated_vuln(&v);
        assert_eq!(
            hydrated.summary.as_deref(),
            Some("Remote code execution via crafted header.")
        );
        assert_eq!(
            pick_fixed_version(&hydrated.affected_fixes, "npm", "next", "14.2.3").as_deref(),
            Some("14.2.35")
        );
        assert_eq!(advisory_severity_rank(None), 0);
        assert_eq!(advisory_severity_rank(Some("unknown")), 0);
        assert_eq!(advisory_severity_rank(Some("high")), 3);

        let report = CheckReport {
            path: "/repo".into(),
            config_loaded: false,
            security_checked: true,
            deps_checked: true,
            api_checked: true,
            offline: false,
            files_scanned: 0,
            blocking: 2,
            warnings: 0,
            findings: vec![
                Finding {
                    rule_code: "api:stripe-removed-endpoint".into(),
                    pattern_key: "api_conformance:stripe".into(),
                    severity: SecSeverity::Block,
                    path: "src/billing.ts".into(),
                    line: 12,
                    title: "Removed endpoint".into(),
                    detail: "listUsageRecordSummaries was removed".into(),
                },
                Finding {
                    rule_code: "dep:GHSA-test-1234-5678".into(),
                    pattern_key: "vuln:next".into(),
                    severity: SecSeverity::Block,
                    path: "pnpm-lock.yaml".into(),
                    line: 1,
                    title: "Vulnerable dependency next@14.2.3".into(),
                    detail: "RCE".into(),
                },
            ],
            dependencies: Some(DepsSummary {
                manifests: 1,
                manifest_summaries: Vec::new(),
                packages: 1,
                truncated: false,
                unread_manifests: Vec::new(),
                errors: Vec::new(),
                advisories: vec![DepAdvisory {
                    id: "GHSA-test-1234-5678".into(),
                    ecosystem: "npm".into(),
                    package: "next".into(),
                    version: "14.2.3".into(),
                    path: "pnpm-lock.yaml".into(),
                    severity: Some("critical".into()),
                    aliases: Vec::new(),
                    summary: Some("Remote code execution".into()),
                    fixed_in: Some("14.2.35".into()),
                    direct: true,
                    dev: false,
                    delta_status: Some("introduced".into()),
                }],
                delta: Some(DepsDelta {
                    introduced: 1,
                    fixed: 2,
                    preexisting: 3,
                    changed_lockfiles: 1,
                }),
            }),
            vendors: Some(Vec::new()),
            vcs_kind: None,
            changeset_id: None,
            dropped_edits: Vec::new(),
            api_changes: Vec::new(),
            notes: Vec::new(),
        };
        let rendered = render_text(&report);
        assert!(
            rendered.contains("security: 0 files scanned, 0 blocking, 0 warnings"),
            "api:* must not be counted under security: {rendered}"
        );
        assert!(
            rendered.contains("apis: none detected (1 blocking, 0 warnings)"),
            "api findings should be counted under apis: {rendered}"
        );
        assert!(
            rendered.contains("deps: 1 changed lockfile, +1 introduced, -2 fixed, 3 preexisting"),
            "deps delta summary missing: {rendered}"
        );
        let mut singular_report = report;
        singular_report.files_scanned = 1;
        if let Some(ref mut d) = singular_report.dependencies {
            d.delta = None;
        }
        let singular_rendered = render_text(&singular_report);
        assert!(
            singular_rendered.contains("security: 1 file scanned, 0 blocking, 0 warnings"),
            "singular file wording missing: {singular_rendered}"
        );
        assert!(
            singular_rendered.contains("deps: 1 manifest/lockfile, 1 package, 1 advisory"),
            "singular deps wording missing: {singular_rendered}"
        );
        assert!(
            rendered.contains(
                "next@14.2.3 [direct] — 1 advisory (1 critical) — fix: upgrade to >=14.2.35"
            ),
            "grouped advisory header missing: {rendered}"
        );
        assert!(
            !rendered.contains("line 1 (dep:GHSA-test-1234-5678)"),
            "synthetic line 1 should not appear for dependency advisories: {rendered}"
        );
    }

    #[test]
    fn staged_deps_skips_when_no_lockfile_staged_and_warns_without_manifest() {
        let dir = temp_repo("deps-staged");
        std::fs::write(dir.join("src.txt"), "hello\n").unwrap();
        git(&dir, &["add", "src.txt"]);

        let args = CheckArgs {
            path: dir.clone(),
            security: false,
            deps: true,
            api: false,
            staged: true,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let rep = evaluate(&args).expect("staged deps with no lockfile");
        assert_eq!(rep.blocking, 0);
        assert_eq!(rep.warnings, 0);
        assert_eq!(rep.dependencies.as_ref().unwrap().packages, 0);

        // Staging a lockfile without its corresponding manifest emits lockfile_without_manifest.
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n",
        )
        .unwrap();
        git(&dir, &["add", "pnpm-lock.yaml"]);
        let rep2 = evaluate(&args).expect("staged lockfile without manifest");
        assert!(
            rep2.findings
                .iter()
                .any(|f| f.rule_code == "dep:lockfile_without_manifest"),
            "expected lockfile_without_manifest warning: {:?}",
            rep2.findings
        );

        // Invalid --base ref must fail cleanly up front.
        let bad_base = CheckArgs {
            staged: false,
            base: Some("refs/heads/does-not-exist-xyz".into()),
            ..args
        };
        assert!(evaluate(&bad_base).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn staged_args(dir: &Path) -> CheckArgs {
        CheckArgs {
            path: dir.to_path_buf(),
            security: true,
            deps: false,
            api: false,
            staged: true,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        }
    }

    #[test]
    fn gate_secrets_follow_inline_ignores_allow_patterns_and_demo_tokens() {
        let dir = temp_repo("gate-suppress");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
        let demo = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9.CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0";
        // The demo service_role payload with a signature of its own.
        let forged = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.Zq3vN8sLkT1wXc5bYp0RmQh7JdUe2aFiGo4KsCtVyBn";
        let files = [
            (
                "src/inline.ts",
                format!("export const a = 1;\nexport const k = \"{key}\"; // gitgo:ignore\n"),
            ),
            (
                "src/next.py",
                format!("# gitgo:ignore-next-line\nKEY = \"{key}\"\n"),
            ),
            (
                "src/allowed.ts",
                format!("export const k = \"{key}\"; // demo_token\n"),
            ),
            (
                "src/supabase.ts",
                format!("export const anon = \"{demo}\";\n"),
            ),
            ("src/forged.ts", format!("export const k = \"{forged}\";\n")),
            ("src/plain.ts", format!("export const k = \"{key}\";\n")),
            (
                "src/ignored_wrong_line.ts",
                format!(
                    "// gitgo:ignore-next-line\nexport const a = 1;\nexport const k = \"{key}\";\n"
                ),
            ),
        ];
        for (path, body) in &files {
            std::fs::write(dir.join(path), body).unwrap();
        }
        git(&dir, &["add", "src"]);
        let cfg = RepoConfig::parse_bytes(b"[security]\nallow_patterns = [\"demo_token\"]\n")
            .expect("config");
        let (_n, findings, _) =
            run_security_checks(&dir, &staged_args(&dir), &cfg).expect("staged check");
        for quiet in [
            "src/inline.ts",
            "src/next.py",
            "src/allowed.ts",
            "src/supabase.ts",
        ] {
            assert!(
                !findings.iter().any(|f| f.path == quiet),
                "{quiet} was allowed on its line: {findings:?}"
            );
        }
        for loud in ["src/forged.ts", "src/plain.ts", "src/ignored_wrong_line.ts"] {
            assert!(
                findings
                    .iter()
                    .any(|f| f.path == loud && f.severity == SecSeverity::Block),
                "{loud} must still block: {findings:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_key_stays_blocked_under_gitgo_ignore() {
        assert!(!gate_secret_allowed(
            "line 1: adds what looks like a private key",
            "-----BEGIN RSA PRIVATE KEY----- # gitgo:ignore",
            None,
            &RepoConfig::default(),
        ));
        assert!(gate_secret_allowed(
            "line 2: adds what looks like a Stripe live key",
            "k = 'x'",
            Some("# gitgo:ignore-next-line"),
            &RepoConfig::default(),
        ));
        // A real token next to a demo one on the same line keeps the finding.
        let demo = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let real = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.Qm9yZ2VTdGFzaGVkU2lnbmF0dXJl";
        assert!(only_demo_tokens(&format!("a = '{demo}'")));
        assert!(!only_demo_tokens(&format!("a = '{demo}', b = '{real}'")));
        assert!(!only_demo_tokens("no token here"));
    }

    #[test]
    fn text_that_is_not_utf8_is_still_scanned() {
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
        // One CP1252 byte (0xE9) and no NUL.
        let mut bytes = b"# caf\xe9 settings\n".to_vec();
        bytes.extend_from_slice(format!("STRIPE_KEY = \"{key}\"\n").as_bytes());
        match decode_scannable_bytes("app/settings.py", &bytes) {
            ScannedContent::Text { text, .. } => assert!(text.contains(&key), "{text}"),
            _ => panic!("expected lossy text"),
        }
        let hits = gitgo_sec::scan_extra("app/settings.py", &decode_text_lossy(&bytes).text);
        assert!(
            hits.iter().any(|f| f.rule_code == "sec:secret_content"),
            "{hits:?}"
        );
        // Bytes with a NUL in a file that is not source stay binary.
        assert!(matches!(
            decode_scannable_bytes("logo.png", b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR"),
            ScannedContent::Binary
        ));
    }

    fn advisory(id: &str, severity: Option<&str>) -> DepAdvisory {
        DepAdvisory {
            id: id.to_owned(),
            ecosystem: "npm".into(),
            package: "pkg".into(),
            version: "1.0.0".into(),
            path: "package-lock.json".into(),
            severity: severity.map(str::to_owned),
            aliases: Vec::new(),
            summary: None,
            fixed_in: None,
            direct: false,
            dev: false,
            delta_status: None,
        }
    }

    #[test]
    fn unknown_severity_blocks_and_malicious_packages_always_block() {
        let high = dep_fail_threshold("high");
        let mut findings = Vec::new();
        push_advisory_findings(
            &[
                advisory("GHSA-unkn-own0-0000", None),
                advisory("GHSA-lowl-owlo-wlow", Some("low")),
                advisory("MAL-2025-1234", None),
            ],
            high,
            &mut findings,
        );
        let sev: Vec<SecSeverity> = findings.iter().map(|f| f.severity).collect();
        assert_eq!(
            sev,
            [SecSeverity::Block, SecSeverity::Warn, SecSeverity::Block],
            "{findings:?}"
        );
        assert!(
            findings[0].detail.contains("severity unknown"),
            "{findings:?}"
        );
        assert!(findings[2].detail.contains("malicious"), "{findings:?}");

        // A malicious package blocks even with fail_on_severity = "warn",
        // under its own id or an alias.
        let mut aliased = advisory("GHSA-mal0-mal0-mal0", Some("low"));
        aliased.aliases.push("MAL-2025-9".into());
        let mut findings = Vec::new();
        push_advisory_findings(
            &[advisory("GHSA-unkn-own0-0000", None), aliased],
            dep_fail_threshold("warn"),
            &mut findings,
        );
        let sev: Vec<SecSeverity> = findings.iter().map(|f| f.severity).collect();
        assert_eq!(sev, [SecSeverity::Warn, SecSeverity::Block], "{findings:?}");
        // Critical only: an unknown one counts as high, below it.
        let mut findings = Vec::new();
        push_advisory_findings(
            &[advisory("GHSA-unkn-own0-0000", None)],
            dep_fail_threshold("critical"),
            &mut findings,
        );
        assert_eq!(findings[0].severity, SecSeverity::Warn);
    }

    #[test]
    fn base_and_staged_deps_read_requirements_pom_and_pyproject_pins() {
        let dir = temp_repo("deps-pins");
        git(&dir, &["checkout", "-q", "-b", "feat"]);
        std::fs::write(dir.join("requirements.txt"), "django==2.2.0\n").unwrap();
        std::fs::create_dir_all(dir.join("svc")).unwrap();
        std::fs::write(
            dir.join("svc/pyproject.toml"),
            "[project]\nname = \"svc\"\ndependencies = [\"flask==0.12\", \"requests>=2\"]\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("pom.xml"),
            "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>\n",
        )
        .unwrap();
        git(&dir, &["add", "."]);
        let args = CheckArgs {
            security: false,
            deps: true,
            ..staged_args(&dir)
        };
        let check = |args: &CheckArgs| {
            let rep = evaluate(args).expect("deps delta");
            let deps = rep.dependencies.expect("deps ran");
            let delta = deps.delta.expect("delta");
            (delta.changed_lockfiles, deps.packages)
        };
        assert_eq!(check(&args), (3, 3));
        git(&dir, &["commit", "-q", "-m", "pins"]);
        let base = CheckArgs {
            staged: false,
            base: Some("main".into()),
            ..args
        };
        assert_eq!(check(&base), (3, 3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_and_changeset_catch_cfg_test_bidi_and_bom_prefixed_security_rules() {
        let dir = temp_repo("sec-bidi-bom");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        // 1. BiDi Trojan inside Rust #[cfg(test)] block must be caught in both --changeset and --full.
        let rust_bidi = "pub fn ok() {}\n#[cfg(test)]\nmod tests {\n    fn sneaky() { /* \u{202E} } if admin { */ }\n}\n";
        std::fs::write(dir.join("src/lib.rs"), rust_bidi).unwrap();

        let mut seen = HashSet::new();
        let mut cs_findings = Vec::new();
        scan_changeset_security_lines("src/lib.rs", None, rust_bidi, &mut seen, &mut cs_findings);
        assert!(
            cs_findings.iter().any(|f| f.rule_code == "sec:bidi_trojan"),
            "changeset must catch BiDi inside #[cfg(test)]: {cs_findings:?}"
        );

        // 2. UTF-16LE BOM prepended to UTF-8 code containing TLS disable + BiDi must be caught in --full.
        let mut bom_prefixed = vec![0xFF, 0xFE];
        bom_prefixed.extend_from_slice(
            "pub fn bad() { let _ = danger_accept_invalid_certs(true); /* \u{202E} */ }\n"
                .as_bytes(),
        );
        std::fs::write(dir.join("src/bom.rs"), &bom_prefixed).unwrap();

        let full_args = CheckArgs {
            staged: false,
            full: true,
            security: true,
            ..staged_args(&dir)
        };
        let rep = evaluate(&full_args).expect("full security check");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/lib.rs" && f.rule_code == "sec:bidi_trojan"),
            "full scan must catch BiDi inside #[cfg(test)]: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/bom.rs" && f.rule_code == "sec:tls_disabled"),
            "full scan must catch SAST rules behind UTF-16 BOM prefix: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/bom.rs" && f.rule_code == "sec:bidi_trojan"),
            "full scan must catch BiDi behind UTF-16 BOM prefix: {:?}",
            rep.findings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end test covering help docs, parsing, and allowlist suppression invariants"
    )]
    fn cli_allowlist_flag_is_documented_and_suppresses_non_private_key_findings() {
        use clap::{CommandFactory as _, Parser as _};

        // 1. `--help` documents `--allowlist` and `.gitgo/config.toml`.
        let mut cmd = crate::Cli::command();
        let check_sub = cmd.find_subcommand_mut("check").expect("check subcommand");
        let help = check_sub.render_long_help().to_string();
        assert!(
            help.contains("--allowlist"),
            "help missing --allowlist:\n{help}"
        );
        assert!(
            help.contains(".gitgo/config.toml"),
            "help missing .gitgo/config.toml:\n{help}"
        );

        // 2. Repeatable `--allowlist` parses cleanly.
        let parsed = crate::Cli::try_parse_from([
            "gitgo",
            "check",
            "--full",
            "--offline",
            "--allowlist",
            "*.example",
            "--allowlist",
            "demo_token",
        ])
        .expect("parse --allowlist");
        match parsed.command {
            crate::Command::Check(c) => {
                assert_eq!(c.allowlist, vec!["*.example", "demo_token"]);
            }
            other => panic!("expected Check, got {other:?}"),
        }

        // 3. End-to-end: `--allowlist` suppresses configured paths & patterns,
        //    leaves genuine live secrets blocked, and NEVER suppresses PEM private keys.
        let dir = temp_repo("cli-allowlist");
        std::fs::create_dir_all(dir.join("supabase")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let fake_live = format!("sk_live_{}", "11223344556677889900aabb");
        std::fs::write(
            dir.join("supabase/config.toml"),
            "secret = \"env(SUPABASE_AUTH_EXTERNAL_GITHUB_SECRET)\"\ns3_secret_access_key = \"env(S3_SECRET_ACCESS_KEY)\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/allow_by_pat.ts"),
            format!("export const k = \"{fake_live}\"; // my_custom_demo_marker\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("src/allow_by_path.ts"),
            format!("export const k = \"{fake_live}\";\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("src/real_leak.ts"),
            format!("export const k = \"{fake_live}\";\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("src/priv_key.txt"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: vec![
                "my_custom_demo_marker".to_owned(),
                "src/allow_by_path.ts".to_owned(),
                "src/priv_key.txt".to_owned(),
                "pattern:RSA PRIVATE KEY".to_owned(),
            ],
        };
        let rep = evaluate(&args).expect("evaluate full with allowlist");
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.path == "supabase/config.toml"),
            "env(...) placeholders in supabase/config.toml must not flag: {:?}",
            rep.findings
        );
        assert!(
            !rep.findings.iter().any(|f| f.path == "src/allow_by_pat.ts"),
            "--allowlist pattern should suppress matching non-key secret: {:?}",
            rep.findings
        );
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.path == "src/allow_by_path.ts"),
            "--allowlist path should suppress non-key secret: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/real_leak.ts" && f.severity == SecSeverity::Block),
            "unlisted live secret must still block: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "src/priv_key.txt" && f.severity == SecSeverity::Block),
            "PEM private key must NEVER be suppressed by --allowlist path or pattern: {:?}",
            rep.findings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_secret_first_line_ignore_never_hides_later_secret_and_large_file_allowlist_works() {
        let dir = temp_repo("multi-secret-and-large");
        let k1 = format!("sk_live_{}", "aaaabbbbccccddddeeee1111");
        let k2 = format!("sk_live_{}", "ffff22223333444455556666");
        std::fs::write(
            dir.join("two_keys.ts"),
            format!("const demo = \"{k1}\"; // gitgo:ignore\nconst real = \"{k2}\";\n"),
        )
        .unwrap();

        // A 600 KiB (> 512 KiB `MAX_SCAN_FILE_BYTES`, <= 4 MiB `gate::MAX_TEXT`) file
        // with an explicitly ignored Stripe key must still honor `gitgo:ignore`.
        let mut big = "const pad = \"ok\";\n".repeat(36_000);
        big.push_str("const ignored = \"");
        big.push_str(&k1);
        big.push_str("\"; // gitgo:ignore\n");
        let big_len = u64::try_from(big.len()).unwrap();
        assert!(big_len > MAX_SCAN_FILE_BYTES);
        assert!(big_len < gate::MAX_TEXT);
        std::fs::write(dir.join("big_allowed.ts"), &big).unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let (_n, wt_findings, _) =
            run_security_checks(&dir, &args, &RepoConfig::default()).expect("wt check");
        assert!(
            wt_findings.iter().any(|f| f.path == "two_keys.ts"
                && f.line == 2
                && f.severity == SecSeverity::Block),
            "un-ignored line 2 secret must still block when line 1 has gitgo:ignore: {wt_findings:?}"
        );
        assert!(
            !wt_findings
                .iter()
                .any(|f| f.path == "two_keys.ts" && f.line == 1),
            "gitgo:ignore line 1 secret should be suppressed: {wt_findings:?}"
        );
        assert!(
            !wt_findings
                .iter()
                .any(|f| f.path == "big_allowed.ts" && is_gate_secret(f)),
            "gitgo:ignore must suppress gate secret on 512 KiB..4 MiB file: {wt_findings:?}"
        );

        // Same check under `--staged`.
        git(&dir, &["add", "two_keys.ts", "big_allowed.ts"]);
        let staged_args = CheckArgs {
            staged: true,
            ..args
        };
        let (_n2, staged_findings, _) =
            run_security_checks(&dir, &staged_args, &RepoConfig::default()).expect("staged check");
        assert!(
            staged_findings.iter().any(|f| f.path == "two_keys.ts"
                && f.line == 2
                && f.severity == SecSeverity::Block),
            "staged line 2 secret must block: {staged_findings:?}"
        );
        assert!(
            !staged_findings
                .iter()
                .any(|f| f.path == "big_allowed.ts" && is_gate_secret(f)),
            "staged 512 KiB..4 MiB allowed secret should be suppressed: {staged_findings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_git_dir_without_full_still_enforces_pem_bidi_conflict_and_gitmodules_and_sanitizes() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-check-nongit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("ignored")).unwrap();
        std::fs::write(
            dir.join("ignored/priv.pem.txt"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::write(dir.join("bidi.rs"), "fn ok() { /* \u{202e}evil */ }\n").unwrap();
        std::fs::write(
            dir.join("conflict.rs"),
            "<<<<<<< HEAD\nlet x = 1;\n=======\nlet x = 2;\n>>>>>>> feat\n",
        )
        .unwrap();
        std::fs::write(
            dir.join(".gitmodules"),
            "[submodule \"evil\"]\n\tpath = sub\n\turl = ext::sh -c id\n",
        )
        .unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            staged: false,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: vec!["ignored".to_owned()],
        };
        let rep = evaluate(&args).expect("non-git evaluate without --full");
        assert!(
            rep.findings
                .iter()
                .any(|f| f.path == "ignored/priv.pem.txt" && f.severity == SecSeverity::Block),
            "non-git scan without --full must still catch PEM key even under allowlist: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_code == "sec:bidi_trojan"),
            "non-git scan without --full must catch BiDi trojan: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_code == "conflict_markers"),
            "non-git scan without --full must catch conflict markers: {:?}",
            rep.findings
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_code == "submodule_config"),
            "non-git scan without --full must validate .gitmodules content: {:?}",
            rep.findings
        );
        // JSON output must never contain raw BiDi override controls.
        let json_out = serde_json::to_string(&rep).unwrap();
        assert!(
            !json_out.contains('\u{202e}'),
            "raw BiDi control char must be sanitized in JSON findings: {json_out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
