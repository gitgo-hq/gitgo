//! `gitgo check`: unified local and CI verification command combining
//! deterministic security gates, secret & infra/migration checks, polyglot
//! dependency inventory + OSV advisory scanning, and external API fingerprinting.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use clap::{Args, ValueEnum};
use gitgo_core::Severity as ApiSeverity;
use gitgo_core::encoding::{TextEncoding, decode_text_lossy, decode_text_strict, detect_utf16};
use gitgo_graphql::{DiffOptions as GraphqlDiffOptions, Schema as GraphqlSchema, diff_schemas};
use gitgo_inventory::{
    Ecosystem, LockfileKind, ManifestSummary, Package, RepoConfig, RepoInventory, ScanLimits,
    dedupe, detect_vendors, lockfile_kind, parse_lockfile_distinct, parse_manifest, scan_directory,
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
const OSV_HYDRATE_RETRY_DELAY: Duration = Duration::from_millis(300);
const OSV_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_OSV_PAGES: usize = 5;
const MAX_OSV_RESPONSE_BYTES: &str = "16777216";
const MAX_SCAN_FILE_BYTES: u64 = 512 * 1024;
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SECURITY_FILES: usize = 4000;
const MAX_GENERATED_SECURITY_FILES: usize = 4000;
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
     (Private keys, BiDi trojans, and conflict markers are never suppressed.)

  4. A reviewed secret, by file path and rule, with a reason printed on every run:
       [[security.allow]]
       path = \"fixtures/**/*.ts\"
       rule = \"secret_content\"        # or sec:secret_content, sample_token
       reason = \"test fixture, not a live key\"

     Each entry needs a path, a rule and a reason; an unknown key is an error.
     Private keys are never dropped. Entries apply to `gitgo check` and the
     pre-commit hook. `gitgo merge` does not read them yet, so a merge train
     still blocks what an entry allows.

  5. Generated output is not content-scanned by --full or watch: *.tsbuildinfo,
     *.js.map, *.css.map, any .next/ folder, and the root dist/ and build/ folders.
     The report lists the files it skipped. To scan them, set
       [security]
       full_scan_ignore_paths = []
     in .gitgo/config.toml (a non-empty list replaces the defaults).";

/// Build a hardened `git` command that never lazy-fetches from a partial-clone
/// promisor remote, never invokes hooks, SSH, transport, GPG, proxy, or
/// `askPass` helpers, and scrubs ambient `GIT_*` environment variables. Only
/// preserves `GIT_INDEX_FILE` from [`hook_index_file`] when `keep_hook_index`
/// is true (i.e. `--staged` checks).
fn safe_git_command_with_index(dir: &Path, keep_hook_index: bool) -> Command {
    let mut cmd = hardened_git(dir, GitEnvPolicy::ScrubAllExceptHookIndex);
    cmd.args([
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.git.allow=never",
        "-c",
        "diff.external=",
        "-c",
        "gpg.program=false",
        "-c",
        "core.gitProxy=",
        "-c",
        "core.askPass=",
    ]);
    if !keep_hook_index {
        cmd.env_remove("GIT_INDEX_FILE");
    }
    cmd
}

/// Hardened `git` command without `GIT_INDEX_FILE` (for non-staged operations).
fn safe_git_command(dir: &Path) -> Command {
    safe_git_command_with_index(dir, false)
}

/// Variables dropped from the advisory lookup's `curl`. Proxy and CA
/// variables stay: behind a corporate proxy the public lookup needs them.
const CURL_UNSET: [&str; 3] = ["CURL_HOME", "CURL_SSL_BACKEND", "SSLKEYLOGFILE"];

/// Directories the tree walk never enters: dependencies, build output and
/// version control data.
const SKIPPED_DIRS: [&str; 7] = [
    ".git",
    ".jj",
    "target",
    "node_modules",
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
    /// Directory of vendor API spec files (`gitgo bump --list-specs` names
    /// them) for calls the built-in catalog does not cover. With --api.
    #[arg(long, value_name = "DIR")]
    pub(crate) specs: Option<PathBuf>,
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
    /// The OSV record for this advisory could not be read (failed or capped),
    /// so `summary` is unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    detail_missing: bool,
    /// 1-based line of the package's entry in its lockfile, when found. Not
    /// serialized; findings fall back to line 1.
    #[serde(skip)]
    line: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct DepsDelta {
    /// Advisories on the new side that the old side did not have.
    introduced: usize,
    /// Old-side advisories that no longer affect the new side. `None` when the
    /// removed side was not looked up (offline, unreadable lockfile, or lookup failed).
    fixed: Option<usize>,
    /// The advisories `fixed` counts: they applied to a removed version and
    /// apply to nothing in the new tree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fixed_advisories: Vec<DepAdvisory>,
    /// Advisories both sides share (still affected).
    preexisting: usize,
    changed_lockfiles: usize,
    /// False when `--offline` skipped the advisory lookup.
    advisories_checked: bool,
}

/// Splits advisories that applied to removed versions into those the new
/// tree no longer carries (fixed) and those it still carries (count only).
fn split_fixed_advisories(
    removed: &[DepAdvisory],
    new_keys: &HashSet<(String, String, String, String)>,
) -> (Vec<DepAdvisory>, usize) {
    let mut fixed = Vec::new();
    let mut still_present = 0usize;
    for adv in removed {
        if advisory_alias_keys(adv)
            .iter()
            .any(|k| new_keys.contains(k))
        {
            still_present += 1;
        } else {
            fixed.push(adv.clone());
        }
    }
    (fixed, still_present)
}

/// `(ecosystem, lowercased name, directory)` of a package, as the advisory
/// alias keys use.
fn name_key(p: &Package) -> (String, String, String) {
    (
        p.ecosystem.as_str().to_ascii_lowercase(),
        p.name.to_ascii_lowercase(),
        parent_of(p.path.as_str()).to_owned(),
    )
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

#[cfg(test)]
impl CheckReport {
    pub(crate) fn sample_for_tui_test(findings: Vec<Finding>) -> Self {
        let blocking = findings
            .iter()
            .filter(|f| f.severity == SecSeverity::Block)
            .count();
        let warnings = warning_count(&findings);
        Self {
            path: "/tmp/sample-repo".to_owned(),
            config_loaded: true,
            security_checked: true,
            deps_checked: false,
            api_checked: false,
            offline: true,
            files_scanned: 12,
            blocking,
            warnings,
            findings,
            dependencies: None,
            vendors: None,
            vcs_kind: None,
            changeset_id: None,
            dropped_edits: Vec::new(),
            api_changes: Vec::new(),
            notes: Vec::new(),
        }
    }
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

/// Rule code of the notice for a changed call site whose API description is
/// not loaded.
pub(crate) const API_SPEC_NOT_CACHED_RULE: &str = "api:spec_not_cached";

/// The findings that count as warnings for `--fail-on warn`, the badge and
/// the summary. Notices that an API description is not loaded are shown, but
/// are not warnings: they change no exit code.
fn warning_count(findings: &[Finding]) -> usize {
    findings
        .iter()
        .filter(|f| {
            f.severity == SecSeverity::Warn
                && f.rule_code != API_SPEC_NOT_CACHED_RULE
                && f.rule_code != crate::bump::NOT_CHECKED_RULE
        })
        .count()
}

#[cfg(test)]
mod warning_count_tests {
    use super::*;

    fn finding(rule_code: &str, severity: SecSeverity) -> Finding {
        Finding {
            rule_code: rule_code.to_owned(),
            pattern_key: "api_conformance:stripe".to_owned(),
            severity,
            path: "app.ts".to_owned(),
            line: 1,
            title: "t".to_owned(),
            detail: "d".to_owned(),
        }
    }

    /// `--fail-on warn` fails on warnings; the description notice is not one,
    /// so a check whose only new item is that notice keeps its exit code.
    #[test]
    fn spec_not_cached_notice_is_not_a_warning() {
        let only_notice = [
            finding(API_SPEC_NOT_CACHED_RULE, SecSeverity::Warn),
            finding(crate::bump::NOT_CHECKED_RULE, SecSeverity::Warn),
        ];
        assert_eq!(warning_count(&only_notice), 0);
        // A real warning, such as a stale lockfile, still counts.
        let stale = [
            finding(API_SPEC_NOT_CACHED_RULE, SecSeverity::Warn),
            finding("api:stale_lockfile", SecSeverity::Warn),
            finding("api:removed_operation", SecSeverity::Block),
        ];
        assert_eq!(warning_count(&stale), 1);
    }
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

    // Scoped `--staged` / `--base` runs skip full-tree `scan_directory` so
    // pre-commit hooks and branch deltas stay sub-100ms on large repos.
    let scoped_delta = toplevel.is_some() && (args.staged || args.base.is_some());
    let delta_deps_mode = deps_on && scoped_delta;
    let need_full_inv = (deps_on && !delta_deps_mode) || (run_api && !scoped_delta);

    let staged_only = if run_api
        && args.staged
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

    // Run independent read-only scan phases concurrently:
    // 1. Security + secrets + SQL migrations + infra config
    // 2. Full repository inventory (when not in scoped delta mode)
    // 3. Deterministic external API conformance checks
    let (sec_res, inv, conformance_res) = std::thread::scope(|s| {
        let inv_handle = need_full_inv.then(|| {
            let root = &root;
            s.spawn(move || {
                scan_directory(
                    root,
                    ScanLimits {
                        scan_source_files: run_api,
                        ..ScanLimits::default()
                    },
                )
            })
        });
        let conf_handle = run_api.then(|| {
            let root = &root;
            let base = args.base.as_deref();
            let specs = args.specs.as_deref();
            let staged_ref = staged_only.as_ref();
            s.spawn(move || crate::bump::check_api_conformance(root, base, specs, staged_ref))
        });
        let sec_res = if security_on {
            Some(run_security_checks(&root, args, &config))
        } else {
            None
        };
        let inv = match inv_handle {
            Some(h) => Some(
                h.join()
                    .map_err(|_| CliError::Model("inventory scanner worker panicked".into()))?,
            ),
            None => None,
        };
        let conformance_res = conf_handle.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err(CliError::Model("API conformance worker panicked".into())))
        });
        Ok::<_, CliError>((sec_res, inv, conformance_res))
    })?;

    if let Some(res) = sec_res {
        let (n, mut sec_findings, sec_notes) = res?;
        files_scanned += n;
        findings.append(&mut sec_findings);
        notes.extend(sec_notes);
    }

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
                &root,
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
        let conformance = match conformance_res {
            Some(res) => res?,
            None => Vec::new(),
        };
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
            if af.rule_code == crate::bump::NOT_CHECKED_RULE {
                // `api:not_checked` groups all unchecked calls for an API version
                // onto `calls[0].path`, so only skip it when it represents a
                // single call on an ignored path — never let an ignored first
                // path drop unchecked calls in other files. Emit as a coverage
                // note so `--fail-on warn` does not fail when `--specs` is omitted.
                if af.not_checked.is_some_and(|meta| meta.calls == 1)
                    && is_path_ignored(&af_rel, &af_repo_rel, &api_ignore_paths)
                {
                    continue;
                }
                notes.push(format!("{} — {}", af.title, af.detail));
                continue;
            }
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
        if let Some(ref i) = inv {
            Some(i.vendors.clone())
        } else {
            Some(detect_scoped_vendors(
                &root,
                toplevel.as_deref(),
                args,
                staged_only.as_ref(),
            ))
        }
    } else {
        None
    };

    for (entry, count) in apply_security_allow(&mut findings, &config.security.allow) {
        notes.push(format!(
            "{count} {} allowed by .gitgo/config.toml: {} ({}): {}",
            if count == 1 { "secret" } else { "secrets" },
            entry.path,
            entry.rule,
            entry.reason
        ));
    }

    let blocking = findings
        .iter()
        .filter(|f| f.severity == SecSeverity::Block)
        .count();
    let warnings = warning_count(&findings);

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

/// Detect external API vendors strictly from staged (`:0:<path>`) or committed
/// (`HEAD:<path>`) regular-file blobs for scoped `--staged` / `--base` checks,
/// avoiding both a full-repository directory walk and working-tree content leaks.
#[allow(
    clippy::too_many_lines,
    reason = "filters git regular-file modes, prioritizes manifests/lockfiles up to 2 MiB, and strips Rust #[cfg(test)] on source samples"
)]
fn detect_scoped_vendors(
    root: &Path,
    toplevel: Option<&Path>,
    args: &CheckArgs,
    staged_only: Option<&HashSet<String>>,
) -> Vec<gitgo_inventory::DetectedVendor> {
    const MAX_SCOPED_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
    const MAX_SCOPED_SOURCE_BYTES: u64 = 64 * 1024;

    let Some(top) = toplevel else {
        return Vec::new();
    };
    let sub = scope_prefix(root, top);
    let (entries, rev_prefix) = if args.staged {
        let Ok(raw) = git_staged_changed_entries(top) else {
            return Vec::new();
        };
        (raw, ":0")
    } else if let Some(base) = args.base.as_deref() {
        let mb = merge_base(top, base).unwrap_or_else(|| base.to_owned());
        let range = format!("{mb}..HEAD");
        let Ok(raw) = git_range_changed_entries(top, &range) else {
            return Vec::new();
        };
        (raw, "HEAD")
    } else {
        return Vec::new();
    };

    let mut pairs: Vec<(String, String)> = entries
        .into_iter()
        .filter_map(|(full, status, is_regular)| {
            if status == 'D' || !is_regular {
                return None;
            }
            let rel = sub
                .as_deref()
                .map_or_else(|| Some(full.clone()), |prefix| within_scope(&full, prefix))?;
            if let Some(staged) = staged_only
                && !staged.contains(&rel)
            {
                return None;
            }
            Some((rel, full))
        })
        .collect();
    if pairs.is_empty() {
        return Vec::new();
    }
    pairs.sort();
    pairs.dedup();

    // Prioritize manifests & lockfiles ahead of source samples so large diffs
    // never starve manifest/lockfile vendor detection behind 400 source files.
    let mut manifest_pairs = Vec::new();
    let mut source_pairs = Vec::new();
    for (rel, full) in pairs {
        let is_manifest_or_lock = lockfile_kind(&rel).is_some()
            || matches!(
                gitgo_inventory::basename(&rel),
                "Cargo.toml"
                    | "package.json"
                    | "pyproject.toml"
                    | "go.mod"
                    | "composer.json"
                    | "Gemfile"
            );
        if is_manifest_or_lock {
            manifest_pairs.push((rel, full));
        } else {
            source_pairs.push((rel, full));
        }
    }

    let mut manifests = Vec::new();
    let mut packages = Vec::new();
    let mut source_samples: Vec<(String, String)> = Vec::new();

    for (rel, full) in manifest_pairs.into_iter().take(100) {
        let spec = format!("{rev_prefix}:{full}");
        let Ok(Blob::Bytes(bytes)) = git_read_blob_limit(top, &spec, MAX_SCOPED_MANIFEST_BYTES)
        else {
            continue;
        };
        if bytes.is_empty() || bytes.contains(&0) {
            continue;
        }
        let text = decode_text_lossy(&bytes).text;
        if let Some(kind) = lockfile_kind(&rel) {
            if let Ok((pkgs, _)) = parse_lockfile_distinct(&rel, &text) {
                packages.extend(pkgs);
            }
            if matches!(kind, LockfileKind::Requirements)
                && let Some(m) = parse_manifest(&rel, &text)
            {
                manifests.push(m);
            }
            continue;
        }
        if let Some(m) = parse_manifest(&rel, &text) {
            manifests.push(m);
        }
    }

    for (rel, full) in source_pairs.into_iter().take(400) {
        if gitgo_sec::is_test_or_fixture_path(&rel) || !is_vendor_source_ext(&rel) {
            continue;
        }
        let spec = format!("{rev_prefix}:{full}");
        let Ok(Blob::Bytes(bytes)) = git_read_blob_limit(top, &spec, MAX_SCOPED_SOURCE_BYTES)
        else {
            continue;
        };
        if bytes.is_empty() || bytes.contains(&0) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let prod = gitgo_sec::strip_rust_cfg_test(&rel, text).into_owned();
        source_samples.push((rel, prod));
    }

    if manifests.is_empty() && packages.is_empty() && source_samples.is_empty() {
        return Vec::new();
    }
    let (deduped_pkgs, _) = dedupe(packages);
    let sample_refs: Vec<(&str, &str)> = source_samples
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_str()))
        .collect();
    detect_vendors(&manifests, &deduped_pkgs, &sample_refs)
}

fn is_vendor_source_ext(rel: &str) -> bool {
    let Some(ext) = std::path::Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
    else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "ts" | "tsx"
            | "mts"
            | "cts"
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
            | "cs"
            | "php"
            | "swift"
            | "ex"
            | "exs"
    )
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
                    if !is_non_suppressible(&hit.rule_code, &hit.detail)
                        && (path_suppressed
                            || (!cs_config.security.allow_patterns.is_empty()
                                && allow_subject_matches_in_lines(
                                    &head_lines,
                                    hit.line,
                                    &cs_config.security.allow_patterns,
                                )))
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

    for (entry, count) in apply_security_allow(&mut findings, &cs_config.security.allow) {
        notes.push(format!(
            "{count} {} allowed by .gitgo/config.toml: {} ({}): {}",
            if count == 1 { "secret" } else { "secrets" },
            entry.path,
            entry.rule,
            entry.reason
        ));
    }

    let blocking = findings
        .iter()
        .filter(|f| f.severity == SecSeverity::Block)
        .count();
    let warnings = warning_count(&findings);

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
        if only_non_suppressible && !is_non_suppressible(&ch.rule_code, &ch.detail) {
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
            &mut notes,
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
            let block = block_comment_state_before(&lines, n.saturating_sub(1));
            return !gate_secret_allowed_with_block(&f.detail, line, prev, block, config);
        }
        // Line-less finding (wrapped multi-line secret or per-file cap overflow):
        // drop only when NO non-allowed line or remaining text still triggers
        // that secret kind.
        let mut block = BlockCommentState::None;
        let mut remaining = String::with_capacity(content.len());
        for (idx, &line) in lines.iter().enumerate() {
            let prev = idx.checked_sub(1).and_then(|i| lines.get(i)).copied();
            if !gate_secret_allowed_with_block(&f.detail, line, prev, block, config) {
                remaining.push_str(line);
            }
            remaining.push('\n');
            block = advance_block_comment_state(line, block);
        }
        gate::text_has_secret_kind(rel, &remaining, &f.detail)
    });
}

/// Whether the user allowed the gate secret described by `detail` on
/// `line` (`prev` is the line before it).
#[cfg(test)]
fn gate_secret_allowed(detail: &str, line: &str, prev: Option<&str>, config: &RepoConfig) -> bool {
    gate_secret_allowed_with_block(detail, line, prev, BlockCommentState::None, config)
}

fn gate_secret_allowed_with_block(
    detail: &str,
    line: &str,
    prev: Option<&str>,
    block: BlockCommentState,
    config: &RepoConfig,
) -> bool {
    if detail.to_ascii_lowercase().contains("private key") {
        return false;
    }
    if gitgo_sec::secrets::has_inline_ignore_directive(line)
        || prev.is_some_and(gitgo_sec::secrets::has_ignore_next_line_directive)
    {
        return true;
    }
    if !config.security.allow_patterns.is_empty()
        && allow_subject_matches_with_block(line, block, &config.security.allow_patterns)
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

/// Drops the secret findings that a `[[security.allow]]` entry covers: the
/// finding's path matches the entry's glob and the rule is the entry's.
/// Private keys and non-suppressible findings are never dropped. Returns each
/// entry that dropped any, with how many.
fn apply_security_allow<'a>(
    findings: &mut Vec<Finding>,
    entries: &'a [gitgo_inventory::config::SecurityAllow],
) -> Vec<(&'a gitgo_inventory::config::SecurityAllow, usize)> {
    let mut counts = vec![0usize; entries.len()];
    if entries.is_empty() {
        return Vec::new();
    }
    findings.retain(|f| {
        let rule = f.rule_code.strip_prefix("sec:").unwrap_or(&f.rule_code);
        let secret_rule = matches!(rule, "secret_content" | "sample_token");
        if !secret_rule
            || f.detail.to_ascii_lowercase().contains("private key")
            || is_non_suppressible(&f.rule_code, &f.detail)
        {
            return true;
        }
        let hit = entries.iter().enumerate().find(|(_, e)| {
            e.rule.strip_prefix("sec:").unwrap_or(&e.rule) == rule
                && is_ignored_path(&f.path, std::slice::from_ref(&e.path))
        });
        match hit {
            Some((i, _)) => {
                counts[i] += 1;
                false
            }
            None => true,
        }
    });
    entries.iter().zip(counts).filter(|(_, c)| *c > 0).collect()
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
    let mut rust_cfg_test_lines: HashMap<String, HashSet<usize>> = HashMap::new();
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
            if !is_non_suppressible(&p.code, &p_detail) {
                continue;
            }
            // Say why the user's ignore_paths did not hide it.
            p_detail.push_str(" (reported even under `ignore_paths`)");
        }
        let parsed_line = parse_line_hint(&p_detail);
        let line = parsed_line.unwrap_or(1);
        // Keep Rust `#[cfg(test)]` parity with `--full`: suppressible gate
        // hits inside unit-test blocks are ignored while non-suppressible rules
        // (PEM private keys, BiDi Trojan Source, conflict markers, NUL bytes)
        // always stay blocking.
        if !is_non_suppressible(&p.code, &p_detail)
            && std::path::Path::new(&path)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
            && let Some(line_no) = parsed_line
            && is_rust_cfg_test_line(
                &mut rust_cfg_test_lines,
                &mut const_eval_cache,
                root,
                git_top,
                &path,
                &repo_rel,
                args,
                line_no,
            )
        {
            continue;
        }
        if !is_non_suppressible(&p.code, &p_detail)
            && !config.security.allow_patterns.is_empty()
            && let Some(line_no) = parsed_line
            && let Some(text) =
                read_gate_file_text(&mut const_eval_cache, root, git_top, &path, &repo_rel, args)
            && allow_subject_matches_in_text(text, line_no, &config.security.allow_patterns)
        {
            continue;
        }
        let sev = match p.severity {
            GateSeverity::Block => SecSeverity::Block,
            GateSeverity::Warn => SecSeverity::Warn,
        };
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

/// Returns true if `text` contains a lone `\r` (not followed by `\n`), which
/// causes `gitgo-merge::gate::split_lines` and `str::lines()` to assign
/// different line numbers. Fail-closed when present.
fn has_lone_cr(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
}

/// Returns whether 1-based `line_no` in a Rust source file is *entirely* inside
/// a stripped `#[cfg(test)]` item/module, cached per file path.
///
/// Fail-closed against two bypass vectors:
/// 1. Same-line production + `#[cfg(test)]` items (`pub fn evil() {} #[cfg(test)] const _: () = ();`):
///    a line is only marked test-only when `clean_line.trim().is_empty()`.
/// 2. Lone `\r` line-number shifts vs `gate::split_lines`: returns `false` for
///    any file containing lone `\r`.
#[allow(
    clippy::too_many_arguments,
    reason = "shares the lazy gate text cache with allow_patterns and const_eval checks"
)]
fn is_rust_cfg_test_line(
    stripped_cache: &mut HashMap<String, HashSet<usize>>,
    text_cache: &mut HashMap<String, Option<String>>,
    root: &Path,
    git_top: &Path,
    path: &str,
    repo_rel: &str,
    args: &CheckArgs,
    line_no: usize,
) -> bool {
    if !stripped_cache.contains_key(repo_rel) {
        let mut blanked = HashSet::new();
        if let Some(text) = read_gate_file_text(text_cache, root, git_top, path, repo_rel, args)
            && !has_lone_cr(text)
            && let std::borrow::Cow::Owned(stripped) = gitgo_sec::strip_rust_cfg_test(path, text)
        {
            let stripped_lines: Vec<&str> = stripped.lines().collect();
            for (idx, raw) in text.lines().enumerate() {
                let clean_line = stripped_lines.get(idx).copied().unwrap_or("");
                if clean_line != raw && clean_line.trim().is_empty() {
                    blanked.insert(idx + 1);
                }
            }
        }
        stripped_cache.insert(repo_rel.to_owned(), blanked);
    }
    stripped_cache
        .get(repo_rel)
        .is_some_and(|set| set.contains(&line_no))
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

#[derive(Debug, Clone, Copy)]
struct TreeScanLimits {
    max_files: usize,
    max_generated_files: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeFileScan {
    Skipped,
    ScannedNormal,
    ScannedGenerated,
}

/// Walks the files under `root`, and in a git repository also the tracked
/// files `.gitignore` hides, for the secret, SQL migration and infra config
/// checks (with `--full` or outside a git repository, the code rules plus
/// symlink/path/conflict-marker/`.gitmodules` checks so full and non-git scans
/// are a true superset of working-tree checks). Returns how many files it read;
/// files it could not read in full come back as a warning.
#[allow(
    clippy::too_many_arguments,
    reason = "delegates tree-walk parameters with default file caps"
)]
fn scan_tree(
    root: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
    git_root: Option<&Path>,
    sub_prefix: Option<&str>,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) -> Result<usize, CliError> {
    scan_tree_with_limits(
        root,
        args,
        config,
        git_root,
        sub_prefix,
        seen,
        findings,
        notes,
        TreeScanLimits {
            max_files: MAX_SECURITY_FILES,
            max_generated_files: MAX_GENERATED_SECURITY_FILES,
        },
    )
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass walk + tracked-file backfill with full-mode symlink, path, and node_modules checks"
)]
fn scan_tree_with_limits(
    root: &Path,
    args: &CheckArgs,
    config: &RepoConfig,
    git_root: Option<&Path>,
    sub_prefix: Option<&str>,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    notes: &mut Vec<String>,
    limits: TreeScanLimits,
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
        .sort_by_file_name(std::ffi::OsStr::cmp)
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
    let mut generated: Vec<String> = Vec::new();
    let mut capped = false;
    let mut visited = 0usize;
    let mut generated_visited = 0usize;
    let mut nm_count = 0usize;
    let mut pending_files: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            // Flush buffered regular files BEFORE handling a symlink so symlinks
            // later in walk order can never preempt or starve earlier regular files.
            if !pending_files.is_empty() {
                scan_tree_candidates_parallel(
                    &pending_files,
                    sub_prefix,
                    full_rules,
                    config,
                    limits,
                    &mut visited,
                    &mut generated_visited,
                    &mut capped,
                    seen,
                    findings,
                    &mut too_large,
                    &mut generated,
                );
                pending_files.clear();
                if capped {
                    break;
                }
            }
            if full_rules && let Ok(rel_path) = entry.path().strip_prefix(root) {
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                traversed.insert(rel.clone());
                let repo_rel = to_repo_rel(sub_prefix, &rel);
                let suppressed = is_path_ignored(&rel, &repo_rel, &config.security.ignore_paths)
                    || is_path_ignored(&rel, &repo_rel, &config.security.full_scan_ignore_paths);
                if !suppressed && visited >= limits.max_files {
                    capped = true;
                    break;
                }
                check_full_path_rules(&rel, &repo_rel, suppressed, seen, findings);
                check_full_symlink(&rel, &repo_rel, entry.path(), suppressed, seen, findings);
                if suppressed {
                    if generated_visited < limits.max_generated_files {
                        generated_visited += 1;
                    }
                } else if visited < limits.max_files {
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
        let repo_rel = to_repo_rel(sub_prefix, &rel);
        let suppressed = is_path_ignored(&rel, &repo_rel, &config.security.ignore_paths)
            || is_path_ignored(&rel, &repo_rel, &config.security.full_scan_ignore_paths);
        pending_files.push((rel, entry.path().to_path_buf(), suppressed));
        if pending_files.len() >= 128 {
            scan_tree_candidates_parallel(
                &pending_files,
                sub_prefix,
                full_rules,
                config,
                limits,
                &mut visited,
                &mut generated_visited,
                &mut capped,
                seen,
                findings,
                &mut too_large,
                &mut generated,
            );
            pending_files.clear();
            if capped {
                break;
            }
        }
    }

    if !pending_files.is_empty() && !capped {
        scan_tree_candidates_parallel(
            &pending_files,
            sub_prefix,
            full_rules,
            config,
            limits,
            &mut visited,
            &mut generated_visited,
            &mut capped,
            seen,
            findings,
            &mut too_large,
            &mut generated,
        );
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
                    if suppressed {
                        if generated_visited < limits.max_generated_files {
                            generated_visited += 1;
                        }
                    } else if visited < limits.max_files {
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
                if !suppressed && visited >= limits.max_files {
                    capped = true;
                    break;
                }
                match scan_tree_file(
                    &rel,
                    &abs,
                    sub_prefix,
                    full_rules,
                    generated_visited < limits.max_generated_files,
                    config,
                    seen,
                    findings,
                    &mut too_large,
                    &mut generated,
                ) {
                    TreeFileScan::Skipped => {}
                    TreeFileScan::ScannedNormal => visited += 1,
                    TreeFileScan::ScannedGenerated => generated_visited += 1,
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
            let suppressed = is_path_ignored(&rel, &repo_rel, &config.security.ignore_paths)
                || is_path_ignored(&rel, &repo_rel, &config.security.full_scan_ignore_paths);
            if !suppressed && visited >= limits.max_files {
                capped = true;
                break;
            }
            match scan_tree_file(
                &rel,
                &abs,
                sub_prefix,
                full_rules,
                generated_visited < limits.max_generated_files,
                config,
                seen,
                findings,
                &mut too_large,
                &mut generated,
            ) {
                TreeFileScan::Skipped => {}
                TreeFileScan::ScannedNormal => visited += 1,
                TreeFileScan::ScannedGenerated => generated_visited += 1,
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
    push_generated_notes(&generated, config, notes);
    Ok(visited + generated_visited)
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
        let raw_utf8_fallback = matches!(
            decoded.encoding,
            TextEncoding::Utf16Le | TextEncoding::Utf16Be
        )
        .then(|| {
            let tail = if has_utf16_bom { &bytes[2..] } else { bytes };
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
        let decoded = decode_text_lossy(bytes);
        let raw_utf8_fallback = matches!(
            decoded.encoding,
            TextEncoding::Utf16Le | TextEncoding::Utf16Be
        )
        .then(|| String::from_utf8_lossy(bytes).into_owned());
        return ScannedContent::Text {
            text: decoded.text,
            raw_utf8_fallback,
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

struct TreeFileResult {
    outcome: TreeFileScan,
    findings: Vec<Finding>,
    too_large: Vec<String>,
    generated: Vec<String>,
}

/// Scans collected tree-walk files in bounded parallel batches, merging
/// results in exact walk order so file caps, generated-file caps, and finding
/// ordering stay 100% deterministic.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "bounded parallel fan-out preserving deterministic file-cap and generated-cap accounting"
)]
fn scan_tree_candidates_parallel(
    candidates: &[(String, PathBuf, bool)],
    sub_prefix: Option<&str>,
    full_rules: bool,
    config: &RepoConfig,
    limits: TreeScanLimits,
    visited: &mut usize,
    generated_visited: &mut usize,
    capped: &mut bool,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    too_large: &mut Vec<String>,
    generated: &mut Vec<String>,
) {
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 8);
    let mut cursor = 0usize;
    while cursor < candidates.len() {
        let rem_normal = limits.max_files.saturating_sub(*visited);
        if rem_normal == 0 {
            if candidates[cursor..]
                .iter()
                .any(|(_, _, suppressed)| !*suppressed)
            {
                *capped = true;
            }
            // Still drain leading suppressed entries before the first normal entry if any.
            let mut end = cursor;
            while end < candidates.len() && candidates[end].2 {
                end += 1;
            }
            if end == cursor {
                break;
            }
            for (rel, abs, _) in &candidates[cursor..end] {
                match scan_tree_file(
                    rel,
                    abs,
                    sub_prefix,
                    full_rules,
                    *generated_visited < limits.max_generated_files,
                    config,
                    seen,
                    findings,
                    too_large,
                    generated,
                ) {
                    TreeFileScan::Skipped => {}
                    TreeFileScan::ScannedNormal => *visited += 1,
                    TreeFileScan::ScannedGenerated => *generated_visited += 1,
                }
            }
            cursor = end;
            if cursor < candidates.len() {
                *capped = true;
                break;
            }
            continue;
        }

        // Build a chunk whose normal count <= rem_normal and whose suppressed
        // count (when still under max_generated_files) <= rem_gen so every
        // file's `scan_generated_content` decision matches serial execution.
        let rem_gen = limits
            .max_generated_files
            .saturating_sub(*generated_visited);
        let allow_gen = rem_gen > 0;
        let mut normal_in_chunk = 0usize;
        let mut gen_in_chunk = 0usize;
        let mut end = cursor;
        while end < candidates.len() && end - cursor < 256 {
            let suppressed = candidates[end].2;
            if suppressed {
                if allow_gen && gen_in_chunk >= rem_gen {
                    break;
                }
                gen_in_chunk += 1;
            } else {
                if normal_in_chunk >= rem_normal {
                    break;
                }
                normal_in_chunk += 1;
            }
            end += 1;
        }
        let chunk = &candidates[cursor..end];
        cursor = end;

        let chunk_workers = workers.min(chunk.len());
        let results: Vec<TreeFileResult> = if chunk_workers <= 1 {
            chunk
                .iter()
                .map(|(rel, abs, _)| {
                    let mut local_seen = HashSet::new();
                    let mut local_findings = Vec::new();
                    let mut local_too_large = Vec::new();
                    let mut local_generated = Vec::new();
                    let outcome = scan_tree_file(
                        rel,
                        abs,
                        sub_prefix,
                        full_rules,
                        allow_gen,
                        config,
                        &mut local_seen,
                        &mut local_findings,
                        &mut local_too_large,
                        &mut local_generated,
                    );
                    TreeFileResult {
                        outcome,
                        findings: local_findings,
                        too_large: local_too_large,
                        generated: local_generated,
                    }
                })
                .collect()
        } else {
            let next = AtomicUsize::new(0);
            let mut indexed: Vec<(usize, TreeFileResult)> = Vec::with_capacity(chunk.len());
            std::thread::scope(|s| {
                let next = &next;
                let handles: Vec<_> = (0..chunk_workers)
                    .map(|_| {
                        s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx = next.fetch_add(1, Ordering::Relaxed);
                                if idx >= chunk.len() {
                                    break;
                                }
                                let (ref rel, ref abs, _) = chunk[idx];
                                let mut local_seen = HashSet::new();
                                let mut local_findings = Vec::new();
                                let mut local_too_large = Vec::new();
                                let mut local_generated = Vec::new();
                                let outcome = scan_tree_file(
                                    rel,
                                    abs,
                                    sub_prefix,
                                    full_rules,
                                    allow_gen,
                                    config,
                                    &mut local_seen,
                                    &mut local_findings,
                                    &mut local_too_large,
                                    &mut local_generated,
                                );
                                local.push((
                                    idx,
                                    TreeFileResult {
                                        outcome,
                                        findings: local_findings,
                                        too_large: local_too_large,
                                        generated: local_generated,
                                    },
                                ));
                            }
                            local
                        })
                    })
                    .collect();
                for handle in handles {
                    match handle.join() {
                        Ok(part) => indexed.extend(part),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            });
            indexed.sort_by_key(|(idx, _)| *idx);
            indexed.into_iter().map(|(_, r)| r).collect()
        };

        for res in results {
            for f in res.findings {
                push_unique_finding(seen, findings, f);
            }
            too_large.extend(res.too_large);
            generated.extend(res.generated);
            match res.outcome {
                TreeFileScan::Skipped => {}
                TreeFileScan::ScannedNormal => *visited += 1,
                TreeFileScan::ScannedGenerated => *generated_visited += 1,
            }
        }
    }
}

/// Checks one file of the tree walk, distinguishing normal source files from
/// suppressed generated/ignored files so generated output uses its own bounded
/// cap and cannot starve normal source scanning.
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
    scan_generated_content: bool,
    config: &RepoConfig,
    seen: &mut HashSet<(String, String, usize, String)>,
    findings: &mut Vec<Finding>,
    too_large: &mut Vec<String>,
    generated: &mut Vec<String>,
) -> TreeFileScan {
    let repo_rel = to_repo_rel(sub_prefix, rel);
    let is_gitmodules = !repo_rel.contains(['/', '\\']) && pathname::is_dot_gitmodules(&repo_rel);
    let ignored = is_path_ignored(rel, &repo_rel, &config.security.ignore_paths);
    let suppressed =
        ignored || is_path_ignored(rel, &repo_rel, &config.security.full_scan_ignore_paths);
    if full_rules {
        check_full_path_rules(rel, &repo_rel, suppressed, seen, findings);
    }
    if suppressed && !scan_generated_content && !is_gitmodules {
        if !ignored {
            generated.push(rel.to_owned());
        }
        return TreeFileScan::Skipped;
    }
    let Ok(meta) = std::fs::symlink_metadata(abs) else {
        return TreeFileScan::Skipped;
    };
    if !meta.is_file() || meta.len() == 0 {
        return TreeFileScan::Skipped;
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
        } else if suppressed && !ignored && file_starts_as_text(abs) {
            generated.push(rel.to_owned());
        }
        return TreeFileScan::Skipped;
    }
    let Ok(bytes) = std::fs::read(abs) else {
        return TreeFileScan::Skipped;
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
        ScannedContent::Binary => return TreeFileScan::Skipped,
    };
    if suppressed && !ignored {
        // Only the generated-output defaults (or a repo list) hid this non-empty,
        // non-binary file: say so.
        generated.push(rel.to_owned());
    }

    if suppressed {
        collect_non_suppressible_extra_findings(rel, &content, true, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_non_suppressible_extra_findings(rel, raw, true, seen, findings);
        }
    } else {
        collect_extra_findings(rel, &content, config, seen, findings);
        if let Some(ref raw) = raw_fallback {
            collect_extra_findings(rel, raw, config, seen, findings);
        }
    }

    if full_rules || suppressed {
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
    if suppressed {
        TreeFileScan::ScannedGenerated
    } else {
        TreeFileScan::ScannedNormal
    }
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
    // Always enforce non-suppressible rules (BiDi Trojan Source, embedded NUL,
    // PEM private keys, conflict markers) inside stripped Rust `#[cfg(test)]`
    // blocks without re-running every regex over already-scanned production lines.
    if matches!(scan_text, std::borrow::Cow::Owned(_)) {
        let raw_lines: Vec<&str> = text.lines().collect();
        let candidate_lines: Vec<(usize, &str, bool)> = raw_lines
            .iter()
            .enumerate()
            .filter_map(|(i, raw)| {
                let stripped = lines.get(i).copied().unwrap_or("");
                (stripped != *raw && may_trigger_non_suppressible_line(raw)).then_some((
                    i + 1,
                    *raw,
                    true,
                ))
            })
            .collect();
        if !candidate_lines.is_empty() {
            let raw_hits =
                security_gate::scan_lines_with_policy(rel, candidate_lines, &[], true, false);
            push_full_security_hits(raw_hits, &raw_lines, true, config, seen, findings);
        }
    }
}

/// Fast byte-level pre-filter for stripped `#[cfg(test)]` lines: returns true
/// if `line` could match any line-content rule in [`is_non_suppressible`]
/// (`sec:bidi_trojan`, `sec:nul_content`, `conflict_markers`, or PEM private keys).
fn may_trigger_non_suppressible_line(line: &str) -> bool {
    !line.is_ascii()
        || line.contains('\0')
        || line.contains("<<<<<<<")
        || line.contains("=======")
        || line.contains(">>>>>>>")
        || contains_ascii_case_insensitive(line.as_bytes(), b"private key")
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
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
        if only_non_suppressible && !is_non_suppressible(&ch.rule_code, &ch.detail) {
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
        if !is_non_suppressible(&ch.rule_code, &ch.detail)
            && !config.security.allow_patterns.is_empty()
            && allow_subject_matches_in_lines(lines, ch.line, &config.security.allow_patterns)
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
struct WtFileOutcome {
    rel: String,
    scanned: bool,
    too_large: bool,
    content_for_gate_filter: Option<String>,
    findings: Vec<Finding>,
}

#[allow(
    clippy::too_many_lines,
    reason = "handles scoped dirty files, non-UTF-8 Unix paths, parallel content scan, and 512 KiB..4 MiB gate allowlist filtering"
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
    let mut eligible: Vec<(String, PathBuf, u64)> = Vec::new();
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
        eligible.push((rel, abs, meta.len()));
    }

    // Track files that already have a gate secret so workers only retain
    // content for `drop_allowed_gate_secrets` when needed.
    let gate_secret_paths: HashSet<String> = findings
        .iter()
        .filter(|f| is_gate_secret(f))
        .map(|f| f.path.clone())
        .collect();

    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 8);
    let mut scanned = 0usize;
    let mut capped = false;
    let mut too_large = Vec::new();
    let mut cursor = 0usize;

    while cursor < eligible.len() {
        let rem = MAX_SECURITY_FILES.saturating_sub(scanned);
        if rem == 0 {
            capped = true;
            break;
        }
        let chunk_len = rem.min(256).min(eligible.len() - cursor);
        let chunk = &eligible[cursor..cursor + chunk_len];
        cursor += chunk_len;

        let scan_one = |rel: &str, abs: &Path, len: u64| -> WtFileOutcome {
            let needs_gate_filter = gate_secret_paths.contains(&sanitize_output_text(rel));
            if len > MAX_SCAN_FILE_BYTES {
                let is_text = file_starts_as_text(abs);
                let content_for_gate_filter = if len <= gate::MAX_TEXT
                    && needs_gate_filter
                    && let Ok(bytes) = read_file_bounded(abs, gate::MAX_TEXT)
                    && let ScannedContent::Text { text, .. }
                    | ScannedContent::EmbeddedNul { stripped: text, .. } =
                        decode_scannable_bytes(rel, &bytes)
                {
                    Some(text)
                } else {
                    None
                };
                return WtFileOutcome {
                    rel: rel.to_owned(),
                    scanned: false,
                    too_large: is_text,
                    content_for_gate_filter,
                    findings: Vec::new(),
                };
            }
            let Ok(bytes) = std::fs::read(abs) else {
                return WtFileOutcome {
                    rel: rel.to_owned(),
                    scanned: false,
                    too_large: false,
                    content_for_gate_filter: None,
                    findings: Vec::new(),
                };
            };
            let mut local_seen = HashSet::new();
            let mut local_findings = Vec::new();
            let (content, raw_fallback) = match decode_scannable_bytes(rel, &bytes) {
                ScannedContent::Text {
                    text,
                    raw_utf8_fallback,
                } => (text, raw_utf8_fallback),
                ScannedContent::EmbeddedNul { nul_line, stripped } => {
                    push_nul_content_finding(rel, nul_line, &mut local_seen, &mut local_findings);
                    (stripped, None)
                }
                ScannedContent::Binary => {
                    return WtFileOutcome {
                        rel: rel.to_owned(),
                        scanned: false,
                        too_large: false,
                        content_for_gate_filter: None,
                        findings: Vec::new(),
                    };
                }
            };
            collect_extra_findings(rel, &content, config, &mut local_seen, &mut local_findings);
            if let Some(ref raw) = raw_fallback {
                collect_extra_findings(rel, raw, config, &mut local_seen, &mut local_findings);
            }
            WtFileOutcome {
                rel: rel.to_owned(),
                scanned: true,
                too_large: false,
                content_for_gate_filter: needs_gate_filter.then_some(content),
                findings: local_findings,
            }
        };

        let chunk_workers = workers.min(chunk.len());
        let outcomes: Vec<WtFileOutcome> = if chunk_workers <= 1 {
            chunk
                .iter()
                .map(|(rel, abs, len)| scan_one(rel, abs, *len))
                .collect()
        } else {
            let next = AtomicUsize::new(0);
            let mut indexed: Vec<(usize, WtFileOutcome)> = Vec::with_capacity(chunk.len());
            std::thread::scope(|s| {
                let next = &next;
                let scan_one = &scan_one;
                let handles: Vec<_> = (0..chunk_workers)
                    .map(|_| {
                        s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx = next.fetch_add(1, Ordering::Relaxed);
                                if idx >= chunk.len() {
                                    break;
                                }
                                let (ref rel, ref abs, len) = chunk[idx];
                                local.push((idx, scan_one(rel, abs, len)));
                            }
                            local
                        })
                    })
                    .collect();
                for handle in handles {
                    match handle.join() {
                        Ok(part) => indexed.extend(part),
                        Err(payload) => std::panic::resume_unwind(payload),
                    }
                }
            });
            indexed.sort_by_key(|(idx, _)| *idx);
            indexed.into_iter().map(|(_, o)| o).collect()
        };

        for out in outcomes {
            if out.too_large {
                too_large.push(out.rel.clone());
            }
            if let Some(ref text) = out.content_for_gate_filter {
                drop_allowed_gate_secrets(&out.rel, text, config, findings);
            }
            for f in out.findings {
                push_unique_finding(seen, findings, f);
            }
            if out.scanned {
                scanned += 1;
            }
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

/// Coverage note for files hidden only by the generated-output defaults (or a
/// repo's `full_scan_ignore_paths`): emitted in `report.notes` rather than as
/// a warning finding so `--fail-on warn` does not fail on generated output.
fn push_generated_notes(generated: &[String], config: &RepoConfig, notes: &mut Vec<String>) {
    if generated.is_empty() {
        return;
    }
    let mut sorted: Vec<&str> = generated.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let shown: Vec<&str> = sorted.iter().copied().take(MAX_DROPPED_SAMPLES).collect();
    let using_defaults = config
        .security
        .full_scan_ignore_paths
        .iter()
        .map(String::as_str)
        .eq(gitgo_inventory::config::DEFAULT_FULL_SCAN_IGNORE_PATHS
            .iter()
            .copied());
    let source = if using_defaults {
        "generated-output defaults"
    } else {
        "full_scan_ignore_paths in .gitgo/config.toml"
    };
    let mut detail = format!(
        "{} not content-scanned ({source}): {}",
        plural(sorted.len(), "file was", "files were"),
        shown.join(", ")
    );
    let more = sorted.len().saturating_sub(shown.len());
    if more > 0 {
        let _ = write!(detail, ", and {more} more");
    }
    if using_defaults {
        detail.push_str("; set full_scan_ignore_paths = [] in .gitgo/config.toml to scan them");
    }
    notes.push(detail);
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
    let scan_opts = gitgo_sec::ScanOptions {
        infra: gitgo_sec::InfraScanOptions {
            migration_dirs: config.security.migration_dirs.clone(),
            rls_helpers: config.security.rls_helpers.clone(),
        },
    };
    for hit in gitgo_sec::scan_extra_with_options(rel, content, &scan_opts) {
        let enabled = match hit.pattern_key.as_str() {
            "secret_content" => config.security.secrets,
            "sql_migration_safety" => config.security.sql_migrations,
            "infra_config" => config.security.infra_config,
            _ => true,
        };
        if !enabled {
            continue;
        }
        if !is_non_suppressible(&hit.rule_code, &hit.detail)
            && !config.security.allow_patterns.is_empty()
            && allow_subject_matches_in_lines(&lines, hit.line, &config.security.allow_patterns)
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

fn is_non_suppressible(code: &str, detail: &str) -> bool {
    matches!(
        code,
        "sec:bidi_trojan"
            | "sec:nul_content"
            | "conflict_markers"
            | "secret_path"
            | "git_path"
            | "jj_path"
            | "gitmodules"
            | "symlink_escape"
            | "short_name"
            | "submodule_config"
            | "merge_attribute"
            | "ci_change"
            | "secret_in_history"
            | "secret_in_message"
            | "not_scanned"
    ) || (matches!(code, "sec:secret_content" | "secret_content")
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
    let keep_hook_index = args.contains(&"--cached");
    let out = safe_git_command_with_index(root, keep_hook_index)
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
    let keep_hook_index = spec.starts_with(':');
    // Check type and byte size first so large binaries or symlinks are skipped without reading them.
    let meta = safe_git_command_with_index(root, keep_hook_index)
        .args(["cat-file", "-t", spec])
        .output()
        .map_err(|e| CliError::Git(format!("could not inspect git object: {e}")))?;
    if !meta.status.success() || String::from_utf8_lossy(&meta.stdout).trim() != "blob" {
        return Ok(Blob::Missing);
    }
    let sz = safe_git_command_with_index(root, keep_hook_index)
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
    let out = safe_git_command_with_index(root, keep_hook_index)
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
    let keep_hook_index = spec.starts_with(':');
    let Ok(mut child) = safe_git_command_with_index(root, keep_hook_index)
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
        } else if p[i - 1] == '/'
            && i >= 3
            && p[i - 2] == '*'
            && p[i - 3] == '*'
            && (i == 3 || p[i - 4] == '/')
        {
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
            } else if p[i - 1] == '/'
                && i >= 3
                && p[i - 2] == '*'
                && p[i - 3] == '*'
                && (i == 3 || p[i - 4] == '/')
            {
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

const KNOWN_URL_SCHEMES: &[&str] = &[
    "http",
    "https",
    "ws",
    "wss",
    "ftp",
    "ftps",
    "file",
    "ssh",
    "sftp",
    "git",
    "git+http",
    "git+https",
    "git+ssh",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "sqlite",
    "mssql",
    "sqlserver",
    "oracle",
    "cockroachdb",
    "clickhouse",
    "jdbc",
    "redis",
    "rediss",
    "mongodb",
    "mongodb+srv",
    "amqp",
    "amqps",
    "nats",
    "kafka",
    "neo4j",
    "neo4j+s",
    "bolt",
    "bolt+s",
    "s3",
    "gs",
    "az",
    "abfs",
    "abfss",
    "hdfs",
    "ldap",
    "ldaps",
    "mailto",
    "urn",
    "data",
    "grpc",
    "grpcs",
    "docker",
    "oci",
    "tcp",
    "udp",
    "unix",
    "tls",
    "ssl",
    "smtp",
    "smtps",
    "imap",
    "imaps",
    "pop3",
    "pop3s",
    "smb",
    "nfs",
    "dav",
    "davs",
    "svn",
    "hg",
    "vault",
    "consul",
    "etcd",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EscapeMode {
    /// Raw delimiters for backticks, single quotes, `r"..."`, and triple quotes
    /// (Go, Rust, TOML, Kotlin, Shell).
    Raw,
    /// Backslash-escaped delimiters and JS `${...}` template interpolation
    /// (JS/TS, Python, C, Java).
    Escaped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockCommentState {
    None,
    CStyle,
    Html,
}

enum CommentTokenStep {
    None,
    Continue(usize),
    Stop(BlockCommentState),
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn next_char_len(s: &str, idx: usize) -> usize {
    s[idx..].chars().next().map_or(0, char::len_utf8)
}

/// True if `line[start + 1..]` has an unescaped closing single quote `'`.
/// Prevents Rust lifetimes (`'static`) or lone apostrophes from entering
/// single-quoted string mode and hiding a trailing comment.
fn has_closing_single_quote(line: &str, start: usize, mode: EscapeMode) -> bool {
    let bytes = line.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if mode == EscapeMode::Escaped && i + 1 < bytes.len() => {
                i += 1 + next_char_len(line, i + 1);
            }
            b'\'' => return true,
            _ => i += 1,
        }
    }
    false
}

/// Match a Rust raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) at
/// `start`, returning the byte index immediately after its closing delimiter.
fn match_rust_raw_string(line: &str, start: usize, mode: EscapeMode) -> Option<usize> {
    let bytes = line.as_bytes();
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let prefix_len = match bytes[start] {
        b'r' => 1,
        b'b' | b'c' if bytes.get(start + 1) == Some(&b'r') => 2,
        _ => return None,
    };
    let mut hashes = 0usize;
    while bytes.get(start + prefix_len + hashes) == Some(&b'#') {
        hashes += 1;
    }
    let open_quote = start + prefix_len + hashes;
    if bytes.get(open_quote) != Some(&b'"') {
        return None;
    }
    // Leave Python `r"""..."""` to the triple-quote scanner.
    if hashes == 0 && (mode == EscapeMode::Escaped || bytes[open_quote..].starts_with(b"\"\"\"")) {
        return None;
    }
    let mut j = open_quote + 1;
    while j < bytes.len() {
        if bytes[j] == b'"'
            && j + 1 + hashes <= bytes.len()
            && bytes[j + 1..j + 1 + hashes].iter().all(|&b| b == b'#')
        {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    None
}

/// Match a Python/TOML/Kotlin triple-quoted string (`"""..."""` or `'''...'''`)
/// starting at `start`, returning the byte index after the closing triple quote.
fn find_triple_quote_end(line: &str, start: usize, q: u8, mode: EscapeMode) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut j = start + 3;
    while j < bytes.len() {
        if mode == EscapeMode::Escaped && bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 1 + next_char_len(line, j + 1);
            continue;
        }
        if bytes[j] == q && bytes.get(j + 1) == Some(&q) && bytes.get(j + 2) == Some(&q) {
            return Some(j + 3);
        }
        j += 1;
    }
    None
}

/// Consume a non-backtick string literal starting at `start`, returning
/// `(end_index, was_closed)`.
fn skip_non_backtick_string(line: &str, start: usize, mode: EscapeMode) -> Option<(usize, bool)> {
    if let Some(end) = match_rust_raw_string(line, start, mode) {
        return Some((end, true));
    }
    let bytes = line.as_bytes();
    let b = bytes[start];
    if (b == b'"' || b == b'\'')
        && bytes[start..].starts_with(&[b, b, b])
        && let Some(end) = find_triple_quote_end(line, start, b, mode)
    {
        return Some((end, true));
    }
    let allow_escape = match b {
        b'"' => true,
        b'\'' if has_closing_single_quote(line, start, mode) => mode == EscapeMode::Escaped,
        _ => return None,
    };
    let mut j = start + 1;
    while j < bytes.len() {
        if allow_escape && bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 1 + next_char_len(line, j + 1);
            continue;
        }
        if bytes[j] == b {
            return Some((j + 1, true));
        }
        j += 1;
    }
    Some((bytes.len(), false))
}

/// If `colon_idx` points to `://` preceded by a known URL scheme at a token
/// boundary and followed by non-whitespace URL content, return the end of the
/// unquoted URL run.
fn url_run_end(line: &str, colon_idx: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if !bytes[colon_idx..].starts_with(b"://") {
        return None;
    }
    let mut scheme_start = colon_idx;
    while scheme_start > 0 {
        let prev = bytes[scheme_start - 1];
        if prev.is_ascii_alphanumeric() || matches!(prev, b'+' | b'-' | b'.') {
            scheme_start -= 1;
        } else {
            break;
        }
    }
    if scheme_start > 0
        && (is_ident_byte(bytes[scheme_start - 1]) || bytes[scheme_start - 1] == b'.')
    {
        return None;
    }
    let scheme = &line[scheme_start..colon_idx];
    if !KNOWN_URL_SCHEMES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    let mut j = colon_idx + 3;
    while bytes.get(j) == Some(&b'/') {
        j += 1;
    }
    let first = *bytes.get(j)?;
    if first.is_ascii_whitespace()
        || matches!(
            first,
            b'"' | b'\'' | b'`' | b';' | b',' | b')' | b']' | b'}' | b'<' | b'>'
        )
    {
        return None;
    }
    while j < bytes.len() {
        let c = bytes[j];
        if c.is_ascii_whitespace()
            || matches!(
                c,
                b'"' | b'\'' | b'`' | b';' | b',' | b')' | b']' | b'}' | b'<' | b'>'
            )
            || bytes[j..].starts_with(b"/*")
            || bytes[j..].starts_with(b"*/")
            || bytes[j..].starts_with(b"<!--")
            || bytes[j..].starts_with(b"-->")
        {
            break;
        }
        j += 1;
    }
    Some(j)
}

/// True if `/` after `out` + `seg` can begin a JS regex literal rather than division.
fn can_start_regex(out: &str, seg: &str) -> bool {
    let prefix = if seg.trim_end().is_empty() {
        out.trim_end()
    } else {
        seg.trim_end()
    };
    let Some(&last) = prefix.as_bytes().last() else {
        return true;
    };
    if matches!(
        last,
        b'=' | b'('
            | b','
            | b':'
            | b';'
            | b'!'
            | b'?'
            | b'['
            | b'{'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'+'
            | b'-'
            | b'*'
            | b'%'
            | b'<'
            | b'>'
            | b'/'
    ) {
        return true;
    }
    if last.is_ascii_alphabetic() {
        let bytes = prefix.as_bytes();
        let mut start = bytes.len();
        while start > 0 && is_ident_byte(bytes[start - 1]) {
            start -= 1;
        }
        if start > 0 && bytes[start - 1] == b'.' {
            return false;
        }
        return matches!(
            &prefix[start..],
            "return"
                | "case"
                | "throw"
                | "in"
                | "of"
                | "typeof"
                | "void"
                | "delete"
                | "yield"
                | "await"
                | "new"
                | "else"
                | "do"
        );
    }
    false
}

/// Scan a JS regex literal `/.../` starting at `start` (respecting `\/` and `[...]`).
/// Rejects slash-bounded spans containing an unbracketed comment marker when no
/// quote appears inside, so `.env` paths like `/val # comment /` stay strippable.
fn find_regex_literal_end(line: &str, start: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes.get(start) != Some(&b'/') {
        return None;
    }
    if matches!(bytes.get(start + 1), None | Some(b'/' | b'*')) {
        return None;
    }
    let mut j = start + 1;
    let mut in_class = false;
    let mut has_quote = false;
    let mut has_comment_marker = false;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'\\' && j + 1 < bytes.len() {
            j += 1 + next_char_len(line, j + 1);
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            has_quote = true;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            j += 1;
            continue;
        }
        if b == b'[' {
            in_class = true;
            j += 1;
            continue;
        }
        if b == b'/' {
            if !has_quote && has_comment_marker {
                return None;
            }
            return Some(j + 1);
        }
        if b == b'#'
            || bytes[j..].starts_with(b"--")
            || bytes[j..].starts_with(b"<!--")
            || bytes[j..].starts_with(b"/*")
        {
            has_comment_marker = true;
        }
        j += 1;
    }
    None
}

/// True only for standalone language names `C#` or `F#` not followed by
/// identifier or comment prose.
fn is_standalone_lang_sharp(bytes: &[u8], hash_idx: usize) -> bool {
    if hash_idx == 0 || !matches!(bytes[hash_idx - 1], b'C' | b'F') {
        return false;
    }
    if hash_idx >= 2 && is_ident_byte(bytes[hash_idx - 2]) {
        return false;
    }
    bytes
        .get(hash_idx + 1)
        .is_none_or(|&next| matches!(next, b',' | b';' | b')' | b']' | b'}'))
}

/// Earliest `*/` (before any `/*`) or `-->` (before any `<!--`) in `line`.
fn find_leading_block_closer(line: &str) -> Option<usize> {
    let c_closer = line
        .find("*/")
        .filter(|&pos| !line[..pos].contains("/*"))
        .map(|pos| pos + 2);
    let html_closer = line
        .find("-->")
        .filter(|&pos| !line[..pos].contains("<!--"))
        .map(|pos| pos + 3);
    match (c_closer, html_closer) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn step_comment_token(
    line: &str,
    i: usize,
    seg_start: &mut usize,
    out: &mut String,
) -> CommentTokenStep {
    let bytes = line.as_bytes();
    let b = bytes[i];
    if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
        out.clear();
        out.push(' ');
        *seg_start = i + 2;
        return CommentTokenStep::Continue(i + 2);
    }
    if b == b'-' && bytes[i..].starts_with(b"-->") {
        out.clear();
        out.push(' ');
        *seg_start = i + 3;
        return CommentTokenStep::Continue(i + 3);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        out.push_str(&line[*seg_start..i]);
        return CommentTokenStep::Stop(BlockCommentState::None);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        out.push_str(&line[*seg_start..i]);
        if let Some(rel_end) = line[i + 2..].find("*/") {
            out.push(' ');
            let next = i + 2 + rel_end + 2;
            *seg_start = next;
            return CommentTokenStep::Continue(next);
        }
        return CommentTokenStep::Stop(BlockCommentState::CStyle);
    }
    if b == b'<' && bytes[i..].starts_with(b"<!--") {
        out.push_str(&line[*seg_start..i]);
        if let Some(rel_end) = line[i + 4..].find("-->") {
            out.push(' ');
            let next = i + 4 + rel_end + 3;
            *seg_start = next;
            return CommentTokenStep::Continue(next);
        }
        return CommentTokenStep::Stop(BlockCommentState::Html);
    }
    if b == b'#' && !is_standalone_lang_sharp(bytes, i) {
        out.push_str(&line[*seg_start..i]);
        return CommentTokenStep::Stop(BlockCommentState::None);
    }
    if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
        out.push_str(&line[*seg_start..i]);
        return CommentTokenStep::Stop(BlockCommentState::None);
    }
    CommentTokenStep::None
}

/// Strip comments encountered outside string and regex literals, returning the
/// non-comment code and the outgoing multiline block-comment state.
fn strip_code_comments_with_options(
    line: &str,
    initial_block: BlockCommentState,
    mode: EscapeMode,
) -> (String, BlockCommentState) {
    let remainder = match initial_block {
        BlockCommentState::None => line,
        BlockCommentState::CStyle => {
            let Some(end) = line.find("*/") else {
                return (String::new(), BlockCommentState::CStyle);
            };
            &line[end + 2..]
        }
        BlockCommentState::Html => {
            let Some(end) = line.find("-->") else {
                return (String::new(), BlockCommentState::Html);
            };
            &line[end + 3..]
        }
    };
    strip_code_comments_slice(remainder, mode)
}

fn strip_code_comments_slice(line: &str, mode: EscapeMode) -> (String, BlockCommentState) {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut seg_start = 0usize;
    let mut in_backtick = false;
    let mut template_braces: Vec<usize> = Vec::new();
    let mut unclosed_quote = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_backtick {
            if mode == EscapeMode::Escaped && b == b'\\' && i + 1 < bytes.len() {
                i += 1 + next_char_len(line, i + 1);
            } else if mode == EscapeMode::Escaped && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                in_backtick = false;
                template_braces.push(0);
                i += 2;
            } else {
                if b == b'`' {
                    in_backtick = false;
                }
                i += 1;
            }
            continue;
        }
        if !template_braces.is_empty() && matches!(b, b'{' | b'}') {
            if b == b'{' {
                if let Some(depth) = template_braces.last_mut() {
                    *depth += 1;
                }
            } else if template_braces.last().copied() == Some(0) {
                template_braces.pop();
                in_backtick = true;
            } else if let Some(depth) = template_braces.last_mut() {
                *depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            i += 1;
            continue;
        }
        if let Some((end, closed)) = skip_non_backtick_string(line, i, mode) {
            unclosed_quote |= !closed;
            i = end;
            continue;
        }
        if b == b':'
            && let Some(end) = url_run_end(line, i)
        {
            i = end;
            continue;
        }
        match step_comment_token(line, i, &mut seg_start, &mut out) {
            CommentTokenStep::Continue(next) => {
                i = next;
                continue;
            }
            CommentTokenStep::Stop(state) => return (out, state),
            CommentTokenStep::None => {}
        }
        if b == b'/'
            && can_start_regex(&out, &line[seg_start..i])
            && let Some(end) = find_regex_literal_end(line, i)
        {
            i = end;
            continue;
        }
        i += 1;
    }
    if (unclosed_quote || in_backtick)
        && let Some(after_closer) = find_leading_block_closer(line)
    {
        return strip_code_comments_slice(&line[after_closer..], mode);
    }
    out.push_str(&line[seg_start..]);
    (out, BlockCommentState::None)
}

fn advance_block_comment_state(line: &str, state: BlockCommentState) -> BlockCommentState {
    match state {
        BlockCommentState::None if !line.contains("/*") && !line.contains("<!--") => {
            BlockCommentState::None
        }
        BlockCommentState::CStyle if !line.contains("*/") => BlockCommentState::CStyle,
        BlockCommentState::Html if !line.contains("-->") => BlockCommentState::Html,
        _ => strip_code_comments_with_options(line, state, EscapeMode::Raw).1,
    }
}

fn block_comment_state_before(lines: &[&str], target_idx: usize) -> BlockCommentState {
    let mut state = BlockCommentState::None;
    for &line in lines.iter().take(target_idx) {
        state = advance_block_comment_state(line, state);
    }
    state
}

/// True if `<` at `start` begins a generic type argument list like `Result<A, B>`.
fn starts_generic_angles(code: &str, start: usize) -> bool {
    let bytes = code.as_bytes();
    if start == 0
        || !matches!(bytes[start - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b':')
    {
        return false;
    }
    code[start + 1..].contains('>')
}

/// Split comment-stripped `code` into distinct statements / assignment entries
/// on unquoted `;` and top-level `,` (outside `(...)`, `[...]`, generic `<...>`,
/// and template `${...}`).
fn split_code_units(code: &str, mode: EscapeMode) -> Vec<&str> {
    let bytes = code.as_bytes();
    let mut units = Vec::new();
    let mut seg_start = 0usize;
    let mut i = 0usize;
    let mut in_backtick = false;
    let mut template_braces: Vec<usize> = Vec::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut angle_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_backtick {
            if mode == EscapeMode::Escaped && b == b'\\' && i + 1 < bytes.len() {
                i += 1 + next_char_len(code, i + 1);
            } else if mode == EscapeMode::Escaped && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                in_backtick = false;
                template_braces.push(0);
                i += 2;
            } else {
                if b == b'`' {
                    in_backtick = false;
                }
                i += 1;
            }
            continue;
        }
        if !template_braces.is_empty() && matches!(b, b'{' | b'}') {
            if b == b'{' {
                if let Some(depth) = template_braces.last_mut() {
                    *depth += 1;
                }
            } else if template_braces.last().copied() == Some(0) {
                template_braces.pop();
                in_backtick = true;
            } else if let Some(depth) = template_braces.last_mut() {
                *depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            i += 1;
            continue;
        }
        if let Some((end, _)) = skip_non_backtick_string(code, i, mode) {
            i = end;
            continue;
        }
        if b == b':'
            && let Some(end) = url_run_end(code, i)
        {
            i = end;
            continue;
        }
        if b == b'/'
            && can_start_regex("", &code[..i])
            && let Some(end) = find_regex_literal_end(code, i)
        {
            i = end;
            continue;
        }
        if template_braces.is_empty() {
            match b {
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.saturating_sub(1),
                b'<' if starts_generic_angles(code, i) => angle_depth += 1,
                b'>' if angle_depth > 0 => angle_depth -= 1,
                b';' => {
                    units.push(&code[seg_start..i]);
                    seg_start = i + 1;
                }
                b',' if paren_depth == 0 && bracket_depth == 0 && angle_depth == 0 => {
                    units.push(&code[seg_start..i]);
                    seg_start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    units.push(&code[seg_start..]);
    units
}

fn is_trivial_closer_segment(seg: &str) -> bool {
    seg.chars()
        .all(|c| c.is_ascii_whitespace() || matches!(c, '}' | ']' | ')' | ';' | ','))
}

/// First `=` or `:` (excluding known URL `://` runs) outside string and regex
/// literals in `code`.
fn find_unquoted_assign_sep(code: &str, mode: EscapeMode) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut in_backtick = false;
    let mut template_braces: Vec<usize> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if in_backtick {
            if mode == EscapeMode::Escaped && b == b'\\' && i + 1 < bytes.len() {
                i += 1 + next_char_len(code, i + 1);
            } else if mode == EscapeMode::Escaped && b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                in_backtick = false;
                template_braces.push(0);
                i += 2;
            } else {
                if b == b'`' {
                    in_backtick = false;
                }
                i += 1;
            }
            continue;
        }
        if !template_braces.is_empty() && matches!(b, b'{' | b'}') {
            if b == b'{' {
                if let Some(depth) = template_braces.last_mut() {
                    *depth += 1;
                }
            } else if template_braces.last().copied() == Some(0) {
                template_braces.pop();
                in_backtick = true;
            } else if let Some(depth) = template_braces.last_mut() {
                *depth -= 1;
            }
            i += 1;
            continue;
        }
        if b == b'`' {
            in_backtick = true;
            i += 1;
            continue;
        }
        if let Some((end, _)) = skip_non_backtick_string(code, i, mode) {
            i = end;
            continue;
        }
        if b == b':'
            && let Some(end) = url_run_end(code, i)
        {
            i = end;
            continue;
        }
        if b == b'/'
            && can_start_regex("", &code[..i])
            && let Some(end) = find_regex_literal_end(code, i)
        {
            i = end;
            continue;
        }
        if template_braces.is_empty() && matches!(b, b'=' | b':') {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn single_unit_matches(unit: &str, mode: EscapeMode, patterns: &[String]) -> bool {
    let trimmed = unit.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(sep) = find_unquoted_assign_sep(trimmed, mode) {
        let (key, value) = (&trimmed[..sep], &trimmed[sep + 1..]);
        matches_allow_pattern(key, patterns) || matches_allow_pattern(value, patterns)
    } else {
        matches_allow_pattern(trimmed, patterns)
    }
}

fn allow_subject_matches_mode(
    line: &str,
    initial_block: BlockCommentState,
    mode: EscapeMode,
    patterns: &[String],
) -> bool {
    let (code, _) = strip_code_comments_with_options(line, initial_block, mode);
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return false;
    }
    let units: Vec<&str> = split_code_units(trimmed, mode)
        .into_iter()
        .map(str::trim)
        .filter(|seg| !is_trivial_closer_segment(seg))
        .collect();
    !units.is_empty()
        && units
            .iter()
            .all(|unit| single_unit_matches(unit, mode, patterns))
}

fn needs_escaped_mode_check(line: &str) -> bool {
    line.contains("\\'") || line.contains("\\\"") || line.contains("\\`") || line.contains("${")
}

/// Whether an `allow_patterns` entry matches the non-comment code on `line`:
/// every non-empty statement/assignment unit on the line must match in its key
/// (before the first unquoted `=` or `:`) or value (after it), or in the unit
/// when it has no assignment separator. Text inside comments (`//`, `/* ... */`,
/// `<!-- ... -->`, `#`, `--`) never allows a secret.
#[cfg(test)]
fn allow_subject_matches(line: &str, patterns: &[String]) -> bool {
    allow_subject_matches_with_block(line, BlockCommentState::None, patterns)
}

fn allow_subject_matches_with_block(
    line: &str,
    initial_block: BlockCommentState,
    patterns: &[String],
) -> bool {
    if !allow_subject_matches_mode(line, initial_block, EscapeMode::Raw, patterns) {
        return false;
    }
    if needs_escaped_mode_check(line) {
        return allow_subject_matches_mode(line, initial_block, EscapeMode::Escaped, patterns);
    }
    true
}

fn allow_subject_matches_in_lines(lines: &[&str], line_no: usize, patterns: &[String]) -> bool {
    let Some(idx) = line_no.checked_sub(1) else {
        return false;
    };
    let Some(&line) = lines.get(idx) else {
        return false;
    };
    let block = block_comment_state_before(lines, idx);
    allow_subject_matches_with_block(line, block, patterns)
}

fn allow_subject_matches_in_text(text: &str, line_no: usize, patterns: &[String]) -> bool {
    let Some(target_idx) = line_no.checked_sub(1) else {
        return false;
    };
    let mut block = BlockCommentState::None;
    for (idx, line) in text.lines().enumerate() {
        if idx == target_idx {
            return allow_subject_matches_with_block(line, block, patterns);
        }
        block = advance_block_comment_state(line, block);
    }
    false
}

/// Match a known non-secret allowlist pattern (literal substring or simple
/// `.*` / `*` wildcard pattern, e.g. `env\\(.*\\)` or `demo_token`).
/// Rejects wildcard-only patterns (`*`, `**`, `.*`) and patterns without any
/// literal segment of at least 2 characters.
fn matches_allow_pattern(haystack: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|raw| {
        let pat = raw.trim();
        if pat.is_empty() {
            return false;
        }
        // Normalize simple regex escapes (`\(`, `\)`, `\.`) and split on `.*` or `*`.
        let normalized = pat
            .replace("\\(", "(")
            .replace("\\)", ")")
            .replace("\\.", ".")
            .replace("\\[", "[")
            .replace("\\]", "]")
            .replace(".*", "*");
        let segments: Vec<&str> = normalized.split('*').filter(|s| !s.is_empty()).collect();
        if !segments.iter().any(|s| s.chars().count() >= 2) {
            return false;
        }
        if !normalized.contains('*') {
            return haystack.contains(&normalized) || haystack.contains(pat);
        }
        let mut cursor = haystack;
        for part in segments {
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

/// `(ecosystem, package, Vec<(introduced, fixed)>)` extracted from OSV `affected[].ranges[]`.
type AffectedFixEntry = (String, String, Vec<(String, String)>);

struct HydratedVuln {
    summary: Option<String>,
    aliases: Vec<String>,
    severity: Option<String>,
    affected_fixes: Vec<AffectedFixEntry>,
    /// OSV `withdrawn`: the record was retracted and must not gate.
    withdrawn: bool,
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
        let prose = sanitize_output_text(&osv_details_prose(raw));
        let collapsed: String = prose.split_whitespace().collect::<Vec<_>>().join(" ");
        let trimmed = collapsed.trim();
        if !trimmed.is_empty() {
            let first_sentence = trimmed.find(". ").map_or(trimmed, |idx| &trimmed[..=idx]);
            return Some(truncate_chars(first_sentence.trim(), 140));
        }
    }
    None
}

/// The prose lines of an OSV `details` markdown body: headings and fenced code
/// blocks are dropped, and emphasis and code markers are removed.
fn osv_details_prose(markdown: &str) -> String {
    let mut out = String::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        let t = line.trim();
        if t.starts_with("```") || t.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || t.is_empty() || t.starts_with('#') {
            continue;
        }
        let plain = t
            .trim_start_matches(['*', '_', '-', '>', ' '])
            .replace("**", "")
            .replace('`', "");
        if plain.trim().is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(plain.trim());
    }
    out
}

fn extract_osv_affected_fixes(v: &Value) -> Vec<AffectedFixEntry> {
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
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(ranges) = entry.get("ranges").and_then(Value::as_array) {
            for range in ranges {
                if range
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("GIT"))
                {
                    continue;
                }
                let mut current_introduced: Option<String> = None;
                if let Some(events) = range.get("events").and_then(Value::as_array) {
                    for ev in events {
                        if let Some(intro) = ev.get("introduced").and_then(Value::as_str) {
                            let clean = sanitize_output_text(intro).trim().to_owned();
                            if !clean.is_empty() {
                                current_introduced = Some(clean);
                            }
                        }
                        if let Some(fixed) = ev.get("fixed").and_then(Value::as_str) {
                            let clean = sanitize_output_text(fixed).trim().to_owned();
                            if !clean.is_empty() {
                                let pair = (
                                    current_introduced.clone().unwrap_or_else(|| "0".to_owned()),
                                    clean,
                                );
                                if !pairs.contains(&pair) {
                                    pairs.push(pair);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !pairs.is_empty() {
            out.push((eco, pkg, pairs));
        }
    }
    out
}

/// The lowest fixed version above `installed` among the OSV ranges that
/// cover `installed` (`introduced <= installed < fixed`). A release beats a
/// pre-release. Within the installed major, the lowest such fix wins;
/// otherwise the lowest fix in a later major.
fn pick_fixed_version(
    affected_fixes: &[AffectedFixEntry],
    ecosystem: &str,
    package: &str,
    installed: &str,
) -> Option<String> {
    use gitgo_inventory::version;
    use std::cmp::Ordering;
    let _ = version::major(installed)?;
    let eco_l = ecosystem.to_ascii_lowercase();
    let pkg_l = package.to_ascii_lowercase();
    let mut same_major: Vec<&str> = Vec::new();
    let mut any_major: Vec<&str> = Vec::new();
    for (eco, pkg, pairs) in affected_fixes {
        let pkg_matches = pkg.is_empty() || *pkg == pkg_l;
        let eco_matches = eco.is_empty() || *eco == eco_l;
        if !(pkg_matches && eco_matches) {
            continue;
        }
        for (intro_str, fixed_str) in pairs {
            // Strictly above `installed`: never a downgrade or the same version.
            if version::compare(fixed_str, installed) != Some(Ordering::Greater) {
                continue;
            }
            // Only ranges that cover `installed` (`introduced <= installed`).
            let intro_covers = intro_str == "0"
                || matches!(
                    version::compare(intro_str, installed),
                    Some(Ordering::Less | Ordering::Equal)
                );
            if !intro_covers {
                continue;
            }
            // Epoch-aware `(epoch, major)` match so `1!1.0.1` is not treated as
            // same-major for `1.0.0` (epoch 0).
            if version::fix_advice(installed, &[Some(fixed_str)])
                .same_major
                .is_some()
            {
                same_major.push(fixed_str.as_str());
            }
            any_major.push(fixed_str.as_str());
        }
    }
    let lowest = |candidates: &[&str]| -> Option<String> {
        candidates
            .iter()
            .min_by(|a, b| {
                version::is_prerelease(a)
                    .cmp(&version::is_prerelease(b))
                    .then(version::compare(a, b).unwrap_or(Ordering::Equal))
            })
            .map(|v| (*v).to_owned())
    };
    lowest(&same_major).or_else(|| lowest(&any_major))
}

const MAX_OSV_CACHE_BYTES: u64 = 4 * 1024 * 1024;
static OSV_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn osv_open_nofollow_nonblock_flags() -> i32 {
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

/// Effective UID of the current process without `unsafe` FFI: uses `/proc/self`
/// on Linux and a cached one-time `0o600` ephemeral probe file on other Unix
/// targets (where POSIX `open(2)` sets `st_uid = geteuid()`).
#[cfg(unix)]
fn current_uid() -> Option<u32> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt as _};
    static UID: OnceLock<Option<u32>> = OnceLock::new();
    *UID.get_or_init(|| {
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return Some(meta.uid());
        }
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..8u32 {
            let nanos = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let probe = tmp_dir.join(format!(".gitgo-uid-{pid}-{nanos}-{attempt}.tmp"));
            if let Ok(f) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&probe)
            {
                let uid = f.metadata().ok().as_ref().map(MetadataExt::uid);
                drop(f);
                let _ = std::fs::remove_file(&probe);
                if uid.is_some() {
                    return uid;
                }
            }
        }
        None
    })
}

fn verify_cache_dir_for_read(dir: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let Some(uid) = current_uid() else {
            return false;
        };
        if meta.uid() != uid || (meta.mode() & 0o077) != 0 {
            return false;
        }
    }
    true
}

fn ensure_private_cache_dir(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && std::fs::create_dir_all(parent).is_err()
            {
                return false;
            }
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            if let Err(create_err) = builder.create(dir)
                && create_err.kind() != std::io::ErrorKind::AlreadyExists
            {
                return false;
            }
        }
        Err(_) => return false,
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let Some(uid) = current_uid() else {
            return false;
        };
        if meta.uid() != uid {
            return false;
        }
        if (meta.mode() & 0o077) != 0 {
            if std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).is_err() {
                return false;
            }
            let Ok(recheck) = std::fs::symlink_metadata(dir) else {
                return false;
            };
            if recheck.file_type().is_symlink()
                || !recheck.is_dir()
                || recheck.uid() != uid
                || (recheck.mode() & 0o077) != 0
            {
                return false;
            }
        }
    }
    true
}

fn osv_cache_dir() -> Option<PathBuf> {
    gitgo_cache_dir("osv")
}

fn load_cached_osv_json_in(dir: &Path, id: &str) -> Option<Value> {
    if !is_safe_osv_id(id) || !verify_cache_dir_for_read(dir) {
        return None;
    }
    let path = dir.join(format!("{id}.json"));
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = osv_open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let f = opts.open(&path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_OSV_CACHE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let uid = current_uid()?;
        if meta.uid() != uid || (meta.mode() & 0o077) != 0 {
            return None;
        }
    }
    let modified = meta.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    if age > OSV_CACHE_TTL {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(MAX_OSV_CACHE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_OSV_CACHE_BYTES {
        return None;
    }
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    if val.get("id").and_then(Value::as_str) != Some(id) {
        return None;
    }
    Some(val)
}

fn store_cached_osv_json_in(dir: &Path, id: &str, val: &Value) -> bool {
    use std::hash::{BuildHasher as _, Hasher as _};
    if !is_safe_osv_id(id) || val.get("id").and_then(Value::as_str) != Some(id) {
        return false;
    }
    if !ensure_private_cache_dir(dir) {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec(val) else {
        return false;
    };
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_OSV_CACHE_BYTES {
        return false;
    }
    let dst = dir.join(format!("{id}.json"));
    for _ in 0..8 {
        let seq = OSV_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(seq);
        hasher.write_u32(std::process::id());
        let nonce = hasher.finish();
        let tmp = dir.join(format!(".{id}.{nonce:016x}.tmp"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        };
        if file.write_all(&bytes).is_err() || file.flush().is_err() {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        drop(file);
        if std::fs::rename(&tmp, &dst).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        return true;
    }
    false
}

fn load_cached_osv_json(id: &str) -> Option<Value> {
    let dir = osv_cache_dir()?;
    load_cached_osv_json_in(&dir, id)
}

fn store_cached_osv_json(id: &str, val: &Value) {
    if let Some(dir) = osv_cache_dir() {
        let _ = store_cached_osv_json_in(&dir, id, val);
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
    let withdrawn = val
        .get("withdrawn")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    HydratedVuln {
        summary,
        aliases,
        severity,
        affected_fixes,
        withdrawn,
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
                k.detail_missing &= adv.detail_missing;
                if k.line.is_none() {
                    k.line = adv.line;
                }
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
    let val = fetch_osv_record(&url, get_json_curl).ok()?;
    store_cached_osv_json(id, &val);
    Some(parse_hydrated_vuln(&val))
}

/// One record read, retried once after a short pause on any error. A record
/// that still fails is not cached by the caller.
fn fetch_osv_record<F>(url: &str, fetch: F) -> Result<Value, String>
where
    F: Fn(&str) -> Result<Value, String>,
{
    if let Ok(val) = fetch(url) {
        Ok(val)
    } else {
        std::thread::sleep(OSV_HYDRATE_RETRY_DELAY);
        fetch(url)
    }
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
            detail_missing: false,
            line: None,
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
    let withdrawn_ids: HashSet<String> = hydrated
        .iter()
        .filter_map(|(id, info)| {
            info.as_ref()
                .filter(|i| i.withdrawn)
                .map(|_| id.to_ascii_uppercase())
        })
        .collect();
    for adv in &mut advisories {
        adv.detail_missing = !matches!(hydrated.get(&adv.id), Some(Some(_)));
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
            && !withdrawn_ids.contains(&adv.id.to_ascii_uppercase())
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

/// Direct dependencies keyed by (ecosystem, name, directory of the manifest).
/// A lockfile's entries are direct when a manifest in the lockfile's own
/// directory declares them. Workspace children whose lockfile sits in a parent
/// directory are not matched (a known false negative).
fn build_direct_dep_map(manifests: &[ManifestSummary]) -> HashMap<(String, String, String), bool> {
    let mut map: HashMap<(String, String, String), bool> = HashMap::new();
    for m in manifests.iter().filter(|m| !m.lockfile) {
        let eco = m.ecosystem.as_str().to_ascii_lowercase();
        let dir = parent_of(&m.path).to_owned();
        for dep in &m.dependencies {
            if !dep.direct {
                continue;
            }
            let key = (eco.clone(), dep.name.to_ascii_lowercase(), dir.clone());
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
    direct_map: &HashMap<(String, String, String), bool>,
) {
    for adv in advisories {
        let key = (
            adv.ecosystem.to_ascii_lowercase(),
            adv.package.to_ascii_lowercase(),
            parent_of(&adv.path).to_owned(),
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
        let mut detail = adv
            .summary
            .clone()
            .unwrap_or_else(|| "no summary provided".to_owned());
        if adv.summary.is_none() && adv.detail_missing {
            detail.push_str(" (summary not read)");
        }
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
            line: adv.line.unwrap_or(1),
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
    root: &Path,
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
    let lock_texts = read_worktree_lockfiles(root, &advisories);
    apply_lockfile_lines(&mut advisories, &lock_texts);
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

fn git_raw_changed_entries(
    top: &Path,
    args: &[&str],
    keep_hook_index: bool,
) -> Result<Vec<(String, char, bool)>, CliError> {
    let out = safe_git_command_with_index(top, keep_hook_index)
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
        let parts: Vec<&str> = meta_str.split_whitespace().collect();
        let new_mode = parts.get(1).copied().unwrap_or("");
        let is_regular = matches!(new_mode, "100644" | "100755");
        let status = parts.last().and_then(|s| s.chars().next()).unwrap_or('M');
        let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
        if !path.is_empty() {
            res.push((path, status, is_regular));
        }
    }
    Ok(res)
}

fn git_raw_changed_paths(
    top: &Path,
    args: &[&str],
    keep_hook_index: bool,
) -> Result<Vec<(String, char)>, CliError> {
    Ok(git_raw_changed_entries(top, args, keep_hook_index)?
        .into_iter()
        .map(|(path, status, _)| (path, status))
        .collect())
}

fn git_staged_changed_entries(top: &Path) -> Result<Vec<(String, char, bool)>, CliError> {
    git_raw_changed_entries(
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
        true,
    )
}

fn git_range_changed_entries(
    top: &Path,
    range: &str,
) -> Result<Vec<(String, char, bool)>, CliError> {
    git_raw_changed_entries(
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
        false,
    )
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
        true,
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
        false,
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
    let dir = parent_of(&adv.path).to_owned();
    let mut keys = vec![(
        eco.clone(),
        pkg.clone(),
        dir.clone(),
        adv.id.to_ascii_uppercase(),
    )];
    for alias in &adv.aliases {
        keys.push((
            eco.clone(),
            pkg.clone(),
            dir.clone(),
            alias.to_ascii_uppercase(),
        ));
    }
    keys
}

/// One lockfile read from git (`rev:path`).
struct LockRead {
    pkgs: Vec<Package>,
    /// Over the 16 MiB lockfile cap; not parsed.
    truncated: bool,
    /// Why the file could not be read or parsed.
    failure: Option<String>,
    /// The blob is absent, empty, or not readable through git.
    missing: bool,
    /// The file text, when it was read.
    text: Option<String>,
}

fn read_git_lockfile(top: &Path, spec: &str, rel: &str) -> Result<LockRead, CliError> {
    let bytes = match git_read_blob_limit(top, spec, MAX_LOCKFILE_BYTES)? {
        Blob::Missing | Blob::Empty => {
            return Ok(LockRead {
                pkgs: Vec::new(),
                truncated: false,
                failure: None,
                missing: true,
                text: None,
            });
        }
        Blob::TooLarge => {
            return Ok(LockRead {
                pkgs: Vec::new(),
                truncated: true,
                failure: Some("exceeds 16 MiB lockfile limit".to_owned()),
                missing: false,
                text: None,
            });
        }
        Blob::Bytes(b) => b,
    };
    let text = decode_text_strict(&bytes)
        .unwrap_or_else(|| decode_text_lossy(&bytes))
        .text;
    Ok(match parse_lockfile_distinct(rel, &text) {
        Ok((pkgs, _)) => LockRead {
            pkgs,
            truncated: false,
            failure: None,
            missing: false,
            text: Some(text),
        },
        Err(err) => LockRead {
            pkgs: Vec::new(),
            truncated: false,
            failure: Some(err),
            missing: false,
            text: None,
        },
    })
}

/// Safely read one relative worktree lockfile under `root`, rejecting absolute
/// paths, `..` traversal, NUL bytes, symlinks on ANY ancestor component or the
/// leaf file, non-regular files, and files exceeding `MAX_LOCKFILE_BYTES`.
fn read_safe_worktree_lockfile(root: &Path, rel: &str) -> Option<String> {
    if rel.is_empty() || rel.starts_with(['/', '\\']) || rel.contains('\0') {
        return None;
    }
    let mut segments = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let (leaf, ancestors) = segments.split_last()?;

    let mut cur = root.to_path_buf();
    for dir in ancestors {
        cur.push(dir);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return None;
        }
    }
    cur.push(leaf);
    let leaf_meta = std::fs::symlink_metadata(&cur).ok()?;
    if leaf_meta.file_type().is_symlink()
        || !leaf_meta.file_type().is_file()
        || leaf_meta.len() > MAX_LOCKFILE_BYTES
    {
        return None;
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = osv_open_nofollow_nonblock_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts.open(&cur).ok()?;
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() || fd_meta.len() > MAX_LOCKFILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOCKFILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_LOCKFILE_BYTES {
        return None;
    }
    Some(
        decode_text_strict(&bytes)
            .unwrap_or_else(|| decode_text_lossy(&bytes))
            .text,
    )
}

/// Lockfile text read from the working tree, for line numbers in full mode.
/// Unsafe paths, symlinks, files over the cap, or unreadable files are skipped,
/// so their lines fall back to 1.
fn read_worktree_lockfiles(root: &Path, advisories: &[DepAdvisory]) -> HashMap<String, String> {
    let mut texts: HashMap<String, String> = HashMap::new();
    for adv in advisories {
        if texts.contains_key(&adv.path) {
            continue;
        }
        if let Some(text) = read_safe_worktree_lockfile(root, &adv.path) {
            texts.insert(adv.path.clone(), text);
        }
    }
    texts
}

/// Sets each advisory's lockfile line from the text of its lockfile.
fn apply_lockfile_lines(advisories: &mut [DepAdvisory], texts: &HashMap<String, String>) {
    for adv in advisories {
        if let Some(text) = texts.get(&adv.path) {
            adv.line = lockfile_line(&adv.path, text, &adv.package, &adv.version);
        }
    }
}

/// Name comparison that ignores case and `_`/`.` versus `-` (`PyPI` style).
fn norm_pkg_name(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// The 1-based line of the `name@version` entry in a lockfile's text, or `None`
/// when the format is not recognised or no entry matches. Never guesses.
fn lockfile_line(path: &str, text: &str, name: &str, version: &str) -> Option<usize> {
    let kind = lockfile_kind(path)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let idx = match kind {
        LockfileKind::Pnpm => pnpm_entry_index(&lines, name, version),
        LockfileKind::PackageLock => npm_entry_index(&lines, name, version),
        LockfileKind::Yarn => yarn_entry_index(&lines, name, version),
        LockfileKind::Cargo | LockfileKind::Poetry | LockfileKind::Uv => {
            name_version_index(&lines, name, version)
        }
        LockfileKind::Requirements => requirement_index(&lines, name, version),
        LockfileKind::GoSum => go_sum_index(&lines, name, version),
        LockfileKind::Bun => {
            let quoted = format!("\"{name}@{version}\"");
            lines.iter().position(|l| l.contains(&quoted))
        }
        _ => None,
    };
    idx.map(|i| i + 1)
}

fn pnpm_entry_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    let want = format!("{name}@{version}");
    let mut in_packages = false;
    for (i, line) in lines.iter().enumerate() {
        if !line.is_empty() && !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        // Entry keys sit two spaces in, under `packages:` only (never `snapshots:`).
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
        let key = key.strip_prefix('/').unwrap_or(key);
        let base = key.split('(').next().unwrap_or(key);
        if base == want {
            return Some(i);
        }
    }
    None
}

fn npm_entry_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    let key_suffix = format!("/node_modules/{name}");
    let key_exact = format!("node_modules/{name}");
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('"') else {
            continue;
        };
        let Some((key, tail)) = rest.split_once('"') else {
            continue;
        };
        if !(key == key_exact || key.ends_with(&key_suffix)) || !tail.trim_start().starts_with(':')
        {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        for later in &lines[i + 1..] {
            let lt = later.trim();
            let later_indent = later.len() - later.trim_start().len();
            if later_indent <= indent && lt.starts_with('}') {
                break;
            }
            if later_indent == indent + 2
                && lt
                    .strip_prefix("\"version\":")
                    .map(|v| v.trim().trim_end_matches(',').trim_matches('"'))
                    == Some(version)
            {
                return Some(i);
            }
        }
    }
    None
}

fn yarn_entry_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    let prefix = format!("{name}@");
    for (i, line) in lines.iter().enumerate() {
        if line.is_empty() || line.starts_with([' ', '#']) {
            continue;
        }
        let Some(header) = line.trim_end().strip_suffix(':') else {
            continue;
        };
        let names_it = header
            .split(',')
            .map(|e| e.trim().trim_matches('"'))
            .any(|e| e.starts_with(&prefix));
        if !names_it {
            continue;
        }
        for later in &lines[i + 1..] {
            if !later.is_empty() && !later.starts_with(' ') {
                break;
            }
            let t = later.trim();
            let found = t
                .strip_prefix("version ")
                .or_else(|| t.strip_prefix("version:"))
                .map(|v| v.trim().trim_matches('"'));
            if found == Some(version) {
                return Some(i);
            }
        }
    }
    None
}

/// `key = "value"` on one TOML line.
fn toml_string_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.trim().strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

fn name_version_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    let want = norm_pkg_name(name);
    for (i, line) in lines.iter().enumerate() {
        let Some(value) = toml_string_value(line, "name") else {
            continue;
        };
        if norm_pkg_name(value) != want {
            continue;
        }
        for later in lines.iter().skip(i + 1).take(2) {
            if let Some(v) = toml_string_value(later, "version") {
                if v == version {
                    return Some(i);
                }
                break;
            }
        }
    }
    None
}

fn requirement_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    let want = norm_pkg_name(name);
    lines.iter().position(|line| {
        let t = line.split('#').next().unwrap_or("").trim();
        let Some((n, rest)) = t.split_once("==") else {
            return false;
        };
        let pinned = rest.split([' ', ';', '\\']).find(|s| !s.is_empty());
        norm_pkg_name(n.trim()) == want && pinned == Some(version)
    })
}

fn go_sum_index(lines: &[&str], name: &str, version: &str) -> Option<usize> {
    lines.iter().position(|line| {
        let mut it = line.split_whitespace();
        it.next() == Some(name) && it.next() == Some(version)
    })
}

/// Packages whose version moved within one lockfile (same ecosystem, name and
/// path), when exactly one version was removed and one added.
fn version_jump_pairs(removed: &[Package], added: &[Package]) -> Vec<(Package, Package)> {
    type Key = (String, String, String);
    let key = |p: &Package| {
        (
            p.ecosystem.as_str().to_ascii_lowercase(),
            p.name.to_ascii_lowercase(),
            p.path.as_str().to_owned(),
        )
    };
    let mut rem: BTreeMap<Key, Vec<&Package>> = BTreeMap::new();
    for p in removed {
        rem.entry(key(p)).or_default().push(p);
    }
    let mut add: BTreeMap<Key, Vec<&Package>> = BTreeMap::new();
    for p in added {
        add.entry(key(p)).or_default().push(p);
    }
    let mut pairs = Vec::new();
    for (k, olds) in &rem {
        if let (Some(news), [old]) = (add.get(k), olds.as_slice())
            && let [new] = news.as_slice()
        {
            pairs.push(((*old).clone(), (*new).clone()));
        }
    }
    pairs
}

fn parse_version_tuple(v: &str) -> Vec<u64> {
    let core = v
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()
        .unwrap_or("");
    core.split('.')
        .map_while(|seg| seg.parse::<u64>().ok())
        .collect()
}

/// A move that changes the major or minor version (a patch move is not one).
fn is_minor_or_major_move(old: &str, new: &str) -> bool {
    let a = parse_version_tuple(old);
    let b = parse_version_tuple(new);
    match (a.first(), b.first()) {
        (Some(a0), Some(b0)) => {
            a0 != b0 || a.get(1).copied().unwrap_or(0) != b.get(1).copied().unwrap_or(0)
        }
        _ => false,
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
            format!("changes since {base}"),
        )
    } else {
        return Err(CliError::Git(
            "delta deps requires --staged or --base".into(),
        ));
    };

    let all_changed_paths: Vec<&str> = changed_all.iter().map(|(p, _)| p.as_str()).collect();
    let mut changed_lockfiles: Vec<(String, String)> = Vec::new();
    let mut deleted_lockfiles: Vec<(String, String)> = Vec::new();
    let mut changed_pyprojects: Vec<(String, String)> = Vec::new();
    let mut deleted_pyprojects: Vec<(String, String)> = Vec::new();
    let mut unread_manifests: Vec<String> = Vec::new();
    for (full, status) in &changed_all {
        let Some(rel) = sub
            .as_deref()
            .map_or_else(|| Some(full.clone()), |prefix| within_scope(full, prefix))
        else {
            continue;
        };
        if *status == 'D' {
            // Parse deleted lockfiles into `removed_pkgs` (skipping
            // `lockfile_without_manifest` and `new_pkgs`) so lockfile
            // migrations (`yarn.lock` -> `pnpm-lock.yaml`) do not treat
            // migrated packages as newly introduced.
            if lockfile_kind(&rel).is_some() {
                deleted_lockfiles.push((rel, full.clone()));
            } else if gitgo_inventory::basename(&rel) == "pyproject.toml" {
                deleted_pyprojects.push((rel, full.clone()));
            }
            continue;
        }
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

    if changed_lockfiles.is_empty()
        && changed_pyprojects.is_empty()
        && deleted_lockfiles.is_empty()
        && deleted_pyprojects.is_empty()
    {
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
                fixed: Some(0),
                fixed_advisories: Vec::new(),
                preexisting: 0,
                changed_lockfiles: 0,
                advisories_checked: !args.offline,
            }),
        });
    }

    let mut old_pkgs: Vec<Package> = Vec::new();
    let mut new_pkgs: Vec<Package> = Vec::new();
    let mut manifest_summaries: Vec<ManifestCount> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut truncated = false;
    // Changed lockfiles whose new side cannot be read: blocking, fail closed.
    let mut new_unreadable: Vec<(String, String)> = Vec::new();
    let mut new_texts: HashMap<String, String> = HashMap::new();

    for (rel, full) in &changed_lockfiles {
        let old = read_git_lockfile(top, &format!("{old_prefix}:{full}"), rel)?;
        let new = read_git_lockfile(top, &format!("{new_prefix}:{full}"), rel)?;
        truncated |= old.truncated || new.truncated;
        if let Some(reason) = &old.failure {
            errors.push(format!("{rel}: {reason}"));
        }
        let new_reason = new.failure.clone().or_else(|| {
            new.missing
                .then(|| "empty or unreadable in the new tree".to_owned())
        });
        if let Some(reason) = new_reason {
            errors.push(format!("{rel}: {reason}"));
            new_unreadable.push((rel.clone(), reason));
        }
        if let Some(text) = new.text {
            new_texts.insert(rel.clone(), text);
        }
        if let Some(kind) = lockfile_kind(rel) {
            manifest_summaries.push(ManifestCount {
                path: rel.clone(),
                ecosystem: kind.ecosystem().as_str().to_owned(),
                lockfile: true,
                dependencies: new.pkgs.len(),
            });
        }
        old_pkgs.extend(old.pkgs);
        new_pkgs.extend(new.pkgs);
    }
    for (rel, full) in &deleted_lockfiles {
        let old = read_git_lockfile(top, &format!("{old_prefix}:{full}"), rel)?;
        truncated |= old.truncated;
        if let Some(reason) = &old.failure {
            errors.push(format!("{rel}: {reason}"));
        }
        old_pkgs.extend(old.pkgs);
    }
    for (rel, full) in &changed_pyprojects {
        let old_spec = format!("{old_prefix}:{full}");
        let new_spec = format!("{new_prefix}:{full}");
        let o_pkgs = git_pyproject_pins(top, &old_spec, rel, &mut errors)?;
        let err_before = errors.len();
        let n_pkgs = git_pyproject_pins(top, &new_spec, rel, &mut errors)?;
        if errors.len() > err_before {
            for err in &errors[err_before..] {
                new_unreadable.push((rel.clone(), err.clone()));
            }
        }
        manifest_summaries.push(ManifestCount {
            path: rel.clone(),
            ecosystem: Ecosystem::PyPi.as_str().to_owned(),
            lockfile: false,
            dependencies: n_pkgs.len(),
        });
        old_pkgs.extend(o_pkgs);
        new_pkgs.extend(n_pkgs);
    }
    for (rel, full) in &deleted_pyprojects {
        let old_spec = format!("{old_prefix}:{full}");
        let o_pkgs = git_pyproject_pins(top, &old_spec, rel, &mut errors)?;
        old_pkgs.extend(o_pkgs);
    }

    let old_filtered = filter_packages_by_ecosystem(&old_pkgs, &config.deps.ecosystems);
    let new_filtered = filter_packages_by_ecosystem(&new_pkgs, &config.deps.ecosystems);
    // Key by parent directory (not lockfile basename) so same-directory lockfile
    // migrations (`yarn.lock` -> `pnpm-lock.yaml`) cancel unchanged packages.
    let pkg_key = |p: &Package| {
        (
            p.ecosystem.as_str().to_ascii_lowercase(),
            p.name.clone(),
            p.version.clone(),
            parent_of(p.path.as_str()).to_owned(),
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

    for (rel, reason) in &new_unreadable {
        findings.push(Finding {
            rule_code: "dep:lockfile_unreadable".to_owned(),
            pattern_key: "lockfile_unreadable".to_owned(),
            severity: SecSeverity::Block,
            path: rel.clone(),
            line: 1,
            title: "Lockfile could not be read".to_owned(),
            detail: format!(
                "{reason}; its dependency advisories and version changes are not checked, so the change is blocked"
            ),
        });
    }

    // Minor and major moves are reported offline too. Direct ones get a
    // finding; transitive ones are counted, not listed.
    let mut transitive_moves = 0usize;
    for (old, new) in version_jump_pairs(&removed_pkgs, &added_pkgs) {
        if !is_minor_or_major_move(&old.version, &new.version) {
            continue;
        }
        let dir = parent_of(old.path.as_str()).to_owned();
        let direct_key = (
            old.ecosystem.as_str().to_ascii_lowercase(),
            old.name.to_ascii_lowercase(),
            dir,
        );
        if direct_map.contains_key(&direct_key) {
            findings.push(Finding {
                rule_code: "dep:version_jump".to_owned(),
                pattern_key: format!("version_jump:{}", old.name),
                severity: SecSeverity::Warn,
                path: old.path.as_str().to_owned(),
                line: 1,
                title: format!(
                    "Direct dependency {} moved a minor or major version",
                    old.name
                ),
                detail: format!("{} -> {}", old.version, new.version),
            });
        } else {
            transitive_moves += 1;
        }
    }
    if transitive_moves > 0 {
        notes.push(format!(
            "{transitive_moves} transitive dependency minor or major version move(s) in changed lockfiles (not listed)"
        ));
    }

    let mut introduced_advisories = Vec::new();
    let mut fixed_advisories: Vec<DepAdvisory> = Vec::new();
    // `None` until the removed side is looked up; stays `None` when offline,
    // when the new side is unreadable, or when the removed lookup fails.
    let mut fixed_count: Option<usize> = None;
    let mut preexisting_count = 0usize;
    if !args.offline {
        fixed_count = Some(0);
        if !added_pkgs.is_empty() || !removed_pkgs.is_empty() {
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
            // The removed side only feeds the fixed count: a failed lookup is a note.
            let removed_res: Option<OsvQueryResult> = if removed_pkgs.is_empty() {
                Some(OsvQueryResult {
                    advisories: Vec::new(),
                    unhydrated: 0,
                    hydration_truncated: 0,
                })
            } else {
                match query_osv(&removed_pkgs, &config.deps.ignore_advisories) {
                    Ok(res) => {
                        note_osv_hydration_gaps(&res, notes);
                        Some(res)
                    }
                    Err(e) => {
                        notes.push(format!(
                            "removed-side advisory lookup at api.osv.dev failed ({e}); the removed count is not available"
                        ));
                        None
                    }
                }
            };

            let old_adv_keys: HashSet<(String, String, String, String)> = removed_res
                .iter()
                .flat_map(|r| r.advisories.iter().flat_map(advisory_alias_keys))
                .collect();
            let mut new_adv_keys: HashSet<(String, String, String, String)> = added_res
                .advisories
                .iter()
                .flat_map(advisory_alias_keys)
                .collect();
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
            if let Some(removed) = removed_res {
                // Unchanged packages that share a name with a removed one: the
                // advisory on the removed version can still apply to them, so query
                // them before anything counts as fixed.
                let removed_names: HashSet<(String, String, String)> =
                    removed_pkgs.iter().map(name_key).collect();
                let kept_same_name: Vec<Package> = new_filtered
                    .iter()
                    .filter(|p| {
                        old_set.contains(&pkg_key(p)) && removed_names.contains(&name_key(p))
                    })
                    .cloned()
                    .collect();
                let kept_ok = if kept_same_name.is_empty() {
                    true
                } else {
                    match query_osv(&kept_same_name, &config.deps.ignore_advisories) {
                        Ok(kept_res) => {
                            note_osv_hydration_gaps(&kept_res, notes);
                            for adv in &kept_res.advisories {
                                for k in advisory_alias_keys(adv) {
                                    new_adv_keys.insert(k);
                                }
                            }
                            true
                        }
                        Err(e) => {
                            notes.push(format!(
                                "kept-package advisory lookup at api.osv.dev failed ({e}); the removed count is not available"
                            ));
                            false
                        }
                    }
                };
                if kept_ok {
                    let (fixed_now, still_present) =
                        split_fixed_advisories(&removed.advisories, &new_adv_keys);
                    fixed_count = Some(fixed_now.len());
                    fixed_advisories = fixed_now;
                    if still_present > 0 {
                        notes.push(format!(
                            "{} on removed versions still apply to other versions in the tree; not counted as fixed",
                            plural(still_present, "advisory", "advisories")
                        ));
                    }
                } else {
                    fixed_count = None;
                }
            } else {
                fixed_count = None;
            }
        }
    }
    if !new_unreadable.is_empty() {
        fixed_count = None;
        fixed_advisories.clear();
    }
    apply_lockfile_lines(&mut introduced_advisories, &new_texts);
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
            fixed_advisories,
            preexisting: preexisting_count,
            changed_lockfiles: changed_lockfiles.len() + changed_pyprojects.len(),
            advisories_checked: !args.offline,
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
    let payload = body.as_bytes();
    let out = std::thread::scope(|scope| {
        if let Some(mut stdin) = child.stdin.take() {
            scope.spawn(move || {
                let _ = stdin.write_all(payload);
            });
        }
        child
            .wait_with_output()
            .map_err(|e| format!("curl failed: {e}"))
    })?;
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
            let fixes: Vec<Option<&str>> = pkg_advs.iter().map(|a| a.fixed_in.as_deref()).collect();
            let unpatched_count = pkg_advs.iter().filter(|a| a.fixed_in.is_none()).count();
            let fix_hint = match gitgo_inventory::version::fix_advice(ver, &fixes).hint() {
                Some(hint) => {
                    let mut out_hint = format!(" — {hint}");
                    if unpatched_count > 0 {
                        let _ = write!(out_hint, " (partial — {unpatched_count} unpatched)");
                    }
                    out_hint
                }
                None if pkg_advs.iter().all(|a| !a.detail_missing) => {
                    " — no fix published".to_owned()
                }
                None => String::new(),
            };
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
                let summary = adv.summary.as_deref().unwrap_or(if adv.detail_missing {
                    "summary not read (OSV lookup failed or capped)"
                } else {
                    "no summary provided"
                });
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

/// The advisories a `--base` or `--staged` delta counts as fixed, one line
/// per removed `package@version`, so the developer sees which ids went away.
fn render_fixed_dep_advisories(out: &mut String, fixed: &[DepAdvisory]) {
    let _ = writeln!(out, "  fixed ({}):", fixed.len());
    let mut by_pkg: BTreeMap<(&str, &str, &str), Vec<&DepAdvisory>> = BTreeMap::new();
    for adv in fixed {
        by_pkg
            .entry((
                adv.package.as_str(),
                adv.version.as_str(),
                adv.path.as_str(),
            ))
            .or_default()
            .push(adv);
    }
    for ((pkg, ver, path), mut advs) in by_pkg {
        advs.sort_by(|a, b| {
            advisory_severity_rank(b.severity.as_deref())
                .cmp(&advisory_severity_rank(a.severity.as_deref()))
                .then(a.id.cmp(&b.id))
        });
        let ids: Vec<String> = advs
            .iter()
            .map(|a| {
                let sev = a.severity.as_deref().unwrap_or("unknown");
                format!("{} ({})", clean(&a.id), clean(sev))
            })
            .collect();
        let _ = writeln!(
            out,
            "    {}@{} [{}]: {}",
            clean(pkg),
            clean(ver),
            clean(path),
            ids.join(", ")
        );
    }
}

/// Dependency findings that name a file, not a vulnerable package. They are
/// listed without a line number.
fn is_dep_lockfile_finding(rule_code: &str) -> bool {
    matches!(
        rule_code,
        "dep:lockfile_without_manifest" | "dep:lockfile_unreadable" | "dep:version_jump"
    )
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
        if let Some(ref delta) = deps.delta {
            let lock_word = if delta.changed_lockfiles == 1 {
                "lockfile"
            } else {
                "lockfiles"
            };
            if delta.advisories_checked {
                let fixed_part = delta.fixed.map_or_else(
                    || "removed count not available".to_owned(),
                    |n| format!("-{n} fixed"),
                );
                let _ = writeln!(
                    out,
                    "  deps: {} changed {lock_word}, +{} introduced, {fixed_part}, {} preexisting",
                    delta.changed_lockfiles, delta.introduced, delta.preexisting,
                );
            } else {
                let _ = writeln!(
                    out,
                    "  deps: {} changed {lock_word}, advisories not checked (offline)",
                    delta.changed_lockfiles,
                );
            }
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
                let offline_suffix = if report.offline { " (offline)" } else { "" };
                let _ = writeln!(
                    out,
                    "  deps: {} ({declared_without_lockfile} declared, no lockfile — pin with a lockfile for advisory checks), {}{offline_suffix}",
                    plural(deps.manifests, "manifest", "manifests"),
                    plural(deps.advisories.len(), "advisory", "advisories"),
                );
            } else if report.offline {
                let _ = writeln!(
                    out,
                    "  deps: {}, {}, advisories not checked (offline)",
                    plural(deps.manifests, "manifest/lockfile", "manifests/lockfiles"),
                    plural(deps.packages, "package", "packages"),
                );
            } else {
                let _ = writeln!(
                    out,
                    "  deps: {}, {}, {}",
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
        .filter(|f| !f.rule_code.starts_with("dep:") || is_dep_lockfile_finding(&f.rule_code))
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
                if is_dep_lockfile_finding(&f.rule_code) {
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
    if let Some(delta) = report.dependencies.as_ref().and_then(|d| d.delta.as_ref())
        && !delta.fixed_advisories.is_empty()
    {
        let _ = writeln!(out);
        render_fixed_dep_advisories(&mut out, &delta.fixed_advisories);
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

    pub(super) fn temp_repo(label: &str) -> PathBuf {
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
            specs: None,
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
            specs: None,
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
            detail_missing: false,
            line: None,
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
    fn generated_output_defaults_are_reported_as_not_content_scanned() {
        let dir = temp_repo("generated-skip");
        let key = format!("{}{}", "sk_live_", "51HqRealLookingKeyAbc123XyZ789");
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::write(dir.join("dist/app.js"), format!("const k = \"{key}\";\n")).unwrap();
        // Empty and binary files under dist/ must NOT appear in the skipped note.
        std::fs::write(dir.join("dist/empty.js"), "").unwrap();
        std::fs::write(
            dir.join("dist/logo.png"),
            b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR",
        )
        .unwrap();
        std::fs::write(dir.join("a.tsbuildinfo"), format!("{{\"k\":\"{key}\"}}\n")).unwrap();
        // A hand-written `src/build/` folder is not generated output.
        std::fs::create_dir_all(dir.join("src/build")).unwrap();
        std::fs::write(
            dir.join("src/build/x.ts"),
            format!("export const k = \"{key}\";\n"),
        )
        .unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Warn,
            allowlist: Vec::new(),
        };
        let (_n, findings, notes) =
            run_security_checks(&dir, &args, &RepoConfig::default()).expect("full check");
        assert!(
            !findings
                .iter()
                .any(|f| f.rule_code == "check_skipped_generated"),
            "generated-output skips must be coverage notes, not warn findings: {findings:?}"
        );
        let hits: Vec<&str> = findings.iter().map(|f| f.path.as_str()).collect();
        assert!(
            hits.iter().any(|p| p.ends_with("src/build/x.ts")),
            "{hits:?}"
        );
        assert!(
            !hits
                .iter()
                .any(|p| p.starts_with("dist/") || p.ends_with(".tsbuildinfo")),
            "{hits:?}"
        );
        let note = notes
            .iter()
            .find(|n| n.contains("not content-scanned"))
            .expect("expected a not-checked note for generated files");
        assert!(note.contains("dist/app.js"), "{note}");
        assert!(note.contains("a.tsbuildinfo"), "{note}");
        assert!(!note.contains("dist/empty.js"), "{note}");
        assert!(!note.contains("dist/logo.png"), "{note}");
        assert!(note.contains("generated-output defaults"), "{note}");
        assert!(note.contains("full_scan_ignore_paths = []"), "{note}");

        // Opting out scans the generated files and drops the note.
        let mut cfg = RepoConfig::default();
        cfg.security.full_scan_ignore_paths = Vec::new();
        let (_n, findings, opt_out_notes) =
            run_security_checks(&dir, &args, &cfg).expect("full check, no defaults");
        assert!(findings.iter().any(|f| f.path.starts_with("dist/")));
        assert!(
            !opt_out_notes
                .iter()
                .any(|n| n.contains("not content-scanned")),
            "{opt_out_notes:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_output_custom_ignore_wording_and_clean_warn_gate() {
        let dir = temp_repo("generated-custom-warn");
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::write(dir.join("dist/app.js"), "export const ok = 1;\n").unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Warn,
            allowlist: Vec::new(),
        };

        // User-configured full_scan_ignore_paths uses distinct wording.
        let mut custom = RepoConfig::default();
        custom.security.full_scan_ignore_paths = vec!["dist".to_owned()];
        let (_n, custom_findings, custom_notes) =
            run_security_checks(&dir, &args, &custom).expect("full check, custom list");
        assert!(custom_findings.is_empty(), "{custom_findings:?}");
        let custom_note = custom_notes
            .iter()
            .find(|n| n.contains("not content-scanned"))
            .expect("expected a coverage note for custom full_scan_ignore_paths");
        assert!(
            custom_note.contains("full_scan_ignore_paths in .gitgo/config.toml"),
            "{custom_note}"
        );
        assert!(
            !custom_note.contains("generated-output defaults"),
            "{custom_note}"
        );

        // Clean repo with generated output must not fail `--full --fail-on warn`.
        let rep = evaluate(&args).expect("clean full evaluate");
        assert_eq!(rep.blocking, 0, "{:?}", rep.findings);
        assert_eq!(rep.warnings, 0, "{:?}", rep.findings);
        assert!(
            rep.notes.iter().any(|n| n.contains("not content-scanned")),
            "{:?}",
            rep.notes
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_files_do_not_starve_source_scan_or_tracked_backfill() {
        let dir = temp_repo("generated-no-starve");
        for sub in [".next/chunks", "dist/assets", "src"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let pem = format!(
            "-----{}-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----{}-----\n",
            "BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY"
        );
        for idx in 0..8 {
            let next_path = dir.join(format!(".next/chunks/chunk-{idx:02}.js"));
            let dist_path = dir.join(format!("dist/assets/bundle-{idx:02}.js"));
            std::fs::write(next_path, format!("/* generated */\n{pem}")).unwrap();
            std::fs::write(dist_path, format!("/* bundle {idx} */\n{pem}")).unwrap();
        }
        let stripe_key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
        let tracked_key = format!("sk_live_{}", "7a8b9c0d1e2f3a4b5c6d7e8f");
        std::fs::write(
            dir.join("src/app.ts"),
            format!("export const key = \"{stripe_key}\";\n"),
        )
        .unwrap();
        std::fs::write(dir.join(".gitignore"), "src/force_tracked.ts\n").unwrap();
        std::fs::write(
            dir.join("src/force_tracked.ts"),
            format!("export const backup = \"{tracked_key}\";\n"),
        )
        .unwrap();
        git(&dir, &["add", ".gitignore", "src/app.ts"]);
        git(&dir, &["add", "-f", "src/force_tracked.ts"]);
        git(
            &dir,
            &["commit", "-q", "-m", "add src and tracked ignored file"],
        );

        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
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
        let (mut seen, mut findings, mut notes) = (HashSet::new(), Vec::new(), Vec::new());
        let limits = TreeScanLimits {
            max_files: 6,
            max_generated_files: 3,
        };
        let total_scanned = scan_tree_with_limits(
            &dir,
            &args,
            &RepoConfig::default(),
            Some(&dir),
            None,
            &mut seen,
            &mut findings,
            &mut notes,
            limits,
        )
        .expect("bounded tree scan");

        assert!(
            !findings.iter().any(|f| f.rule_code == "check_capped"),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.path == "src/app.ts"),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.path == "src/force_tracked.ts"),
            "{findings:?}"
        );
        let gen_secret_hits = findings
            .iter()
            .filter(|f| {
                (f.path.starts_with(".next/") || f.path.starts_with("dist/"))
                    && f.rule_code == "sec:secret_content"
                    && f.detail.to_ascii_lowercase().contains("private key")
            })
            .count();
        assert_eq!(gen_secret_hits, 3, "{findings:?}");
        assert!(
            total_scanned <= 9,
            "expected bounded scan, got {total_scanned}"
        );
        assert!(
            notes.iter().any(|n| n.contains("not content-scanned")),
            "{notes:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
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
            specs: None,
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
            specs: None,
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
    fn bomless_utf16_cjk_source_reaches_the_secret_scan() {
        // Mostly CJK text, no BOM: ASCII units are `xx 00` on disk, so the
        // bytes hold NULs and must not be taken for binary.
        let fake = format!("sk_live_{}", "1234567890abcdef12345678");
        let mut text = String::new();
        for _ in 0..20 {
            text.push_str("// 支付服务配置文件，请勿手动修改。这里是生成的类型定义。\n");
        }
        text.push_str("import Stripe from 'stripe';\nexport const 支付 = new Stripe(\"");
        text.push_str(&fake);
        text.push_str("\");\n");
        text.push_str(
            "export async function 创建() { return stripe.paymentIntents.create({ amount: 100, currency: 'usd' }); }\n",
        );
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(
            gitgo_core::encoding::detect_utf16(&bytes),
            Some(gitgo_core::encoding::TextEncoding::Utf16Le)
        );
        match decode_scannable_bytes("types_db.ts", &bytes) {
            ScannedContent::Text { text: decoded, .. } => {
                assert!(decoded.contains(&fake), "secret key must reach the scan");
                assert!(decoded.contains("stripe.paymentIntents.create"));
            }
            _ => panic!("BOM-less UTF-16 CJK source was not read as text"),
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
                    detail_missing: false,
                    line: None,
                }],
                delta: Some(DepsDelta {
                    introduced: 1,
                    fixed: Some(2),
                    fixed_advisories: Vec::new(),
                    preexisting: 3,
                    changed_lockfiles: 1,
                    advisories_checked: true,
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
            specs: None,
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
            specs: None,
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
        // A comment naming an allow pattern no longer allows the secret next to it.
        for quiet in ["src/inline.ts", "src/next.py", "src/supabase.ts"] {
            assert!(
                !findings.iter().any(|f| f.path == quiet),
                "{quiet} was allowed on its line: {findings:?}"
            );
        }
        for loud in [
            "src/allowed.ts",
            "src/forged.ts",
            "src/plain.ts",
            "src/ignored_wrong_line.ts",
        ] {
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
    fn allow_patterns_match_key_or_value_never_comments_and_preserve_urls() {
        let pats = vec![
            "env\\(.*\\)".to_owned(),
            "demo_token".to_owned(),
            "https://demo.example.com".to_owned(),
            "postgres://demo:pass@localhost".to_owned(),
            "file:///tmp/demo".to_owned(),
        ];
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");

        // Comment bypass attempts across //, #, /* */, -- , Rust lifetimes, and escaped quotes.
        for bypass in [
            format!("export const k = \"{key}\"; // env(prod)"),
            format!("export const k = \"{key}\"; // demo_token"),
            format!("API_KEY = \"{key}\" # demo_token"),
            format!("API_KEY = \"{key}\"#demo_token"),
            format!("export const k = \"{key}\" /* demo_token */"),
            format!("/* demo_token */ export const k = \"{key}\""),
            format!("export const k = /* demo_token */ \"{key}\""),
            format!("export const k = \"{key}\" /* unclosed demo_token"),
            format!("SELECT '{key}' -- demo_token"),
            format!("let k: &'static str = \"{key}\"; // demo_token"),
            format!("const k = \"{key}\\\" // not comment\"; // demo_token"),
            "// demo_token = \"x\"".to_owned(),
            "# demo_token = \"x\"".to_owned(),
            "-- demo_token = \"x\"".to_owned(),
        ] {
            assert!(
                !allow_subject_matches(&bypass, &pats),
                "comment bypass must NOT match: {bypass}"
            );
        }

        // Legitimate key/value matches, URLs with `://`, quoted `#`, backticks, and inline C#.
        for allowed in [
            "const url = \"env(STRIPE_KEY)\"; // real",
            "demo_token = \"x\"",
            "const url = \"https://demo.example.com/v1\"; // comment",
            "const url = 'https://demo.example.com/v1'; # comment",
            "const url = `https://demo.example.com/${id}`; /* comment */",
            "DATABASE_URL = \"postgres://demo:pass@localhost/db\" # local",
            "DATABASE_URL = postgres://demo:pass@localhost/db # unquoted url",
            "FILE_URL = \"file:///tmp/demo/key.txt\" // local",
            "FILE_URL = file:///tmp/demo/key.txt",
            "const link = \"https://example.com/page#demo_token\";",
            "LINK = https://example.com/page#demo_token",
            "const label = \"C#\" + \"_demo_token\";",
            "/* harmless note */ const tok = \"demo_token\";",
            "<!-- harmless note --> const tok = \"demo_token\";",
        ] {
            assert!(
                allow_subject_matches(allowed, &pats),
                "legitimate allow pattern should match: {allowed}"
            );
        }
    }

    #[test]
    fn allow_patterns_block_comment_raw_string_and_regex_bypasses_r1_h2() {
        let pats = vec!["env\\(.*\\)".to_owned(), "demo_token".to_owned()];
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");

        let bypasses = [
            // 1. Multiline block-comment closers (single-line tail & nested)
            format!(" demo_token */ const k = \"{key}\";"),
            format!(" \"demo_token */ const k = \"{key}\";"),
            format!("/* inner */ demo_token */ let k = \"{key}\";"),
            format!(" demo_token --> <input value=\"{key}\">"),
            format!(" \"demo_token --> <input value=\"{key}\">"),
            // 2a. Go raw backtick strings & JS template literals
            format!("k := `{key}\\` // demo_token"),
            format!("k := `{key}\\ ` // demo_token"),
            format!("const k = `{key}\\``; // demo_token"),
            format!("const k = `${{\"{key}`\"}}`; // demo_token"),
            format!("const k = `${{\"{key}\" /* demo_token */}}`;"),
            // 2b. Rust raw strings & Python raw strings
            format!("let k = r\"{key}\\\"; // demo_token"),
            format!("let k = r#\"{key}\"#; // demo_token"),
            format!("let k = r#\"{key}\"\"#; // demo_token"),
            format!("let k = r#\"{key}\\\"#; // demo_token"),
            format!("let k = r##\"{key}\"#\"##; // demo_token"),
            format!("let k = br#\"{key}\\\"#; // demo_token"),
            format!("let k = cr#\"{key}\\\"#; // demo_token"),
            format!("k = r\"{key}\\\"\" # demo_token"),
            // 2c. Python / TOML / Kotlin triple-quoted & single-quoted escapes
            format!("k = \"\"\"{key}\" \"\"\" # demo_token"),
            format!("k = '''{key}' ''' # demo_token"),
            format!("k = \"\"\"{key}\\\"\"\"\" # demo_token"),
            format!("k = r\"\"\"{key}\" \"\"\" # demo_token"),
            format!("k = '''{key}\\''' # demo_token"),
            format!("val k = \"\"\"{key}\\\"\"\" // demo_token"),
            format!("k = '{key}\\' # demo_token"),
            format!("const k = '{key}\\''; // demo_token"),
            // 2d. JS regex literals & slash-prefixed .env values
            format!("const re = /\"/; const k = \"{key}\"; // demo_token"),
            format!("const k = /\"/.test(x) ? \"{key}\" : \"a\"; // demo_token"),
            format!("const re = /[\"\\/]/, k = \"{key}\"; // demo_token"),
            format!("return /\"/.test(x) ? \"{key}\" : \"\"; // demo_token"),
            format!("const k = /* note */ /\"/.test(x) ? \"{key}\" : \"a\"; // demo_token"),
            format!("KEY=/{key} # demo_token /"),
            // 6. HTML/XML comments
            format!("<!-- demo_token --> <input value=\"{key}\">"),
            format!("<input value=\"{key}\"> <!-- demo_token -->"),
            format!("<input value=\"{key}\"> <!-- demo_token"),
        ];
        for bypass in &bypasses {
            assert!(
                !allow_subject_matches(bypass, &pats),
                "R1-H2 bypass must NOT match: {bypass}"
            );
        }

        // File-level multiline block comment tracking (even when quotes balance inside comments).
        let multiline_c = format!("/*\n \"demo_token */ const k = \"{key}\"; // \"\n");
        let multiline_c_lines: Vec<&str> = multiline_c.lines().collect();
        assert!(!allow_subject_matches_in_lines(
            &multiline_c_lines,
            2,
            &pats
        ));
        assert!(!allow_subject_matches_in_text(&multiline_c, 2, &pats));

        let multiline_html =
            format!("<!--\n \"demo_token --> <input value=\"{key}\"> <!-- \" -->\n");
        let multiline_html_lines: Vec<&str> = multiline_html.lines().collect();
        assert!(!allow_subject_matches_in_lines(
            &multiline_html_lines,
            2,
            &pats
        ));
        assert!(!allow_subject_matches_in_text(&multiline_html, 2, &pats));
    }

    #[test]
    fn allow_patterns_block_url_hash_sql_and_multistmt_bypasses_r1_h2() {
        let pats = vec![
            "env\\(.*\\)".to_owned(),
            "demo_token".to_owned(),
            "https://demo.example.com".to_owned(),
            "postgres://demo:pass@localhost".to_owned(),
            "file:///tmp/demo".to_owned(),
        ];
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");

        let bypasses = [
            // 3. Unconstrained `://` URL heuristic bypasses
            format!("const k = ok ? \"{key}\" :// demo_token"),
            format!("{{ k: \"{key}\", x:// demo_token"),
            format!("{{ k: \"{key}\", http:// demo_token"),
            format!("{{ k: \"{key}\", http://demo_token"),
            // 4. `#` after identifier/digit
            format!("k = \"{key}\" + x#demo_token"),
            format!("k = \"{key}\" + 0#demo_token"),
            format!("k = \"{key}\" + c# demo_token"),
            format!("k = \"{key}\" + C# demo_token"),
            format!("k = \"{key}\" + C#demo_token"),
            // 5. SQL/Lua `--` without trailing space
            format!("SELECT '{key}' --demo_token"),
            format!("SELECT '{key}'--demo_token"),
            format!("local k = \"{key}\"--demo_token"),
            format!("SELECT '{key}', x--demo_token"),
            "--demo_token = \"x\"".to_owned(),
            // 7. Multi-statement and multi-assignment smuggling
            format!("const k = \"{key}\"; const x = \"demo_token\";"),
            format!("const x = \"demo_token\"; const k = \"{key}\";"),
            format!("const k = \"{key}\", x = \"demo_token\";"),
            format!("const x = \"demo_token\", k = \"{key}\";"),
            format!("{{ k: \"{key}\", x: \"demo_token\" }}"),
            format!("{{\"x\": \"demo_token\", \"k\": \"{key}\"}}"),
            format!("k, x = \"{key}\", \"demo_token\""),
        ];
        for bypass in &bypasses {
            assert!(
                !allow_subject_matches(bypass, &pats),
                "R1-H2 bypass must NOT match: {bypass}"
            );
        }

        // Legitimate constructs remain allowed.
        for allowed in [
            "const a = \"demo_token\"; const b = \"env(STRIPE_KEY)\";",
            "const x = env(\"STRIPE_KEY\", \"fallback\");",
            "const cfg = { token: \"demo_token\", };",
            "let demo_token: Result<String, Error> = Ok(\"x\");",
            "let s = r#\"demo_token\"#;",
            "let s = r\"demo_token\";",
            "k = \"\"\"demo_token\"\"\"",
            "postgres://demo:pass@localhost/db",
            "https://demo.example.com/v1#frag",
            "const demo_token = `hello \\` world`;",
        ] {
            assert!(
                allow_subject_matches(allowed, &pats),
                "legitimate allow pattern should match: {allowed}"
            );
        }
        assert!(allow_subject_matches("LANG = C#", &["C#".to_owned()]));
        assert!(allow_subject_matches("LANG = F#", &["F#".to_owned()]));
    }

    #[test]
    fn staged_check_blocks_r1_h2_comment_and_multistmt_secret_smuggling() {
        let dir = temp_repo("r1-h2-smuggle");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let key = format!("sk_live_{}", "9a8b7c6d5e4f3a2b1c0d9e8f");
        let files = [
            (
                "src/multiline.ts",
                format!("/*\n demo_token */ export const k = \"{key}\";\n"),
            ),
            (
                "src/multiline_quote.ts",
                format!("/*\n \"demo_token */ export const k = \"{key}\"; // \"\n"),
            ),
            (
                "src/raw.go",
                format!("package p\nvar k = `{key}\\` // demo_token\n"),
            ),
            (
                "src/raw.rs",
                format!("const K: &str = r#\"{key}\\\"#; // demo_token\n"),
            ),
            (
                "src/triple.py",
                format!("k = \"\"\"{key}\" \"\"\" # demo_token\n"),
            ),
            (
                "src/multi_after.ts",
                format!("export const k = \"{key}\"; export const x = \"demo_token\";\n"),
            ),
            (
                "src/multi_before.ts",
                format!("export const x = \"demo_token\"; export const k = \"{key}\";\n"),
            ),
            (
                "src/html.html",
                format!("<!-- demo_token --> <input value=\"{key}\">\n"),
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
        for (path, _) in &files {
            assert!(
                findings
                    .iter()
                    .any(|f| f.path == *path && f.severity == SecSeverity::Block),
                "{path} must still block under allow_patterns: {findings:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_allow_entries_drop_their_rule_on_their_path_only() {
        use gitgo_inventory::config::SecurityAllow;
        let cfg = RepoConfig::parse_bytes(
            b"[[security.allow]]\npath = \"fixtures/*.ts\"\nrule = \"secret_content\"\nreason = \"test fixture\"\n",
        )
        .expect("config");
        let finding = |path: &str, rule: &str, detail: &str| Finding {
            rule_code: rule.to_owned(),
            pattern_key: "secret_content".to_owned(),
            severity: SecSeverity::Block,
            path: path.to_owned(),
            line: 1,
            title: String::new(),
            detail: detail.to_owned(),
        };
        let mut findings = vec![
            finding("fixtures/a.ts", "sec:secret_content", "Detected a key"),
            finding("fixtures/a.ts", "secret_content", "line 1: adds a key"),
            finding("src/a.ts", "sec:secret_content", "Detected a key"),
            finding(
                "fixtures/a.ts",
                "sec:secret_content",
                "Detected PEM Private Key header",
            ),
            finding("fixtures/a.ts", "sec:bidi_trojan", "bidi"),
        ];
        let used = apply_security_allow(&mut findings, &cfg.security.allow);
        assert_eq!(used.len(), 1);
        let (entry, count): (&SecurityAllow, usize) = used[0];
        assert_eq!((entry.path.as_str(), count), ("fixtures/*.ts", 2));
        assert_eq!(findings.len(), 3, "{findings:?}");
        assert!(findings.iter().any(|f| f.path == "src/a.ts"));
        assert!(
            findings
                .iter()
                .any(|f| f.detail.to_ascii_lowercase().contains("private key"))
        );
        assert!(findings.iter().any(|f| f.rule_code == "sec:bidi_trojan"));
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
            detail_missing: false,
            line: None,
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
            format!("export const my_custom_demo_marker = \"{fake_live}\";\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("src/comment_bypass.ts"),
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
            specs: None,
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
            rep.findings
                .iter()
                .any(|f| f.path == "src/comment_bypass.ts" && f.severity == SecSeverity::Block),
            "trailing comment containing --allowlist pattern must NOT suppress a live secret: {:?}",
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
            specs: None,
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
            specs: None,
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

    #[test]
    fn glob_match_double_star_slash_requires_boundary_l1() {
        assert!(!glob_match("foo**/bar", "foobar"));
        assert!(!glob_match("foo**/bar", "fooXbar"));
        assert!(glob_match("foo**/bar", "foo/bar"));
        assert!(glob_match("foo**/bar", "foo123/bar"));
        assert!(glob_match("**/bar", "bar"));
        assert!(glob_match("**/bar", "a/b/bar"));
        assert!(glob_match("foo/**/bar", "foo/bar"));
        assert!(glob_match("foo/**/bar", "foo/x/y/bar"));
    }

    #[test]
    fn allow_patterns_reject_wildcards_and_non_suppressible_rules_hold_h5() {
        // Wildcard-only or single-char patterns must never match.
        for bad in ["*", "**", ".*", "*.*", "a", "*a*"] {
            let pat = vec![bad.to_owned()];
            assert!(
                !matches_allow_pattern("const x = 2 * 3; // secret a", &pat),
                "pattern `{bad}` must be rejected"
            );
        }
        assert!(matches_allow_pattern(
            "token = demo_token_123",
            &["demo_token".to_owned()]
        ));

        // Non-suppressible rules include private keys, NUL content, CI changes,
        // history/message secrets, and not_scanned.
        assert!(is_non_suppressible(
            "secret_content",
            "line 1: contains an RSA private key"
        ));
        assert!(is_non_suppressible(
            "sec:secret_content",
            "PEM Private Key header"
        ));
        assert!(!is_non_suppressible(
            "sec:secret_content",
            "hardcoded API token"
        ));
        for code in [
            "sec:nul_content",
            "ci_change",
            "secret_in_history",
            "secret_in_message",
            "not_scanned",
            "sec:bidi_trojan",
        ] {
            assert!(
                is_non_suppressible(code, "any"),
                "{code} must not be suppressible"
            );
        }

        // Source-line-only matching: an allow_pattern that only appears in the
        // English finding detail ("hardcoded") must NOT suppress a finding whose
        // source line does not match.
        let mut findings = Vec::new();
        let mut seen = HashSet::new();
        let cfg = RepoConfig::parse_bytes(b"[security]\nallow_patterns = [\"hardcoded\"]\n")
            .expect("parse cfg");
        let code_hits = vec![security_gate::SecurityHit {
            rule_code: "sec:shell_injection".into(),
            pattern_key: "shell_injection".into(),
            severity: GateSeverity::Block,
            path: "app.js".into(),
            line: 1,
            title: "Shell injection".into(),
            detail: "hardcoded english description only".into(),
        }];
        push_full_security_hits(
            code_hits,
            &["exec(userInput);"],
            false,
            &cfg,
            &mut seen,
            &mut findings,
        );
        assert_eq!(
            findings.len(),
            1,
            "allow_patterns must match source line, not English detail: {findings:?}"
        );
    }

    #[test]
    fn osv_fixed_in_semver_ranges_no_downgrade_and_annotations_h6() {
        // Semver ordering: prerelease < release, zero-padded core equality.
        use gitgo_inventory::version::compare;
        use std::cmp::Ordering::{Equal, Less};
        assert_eq!(compare("1.2.0-alpha.1", "1.2"), Some(Less));
        assert_eq!(compare("1.2", "1.2.0"), Some(Equal));

        // Multi-branch OSV ranges: pick only from the range covering installed.
        let v = json!({
            "id": "GHSA-range-test",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]
                    },
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "2.0.0"}, {"fixed": "2.1.0"}]
                    }
                ]
            }]
        });
        let fixes = extract_osv_affected_fixes(&v);
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "1.1.0").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "2.0.0-rc.1").as_deref(),
            None,
            "2.0.0-rc.1 is outside [1.0.0, 1.2.3) and below 2.0.0"
        );
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "2.0.5").as_deref(),
            Some("2.1.0")
        );
        // Never downgrade when installed >= highest fixed version.
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "3.0.0"),
            None,
            "must never suggest a downgrade when no fix > installed"
        );
        // Strict `>`: equal to fixed is not a fix upgrade.
        assert_eq!(pick_fixed_version(&fixes, "npm", "pkg", "2.1.0"), None);

        // Grouped summary annotations for major upgrade + partial unpatched.
        let advisories = vec![
            DepAdvisory {
                id: "GHSA-0001".into(),
                ecosystem: "npm".into(),
                package: "foo".into(),
                version: "1.4.0".into(),
                path: "package-lock.json".into(),
                severity: Some("high".into()),
                aliases: Vec::new(),
                summary: Some("vuln 1".into()),
                fixed_in: Some("2.0.1".into()),
                direct: true,
                dev: false,
                delta_status: None,
                detail_missing: false,
                line: None,
            },
            DepAdvisory {
                id: "GHSA-0002".into(),
                ecosystem: "npm".into(),
                package: "foo".into(),
                version: "1.4.0".into(),
                path: "package-lock.json".into(),
                severity: Some("medium".into()),
                aliases: Vec::new(),
                summary: Some("vuln 2".into()),
                fixed_in: None,
                direct: true,
                dev: false,
                delta_status: None,
                detail_missing: false,
                line: None,
            },
        ];
        let mut rendered = String::new();
        render_grouped_dep_advisories(&mut rendered, &advisories);
        assert!(
            rendered.contains("fix: upgrade to >=2.0.1")
                && rendered.contains("(major upgrade)")
                && rendered.contains("(partial — 1 unpatched)"),
            "expected major upgrade + partial unpatched annotations:\n{rendered}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn osv_cache_hardening_enforces_perms_symlinks_and_id_match_h4() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = std::env::temp_dir().join(format!(
            "gitgo-osv-cache-h4-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let cache = base.join("osv");
        let val = json!({"id": "GHSA-abcd-1234-ef56", "summary": "ok"});
        assert!(store_cached_osv_json_in(
            &cache,
            "GHSA-abcd-1234-ef56",
            &val
        ));

        let dir_mode = std::fs::symlink_metadata(&cache)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "cache dir must be 0700");
        let file_path = cache.join("GHSA-abcd-1234-ef56.json");
        let file_mode = std::fs::symlink_metadata(&file_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "cache file must be 0600");
        assert_eq!(
            load_cached_osv_json_in(&cache, "GHSA-abcd-1234-ef56").as_ref(),
            Some(&val)
        );

        // Mismatched JSON `id` must be rejected.
        let poisoned = cache.join("GHSA-fake-0000-0000.json");
        std::fs::write(&poisoned, br#"{"id":"GHSA-other-9999-9999"}"#).unwrap();
        std::fs::set_permissions(&poisoned, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_cached_osv_json_in(&cache, "GHSA-fake-0000-0000"), None);

        // Symlinked cache entry must be rejected by O_NOFOLLOW.
        let sym = cache.join("GHSA-sym-0000-0000.json");
        std::os::unix::fs::symlink(&file_path, &sym).unwrap();
        assert_eq!(load_cached_osv_json_in(&cache, "GHSA-sym-0000-0000"), None);

        // Symlinked cache directory must be refused for both load and store.
        let sym_dir = base.join("osv-link");
        std::os::unix::fs::symlink(&cache, &sym_dir).unwrap();
        assert_eq!(
            load_cached_osv_json_in(&sym_dir, "GHSA-abcd-1234-ef56"),
            None
        );
        assert!(!store_cached_osv_json_in(
            &sym_dir,
            "GHSA-abcd-1234-ef56",
            &val
        ));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn deps_delta_handles_lockfile_migration_and_fails_closed_on_corrupt_lockfile_m1() {
        let dir = temp_repo("deps-delta-m1");
        std::fs::write(
            dir.join("package.json"),
            "{\"name\":\"app\",\"dependencies\":{\"lodash\":\"4.17.20\"}}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("yarn.lock"),
            "# yarn lockfile v1\n\nlodash@^4.17.20:\n  version \"4.17.20\"\n",
        )
        .unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "init with yarn"]);

        // 1) Migrate `yarn.lock` -> `pnpm-lock.yaml` with the same `lodash@4.17.20`.
        std::fs::remove_file(dir.join("yarn.lock")).unwrap();
        std::fs::write(
            dir.join("pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n",
        )
        .unwrap();
        git(&dir, &["add", "-A"]);

        let args = CheckArgs {
            security: false,
            deps: true,
            ..staged_args(&dir)
        };
        let rep = evaluate(&args).expect("migration delta");
        let deps = rep.dependencies.expect("deps summary");
        assert_eq!(
            deps.packages, 0,
            "migrated lodash@4.17.20 must not be treated as newly introduced: {deps:?}"
        );
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.path == "yarn.lock" && f.rule_code == "dep:lockfile_without_manifest"),
            "deleted lockfile must not trigger lockfile_without_manifest: {:?}",
            rep.findings
        );

        // 2) Corrupt changed lockfile must fail closed with a Block finding.
        std::fs::write(dir.join("package-lock.json"), "{not valid json").unwrap();
        git(&dir, &["add", "package-lock.json"]);
        let rep_bad = evaluate(&args).expect("corrupt lockfile delta");
        assert!(
            rep_bad.findings.iter().any(|f| {
                f.path == "package-lock.json"
                    && f.rule_code == "dep:lockfile_unreadable"
                    && f.severity == SecSeverity::Block
            }),
            "unparseable changed lockfile must emit a Block finding: {:?}",
            rep_bad.findings
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_git_command_pins_extra_helpers_and_gates_index_file_m2() {
        let dir = std::env::temp_dir();
        let non_staged = safe_git_command(&dir);
        let args: Vec<String> = non_staged
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for required in [
            "protocol.allow=never",
            "protocol.git.allow=never",
            "diff.external=",
            "gpg.program=false",
            "core.gitProxy=",
            "core.askPass=",
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing pin `{required}` in {args:?}"
            );
        }
        assert!(
            non_staged
                .get_envs()
                .any(|(k, v)| k == "GIT_INDEX_FILE" && v.is_none()),
            "non-staged safe_git_command must explicitly remove GIT_INDEX_FILE"
        );
    }
}

#[cfg(test)]
mod deps_fix_tests {
    use super::*;

    fn adv(
        id: &str,
        pkg: &str,
        ver: &str,
        sev: &str,
        summary: Option<&str>,
        fixed: Option<&str>,
    ) -> DepAdvisory {
        DepAdvisory {
            id: id.into(),
            ecosystem: "npm".into(),
            package: pkg.into(),
            version: ver.into(),
            path: "pnpm-lock.yaml".into(),
            severity: Some(sev.into()),
            aliases: Vec::new(),
            summary: summary.map(str::to_owned),
            fixed_in: fixed.map(str::to_owned),
            direct: true,
            dev: false,
            delta_status: None,
            detail_missing: false,
            line: None,
        }
    }

    #[test]
    fn next_14_2_3_hint_names_the_same_major_fix_and_counts_the_major_upgrade() {
        let mut advs = vec![adv(
            "GHSA-a",
            "next",
            "14.2.3",
            "high",
            Some("s"),
            Some("14.2.35"),
        )];
        for i in 0..26 {
            advs.push(adv(
                &format!("GHSA-m{i}"),
                "next",
                "14.2.3",
                "high",
                Some("s"),
                Some("15.5.29"),
            ));
        }
        advs.push(adv("GHSA-none", "next", "14.2.3", "low", None, None));
        let mut out = String::new();
        render_grouped_dep_advisories(&mut out, &advs);
        assert!(
            out.contains(
                "fix: upgrade to >=14.2.35; 26 advisories need >=15.5.29 (major upgrade) (partial — 1 unpatched)"
            ),
            "{out}"
        );
        assert!(!out.contains("fix: upgrade to >=15.5.29"), "{out}");
    }

    #[test]
    fn pick_fixed_version_uses_the_range_covering_the_installed_version_and_prefers_releases() {
        let fixes = vec![(
            "npm".to_owned(),
            "pkg".to_owned(),
            vec![
                ("1.0.0".to_owned(), "1.2.3".to_owned()),
                ("2.0.0".to_owned(), "2.1.0".to_owned()),
            ],
        )];
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "2.0.5").as_deref(),
            Some("2.1.0")
        );
        assert_eq!(
            pick_fixed_version(&fixes, "npm", "pkg", "1.0.1").as_deref(),
            Some("1.2.3")
        );
        // A pre-release fix loses to a release fix in a later major.
        let rc = vec![(
            "pypi".to_owned(),
            "pkg".to_owned(),
            vec![
                ("0".to_owned(), "15.0.0-rc.1".to_owned()),
                ("0".to_owned(), "15.0.0".to_owned()),
            ],
        )];
        assert_eq!(
            pick_fixed_version(&rc, "pypi", "pkg", "14.2.3").as_deref(),
            Some("15.0.0")
        );
        // PyPI pre-release installed: the release of the same core is a fix.
        let pypi = vec![(
            "pypi".to_owned(),
            "pkg".to_owned(),
            vec![("0".to_owned(), "2.0".to_owned())],
        )];
        assert_eq!(
            pick_fixed_version(&pypi, "pypi", "pkg", "2.0rc1").as_deref(),
            Some("2.0")
        );
        // Epoch bump with the same numeric major (`1!1.0.1`) is NOT same-major
        // as epoch-0 `1.0.0`, so epoch-0 `2.0.0` (lower overall) wins over `1!1.0.1`,
        // while same-epoch `1!1.2.0` still beats `1!2.0.0` for `1!1.0.0`.
        let epoch_fixes = vec![(
            "pypi".to_owned(),
            "pkg".to_owned(),
            vec![
                ("0".to_owned(), "1!1.0.1".to_owned()),
                ("0".to_owned(), "2.0.0".to_owned()),
            ],
        )];
        assert_eq!(
            pick_fixed_version(&epoch_fixes, "pypi", "pkg", "1.0.0").as_deref(),
            Some("2.0.0")
        );
        let same_epoch = vec![(
            "pypi".to_owned(),
            "pkg".to_owned(),
            vec![
                ("1!1.0.0".to_owned(), "1!1.2.0".to_owned()),
                ("1!1.0.0".to_owned(), "1!2.0.0".to_owned()),
                ("1!1.0.0".to_owned(), "2!1.0.1".to_owned()),
            ],
        )];
        assert_eq!(
            pick_fixed_version(&same_epoch, "pypi", "pkg", "1!1.0.0").as_deref(),
            Some("1!1.2.0")
        );
    }

    #[test]
    fn fixed_section_lists_each_removed_advisory_by_package_version() {
        let fixed = vec![
            adv("GHSA-a", "next", "14.2.3", "critical", Some("s"), None),
            adv("GHSA-b", "next", "14.2.3", "high", Some("s"), None),
        ];
        let mut out = String::new();
        render_fixed_dep_advisories(&mut out, &fixed);
        assert!(out.contains("  fixed (2):"), "{out}");
        assert!(
            out.contains("next@14.2.3 [pnpm-lock.yaml]: GHSA-a (critical), GHSA-b (high)"),
            "{out}"
        );
    }

    #[test]
    fn fixed_is_not_counted_when_another_version_of_the_package_still_carries_the_id() {
        let removed = vec![
            adv(
                "GHSA-brace",
                "brace-expansion",
                "1.1.11",
                "medium",
                Some("s"),
                None,
            ),
            adv("GHSA-old", "next", "14.2.3", "high", Some("s"), None),
        ];
        let mut carried = HashSet::new();
        for k in advisory_alias_keys(&adv(
            "GHSA-brace",
            "brace-expansion",
            "2.0.1",
            "medium",
            None,
            None,
        )) {
            carried.insert(k);
        }
        let (fixed, still) = split_fixed_advisories(&removed, &carried);
        assert_eq!(still, 1);
        assert_eq!(fixed.len(), 1);
        assert_eq!(fixed[0].id, "GHSA-old");
    }

    #[test]
    fn withdrawn_osv_records_are_flagged_and_others_are_not() {
        let withdrawn =
            parse_hydrated_vuln(&json!({"id": "GHSA-w", "withdrawn": "2025-01-01T00:00:00Z"}));
        assert!(withdrawn.withdrawn);
        let live = parse_hydrated_vuln(&json!({"id": "GHSA-l", "withdrawn": null}));
        assert!(!live.withdrawn);
    }

    #[test]
    fn json_summary_fallback_matches_the_text_wording() {
        let advisories = vec![adv(
            "GHSA-nosum",
            "next",
            "14.2.3",
            "high",
            None,
            Some("14.2.35"),
        )];
        let mut findings = Vec::new();
        push_advisory_findings(&advisories, 3, &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].detail.starts_with("no summary provided"),
            "{}",
            findings[0].detail
        );
        let mut out = String::new();
        render_grouped_dep_advisories(&mut out, &advisories);
        assert!(out.contains("no summary provided"), "{out}");
    }

    #[test]
    fn bomless_utf16_decoding_populates_raw_utf8_fallback() {
        let text = "export const ok = 42;\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        match decode_scannable_bytes("types.ts", &bytes) {
            ScannedContent::Text {
                text: decoded,
                raw_utf8_fallback: Some(raw),
            } => {
                assert_eq!(decoded, text);
                assert_eq!(raw.len(), bytes.len());
            }
            _ => panic!("expected UTF-16 text with raw_utf8_fallback"),
        }
    }

    #[test]
    fn scan_tree_file_enforces_non_suppressible_rules_even_without_full_rules() {
        let dir = super::tests::temp_repo("non-suppressible-nonfull");
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        let pem = format!(
            "-----{}-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----{}-----\n",
            "BEGIN RSA PRIVATE KEY", "END RSA PRIVATE KEY"
        );
        let payload = format!(
            "{pem}const x = /* \u{202e}evil */ 1;\n<<<<<<< HEAD\nconst a = 1;\n=======\nconst a = 2;\n>>>>>>> feat\n"
        );
        let file = dir.join("dist/leak.ts");
        std::fs::write(&file, payload).unwrap();

        let mut seen = HashSet::new();
        let mut findings = Vec::new();
        let mut too_large = Vec::new();
        let mut generated = Vec::new();
        let scanned = scan_tree_file(
            "dist/leak.ts",
            &file,
            None,
            false,
            true,
            &RepoConfig::default(),
            &mut seen,
            &mut findings,
            &mut too_large,
            &mut generated,
        );
        assert_eq!(scanned, TreeFileScan::ScannedGenerated);
        assert_eq!(generated, vec!["dist/leak.ts"]);
        assert!(
            findings.iter().any(|f| f.rule_code == "sec:secret_content"
                && f.detail.to_ascii_lowercase().contains("private key")),
            "PEM private key must not be skipped: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.rule_code == "sec:bidi_trojan"),
            "BiDi trojan must not be skipped: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.rule_code == "conflict_markers"),
            "conflict markers must not be skipped: {findings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_not_checked_emits_note_and_survives_ignored_first_call_path() {
        let dir = super::tests::temp_repo("api-not-checked-note");
        std::fs::create_dir_all(dir.join(".gitgo")).unwrap();
        std::fs::create_dir_all(dir.join("app")).unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::create_dir_all(dir.join("empty-specs")).unwrap();
        std::fs::write(
            dir.join(".gitgo/config.toml"),
            "[security]\nignore_paths = [\"app/**\"]\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name": "app", "dependencies": {"stripe": "^23.2.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("src/stripe.ts"),
            "import Stripe from 'stripe';\nexport const stripe = new Stripe(process.env.STRIPE_KEY!, { apiVersion: '2026-11-18.endive' });\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("app/a.ts"),
            "import { stripe } from '../src/stripe';\nexport async function demo(id: string) {\n  return stripe.subscriptionItems.reportUsage(id, { quantity: 1 });\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/billing.ts"),
            "import { stripe } from './stripe';\nexport async function report(id: string) {\n  return stripe.subscriptionItems.reportUsage(id, { quantity: 1 });\n}\n",
        )
        .unwrap();

        let args = CheckArgs {
            path: dir.clone(),
            security: false,
            deps: false,
            api: true,
            specs: Some(dir.join("empty-specs")),
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Warn,
            allowlist: Vec::new(),
        };
        let rep = evaluate(&args).expect("api check");
        assert_eq!(rep.blocking, 0, "{:?}", rep.findings);
        assert_eq!(rep.warnings, 0, "{:?}", rep.findings);
        assert!(
            rep.notes
                .iter()
                .any(|n| n.contains("not checked") && n.contains("2026-11-18.endive")),
            "grouped api:not_checked note must survive ignored calls[0].path: {:?}",
            rep.notes
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn osv_skips_git_ranges_rejects_unparseable_introduced_and_handles_empty_withdrawn() {
        let v = json!({
            "id": "GHSA-git-and-semver",
            "affected": [{
                "package": {"ecosystem": "npm", "name": "pkg"},
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [{"introduced": "0"}, {"fixed": "1.0.5"}]
                    },
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "not-a-version-sha"},
                            {"fixed": "1.0.6"},
                            {"introduced": "1.0.0"},
                            {"fixed": "1.2.0"}
                        ]
                    }
                ]
            }]
        });
        let hydrated = parse_hydrated_vuln(&v);
        assert_eq!(
            pick_fixed_version(&hydrated.affected_fixes, "npm", "pkg", "1.0.1").as_deref(),
            Some("1.2.0"),
            "GIT ranges and unparseable introduced bounds must be rejected: {:?}",
            hydrated.affected_fixes
        );
        let unparseable_only = vec![(
            "npm".to_owned(),
            "pkg".to_owned(),
            vec![("deadbeefcafe".to_owned(), "1.2.0".to_owned())],
        )];
        assert_eq!(
            pick_fixed_version(&unparseable_only, "npm", "pkg", "1.0.1"),
            None
        );

        assert!(!parse_hydrated_vuln(&json!({"id": "GHSA-1", "withdrawn": ""})).withdrawn);
        assert!(!parse_hydrated_vuln(&json!({"id": "GHSA-2", "withdrawn": "   "})).withdrawn);
        assert!(!parse_hydrated_vuln(&json!({"id": "GHSA-3", "withdrawn": false})).withdrawn);
        assert!(!parse_hydrated_vuln(&json!({"id": "GHSA-4", "withdrawn": null})).withdrawn);
        assert!(
            parse_hydrated_vuln(&json!({"id": "GHSA-5", "withdrawn": "2025-01-01T00:00:00Z"}))
                .withdrawn
        );
    }
}

#[cfg(test)]
mod dep_report_tests {
    use super::*;
    use std::cell::Cell;

    fn pkg(eco: Ecosystem, name: &str, version: &str, path: &str) -> Package {
        Package {
            ecosystem: eco,
            name: name.to_owned(),
            version: version.to_owned(),
            path: gitgo_inventory::LockPath::from(path),
        }
    }

    fn line_of(text: &str, wanted: &str) -> usize {
        text.lines()
            .position(|l| l.trim_end_matches('\r') == wanted)
            .expect("fixture line")
            + 1
    }

    #[test]
    fn lockfile_line_finds_pnpm_packages_entry_not_snapshots() {
        let text = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      next:\n        specifier: 14.2.3\n        version: 14.2.3\n\npackages:\n\n  next@14.2.3:\n    resolution: {integrity: sha512-x}\n\n  '@scope/pkg@1.0.0':\n    resolution: {}\n\nsnapshots:\n\n  next@14.2.3(react@18.2.0):\n    dependencies: {}\n";
        assert_eq!(
            lockfile_line("pnpm-lock.yaml", text, "next", "14.2.3"),
            Some(line_of(text, "  next@14.2.3:"))
        );
        assert_eq!(
            lockfile_line("pnpm-lock.yaml", text, "@scope/pkg", "1.0.0"),
            Some(line_of(text, "  '@scope/pkg@1.0.0':"))
        );
        // Only in snapshots: no packages entry, so no line.
        let snap_only = "packages:\n\nsnapshots:\n\n  other@1.0.0:\n    dependencies: {}\n";
        assert_eq!(
            lockfile_line("pnpm-lock.yaml", snap_only, "other", "1.0.0"),
            None
        );
    }

    #[test]
    fn lockfile_line_handles_crlf_and_bom() {
        let lf = "packages:\n  a@1.0.0:\n    resolution: {}\n";
        let crlf = format!("\u{feff}{}", lf.replace('\n', "\r\n"));
        assert_eq!(lockfile_line("pnpm-lock.yaml", lf, "a", "1.0.0"), Some(2));
        assert_eq!(
            lockfile_line("pnpm-lock.yaml", &crlf, "a", "1.0.0"),
            Some(2)
        );
    }

    #[test]
    fn lockfile_line_finds_npm_cargo_yarn_and_requirements_entries() {
        let npm = "{\n  \"packages\": {\n    \"\": {},\n    \"node_modules/next\": {\n      \"version\": \"14.2.3\"\n    },\n    \"node_modules/a/node_modules/next\": {\n      \"version\": \"13.0.0\"\n    }\n  }\n}\n";
        assert_eq!(
            lockfile_line("package-lock.json", npm, "next", "14.2.3"),
            Some(4)
        );
        assert_eq!(
            lockfile_line("package-lock.json", npm, "next", "13.0.0"),
            Some(7)
        );

        let cargo = "version = 4\n\n[[package]]\nname = \"rsa\"\nversion = \"0.9.10\"\n";
        assert_eq!(lockfile_line("Cargo.lock", cargo, "rsa", "0.9.10"), Some(4));

        let yarn = "# yarn lockfile v1\n\n\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.11\"\n  resolved \"x\"\n";
        assert_eq!(
            lockfile_line("yarn.lock", yarn, "@babel/code-frame", "7.12.11"),
            Some(3)
        );

        let reqs = "flask==2.0.0\nRequests==2.31.0 \\\n    --hash=sha256:abc\n";
        assert_eq!(
            lockfile_line("requirements.txt", reqs, "requests", "2.31.0"),
            Some(2)
        );
    }

    #[test]
    fn lockfile_line_never_guesses() {
        assert_eq!(
            lockfile_line("pnpm-lock.yaml", "packages:\n  a@1.0.0:\n", "a", "2.0.0"),
            None
        );
        assert_eq!(
            lockfile_line("composer.lock", "{\"packages\":[]}", "a", "1.0.0"),
            None
        );
        assert_eq!(
            lockfile_line("Cargo.lock", "name = \"a\"\n", "a", "1.0.0"),
            None
        );
    }

    #[test]
    fn fixed_version_is_never_below_the_installed_one() {
        let fixes = |v: &[&str]| {
            vec![(
                "npm".to_owned(),
                "next".to_owned(),
                v.iter()
                    .map(|s| ("0".to_owned(), (*s).to_owned()))
                    .collect::<Vec<_>>(),
            )]
        };
        assert_eq!(
            pick_fixed_version(&fixes(&["13.5.1"]), "npm", "next", "14.2.3"),
            None
        );
        assert_eq!(
            pick_fixed_version(&fixes(&["14.2.25", "15.2.3"]), "npm", "next", "14.2.3").as_deref(),
            Some("14.2.25")
        );
        assert_eq!(
            pick_fixed_version(&fixes(&["15.2.3"]), "npm", "next", "14.2.3").as_deref(),
            Some("15.2.3")
        );
    }

    #[test]
    fn osv_summary_skips_markdown_headings_and_code() {
        let heading = json!({"details": "# Impact\n\nIt is possible to bypass. More text."});
        assert_eq!(
            extract_osv_summary(&heading).as_deref(),
            Some("It is possible to bypass.")
        );
        let emphasis = json!({"details": "### Summary\n\n**A** decompression bomb. More."});
        assert_eq!(
            extract_osv_summary(&emphasis).as_deref(),
            Some("A decompression bomb.")
        );
        let code_only = json!({"details": "```\nlet x = 1;\n```"});
        assert_eq!(extract_osv_summary(&code_only), None);
    }

    #[test]
    fn osv_record_fetch_retries_once_then_gives_up() {
        let calls = Cell::new(0usize);
        let flaky = |_: &str| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err("timeout".to_owned())
            } else {
                Ok(json!({"id": "x"}))
            }
        };
        assert!(fetch_osv_record("https://example.invalid/v1/vulns/x", flaky).is_ok());
        assert_eq!(calls.get(), 2);

        let calls = Cell::new(0usize);
        let down = |_: &str| {
            calls.set(calls.get() + 1);
            Err::<Value, String>("HTTP 503".to_owned())
        };
        assert!(fetch_osv_record("https://example.invalid/v1/vulns/x", down).is_err());
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn minor_and_major_moves_are_flagged_patch_moves_are_not() {
        assert!(is_minor_or_major_move("2.43.4", "2.120.0"));
        assert!(is_minor_or_major_move("14.2.3", "15.0.0"));
        assert!(!is_minor_or_major_move("1.2.3", "1.2.9"));
    }

    #[test]
    fn version_pairs_need_one_removed_and_one_added_version() {
        let old = [pkg(Ecosystem::Npm, "next", "14.2.3", "pnpm-lock.yaml")];
        let new = [pkg(Ecosystem::Npm, "next", "15.2.3", "pnpm-lock.yaml")];
        let pairs = version_jump_pairs(&old, &new);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].1.version, "15.2.3");
        let two_new = [
            pkg(Ecosystem::Npm, "next", "15.2.3", "pnpm-lock.yaml"),
            pkg(Ecosystem::Npm, "next", "14.2.9", "pnpm-lock.yaml"),
        ];
        assert!(version_jump_pairs(&old, &two_new).is_empty());
    }

    #[test]
    fn failed_detail_lookup_says_summary_not_read() {
        let adv = |id: &str| DepAdvisory {
            id: id.to_owned(),
            ecosystem: "npm".into(),
            package: "next".into(),
            version: "14.2.3".into(),
            path: "pnpm-lock.yaml".into(),
            severity: None,
            aliases: Vec::new(),
            summary: None,
            fixed_in: None,
            direct: false,
            dev: false,
            delta_status: None,
            detail_missing: true,
            line: None,
        };
        let mut findings = Vec::new();
        push_advisory_findings(&[adv("GHSA-f82v-jwr5-mffw")], 0, &mut findings);
        assert!(
            findings[0].detail.contains("summary not read"),
            "{}",
            findings[0].detail
        );
        assert_eq!(findings[0].line, 1);
    }

    #[test]
    fn monorepo_direct_dep_map_scopes_by_parent_dir() {
        let manifests = vec![ManifestSummary {
            path: "apps/web/package.json".into(),
            ecosystem: Ecosystem::Npm,
            lockfile: false,
            dependencies: vec![gitgo_inventory::DirectDep {
                name: "next".into(),
                version: None,
                requirement: Some("14.2.3".into()),
                direct: true,
                dev: false,
            }],
        }];
        let direct_map = build_direct_dep_map(&manifests);
        let mk = |path: &str| DepAdvisory {
            id: "GHSA-1".into(),
            ecosystem: "npm".into(),
            package: "next".into(),
            version: "14.2.3".into(),
            path: path.into(),
            severity: Some("high".into()),
            aliases: Vec::new(),
            summary: None,
            fixed_in: None,
            direct: false,
            dev: false,
            delta_status: None,
            detail_missing: false,
            line: None,
        };
        let mut advs = vec![mk("apps/web/pnpm-lock.yaml"), mk("apps/api/pnpm-lock.yaml")];
        annotate_direct_deps(&mut advs, &direct_map);
        assert!(advs[0].direct, "same-dir manifest marks advisory direct");
        assert!(
            !advs[1].direct,
            "sibling package must not inherit direct attribution"
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_worktree_lockfiles_rejects_traversal_absolute_and_ancestor_or_leaf_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "gitgo-lockfile-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let repo = base.join("repo");
        let outside = base.join("outside");
        std::fs::create_dir_all(repo.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.lock"), "SECRET").unwrap();
        std::fs::write(repo.join("sub/pnpm-lock.yaml"), "packages:\n  a@1.0.0:\n").unwrap();

        // Leaf symlink pointing outside repo.
        std::os::unix::fs::symlink(outside.join("secret.lock"), repo.join("leaf-link.lock"))
            .unwrap();
        // Ancestor directory symlink pointing outside repo.
        std::os::unix::fs::symlink(&outside, repo.join("dir-link")).unwrap();

        let mk = |path: &str| DepAdvisory {
            id: "GHSA-1".into(),
            ecosystem: "npm".into(),
            package: "a".into(),
            version: "1.0.0".into(),
            path: path.into(),
            severity: None,
            aliases: Vec::new(),
            summary: None,
            fixed_in: None,
            direct: false,
            dev: false,
            delta_status: None,
            detail_missing: false,
            line: None,
        };
        let abs = outside.join("secret.lock").display().to_string();
        let advs = vec![
            mk("sub/pnpm-lock.yaml"),
            mk("../outside/secret.lock"),
            mk("sub/../../outside/secret.lock"),
            mk(&abs),
            mk("leaf-link.lock"),
            mk("dir-link/secret.lock"),
        ];
        let texts = read_worktree_lockfiles(&repo, &advs);
        assert!(texts.contains_key("sub/pnpm-lock.yaml"));
        assert_eq!(
            texts.len(),
            1,
            "only regular in-tree lockfile allowed: {texts:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A repo on `main` with a manifest and pnpm lock, then a branch that
    /// changes `next` from `old` to `new` in both files.
    fn delta_repo(label: &str, old: &str, new_lock: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-deps-delta-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.name", "Tester"]);
        git(&dir, &["config", "user.email", "tester@example.com"]);
        let lock = |v: &str| {
            format!(
                "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      next:\n        specifier: {v}\n        version: {v}\n\npackages:\n\n  next@{v}:\n    resolution: {{integrity: sha512-x}}\n\nsnapshots:\n\n  next@{v}: {{}}\n"
            )
        };
        let manifest = |v: &str| {
            format!(
                "{{\n  \"name\": \"demo\",\n  \"dependencies\": {{\n    \"next\": \"{v}\"\n  }}\n}}\n"
            )
        };
        std::fs::write(dir.join("package.json"), manifest(old)).expect("write manifest");
        std::fs::write(dir.join("pnpm-lock.yaml"), lock(old)).expect("write lock");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "base"]);
        git(&dir, &["checkout", "-q", "-b", "feat/bump"]);
        let new_v = if new_lock.is_empty() {
            lock("15.2.3")
        } else {
            new_lock.to_owned()
        };
        std::fs::write(dir.join("package.json"), manifest("15.2.3")).expect("write manifest");
        std::fs::write(dir.join("pnpm-lock.yaml"), new_v).expect("write lock");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", "bump"]);
        dir
    }

    fn delta_args(dir: &Path, offline: bool) -> CheckArgs {
        CheckArgs {
            path: dir.to_path_buf(),
            security: false,
            deps: true,
            api: false,
            specs: None,
            staged: false,
            base: Some("main".to_owned()),
            changeset: None,
            full: false,
            offline,
            format: ScanFormat::Json,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        }
    }

    #[test]
    fn offline_delta_warns_on_direct_major_move_and_says_advisories_not_checked() {
        let dir = delta_repo("jump", "14.2.3", "");
        let report = evaluate(&delta_args(&dir, true)).expect("offline delta check");
        let _ = std::fs::remove_dir_all(&dir);
        let jump = report
            .findings
            .iter()
            .find(|f| f.rule_code == "dep:version_jump")
            .expect("version jump finding");
        assert_eq!(jump.severity, SecSeverity::Warn);
        assert_eq!(jump.detail, "14.2.3 -> 15.2.3");
        assert_eq!(report.blocking, 0);
        let delta = report
            .dependencies
            .as_ref()
            .and_then(|d| d.delta.as_ref())
            .expect("delta");
        assert!(!delta.advisories_checked);
        assert_eq!(delta.fixed, None);
        let text = render_text(&report);
        assert!(text.contains("advisories not checked (offline)"), "{text}");
        assert!(text.contains("dep:version_jump"), "{text}");
    }

    #[test]
    fn unreadable_new_lockfile_blocks_instead_of_passing() {
        let conflicted = "<<<<<<< HEAD\npackages:\n=======\npackages:\n>>>>>>> main\n";
        let dir = delta_repo("conflict", "14.2.3", conflicted);
        let report = evaluate(&delta_args(&dir, true)).expect("offline delta check");
        let _ = std::fs::remove_dir_all(&dir);
        let blocked = report
            .findings
            .iter()
            .find(|f| f.rule_code == "dep:lockfile_unreadable")
            .expect("unreadable finding");
        assert_eq!(blocked.severity, SecSeverity::Block);
        assert_eq!(blocked.path, "pnpm-lock.yaml");
        assert!(report.blocking >= 1);
        let delta = report
            .dependencies
            .as_ref()
            .and_then(|d| d.delta.as_ref())
            .expect("delta");
        assert_eq!(delta.introduced, 0);
        assert_eq!(delta.fixed, None);
    }

    #[test]
    fn staged_vendor_detection_reads_index_blob_not_unstaged_worktree() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-staged-vendor-iso-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "Dev"]);
        std::fs::write(dir.join("index.ts"), "export const x = 1;\n").expect("write");
        git(&["add", "index.ts"]);
        git(&["commit", "-q", "-m", "init"]);

        // Stage a clean edit, then add an UNSTAGED Stripe import in the working tree.
        std::fs::write(dir.join("index.ts"), "export const x = 2;\n").expect("write");
        git(&["add", "index.ts"]);
        std::fs::write(
            dir.join("index.ts"),
            "import Stripe from \"stripe\";\nexport const x = 2;\n",
        )
        .expect("write");

        let report = evaluate(&CheckArgs {
            path: dir.clone(),
            security: false,
            deps: false,
            api: true,
            specs: None,
            staged: true,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Text,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        })
        .expect("staged check");
        let _ = std::fs::remove_dir_all(&dir);
        let vendors = report.vendors.expect("vendors checked");
        assert!(
            vendors.is_empty(),
            "unstaged working-tree imports must not leak into --staged vendors: {vendors:?}"
        );
    }

    #[test]
    fn dirty_rust_check_matches_full_cfg_test_parity_while_keeping_bidi_blocking() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cfg-test-parity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "Dev"]);
        std::fs::write(dir.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").expect("write");
        git(&["add", "lib.rs"]);
        git(&["commit", "-q", "-m", "init"]);

        // Add suppressible test fixture inside #[cfg(test)] (dynamic sh -c in unit test)
        // AND a non-suppressible BiDi Trojan in another file's #[cfg(test)].
        std::fs::write(
            dir.join("lib.rs"),
            "pub fn ok() -> i32 { 1 }\n\
             #[cfg(test)]\n\
             mod tests {\n\
                 fn helper(cmd: &str) {\n\
                     let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(cmd);\n\
                 }\n\
             }\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("bidi.rs"),
            "pub fn ok() {}\n#[cfg(test)]\nmod tests {\n    fn sneaky() { /* \u{202E} } if admin { */ }\n}\n",
        )
        .expect("write");

        let report = evaluate(&CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
            staged: false,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Text,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        })
        .expect("dirty check");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !report.findings.iter().any(|f| f.path == "lib.rs"),
            "suppressible #[cfg(test)] test code should match --full parity: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == "bidi.rs" && f.rule_code == "sec:bidi_trojan"),
            "non-suppressible BiDi Trojan inside #[cfg(test)] must still block: {:?}",
            report.findings
        );
    }

    #[test]
    fn same_line_cfg_test_and_lone_cr_cannot_bypass_git_gate() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-cfg-test-bypass-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "Dev"]);
        std::fs::write(dir.join("seed.rs"), "pub fn seed() {}\n").expect("write");
        git(&["add", "seed.rs"]);
        git(&["commit", "-q", "-m", "init"]);

        // Vector 1: Same-line production shell injection + inline `#[cfg(test)]` item.
        std::fs::write(
            dir.join("same_line.rs"),
            "pub fn run(u: &str) { let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(u); } #[cfg(test)] const _: () = ();\n",
        )
        .expect("write");

        // Vector 2: Lone `\r` line-number shift aligning production code with later `#[cfg(test)]`.
        std::fs::write(
            dir.join("lone_cr.rs"),
            "// pad\r\r\r\npub fn backdoor(u: &str) { let _ = std::process::Command::new(\"sh\").arg(\"-c\").arg(u); }\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
        )
        .expect("write");

        let report = evaluate(&CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
            staged: false,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Text,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        })
        .expect("dirty check");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == "same_line.rs" && f.rule_code == "sec:shell_injection"),
            "same-line #[cfg(test)] must NOT bypass production shell injection: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.path == "lone_cr.rs" && f.rule_code == "sec:shell_injection"),
            "lone-CR shift must NOT bypass production shell injection: {:?}",
            report.findings
        );
    }

    #[test]
    fn large_staged_lockfile_and_staged_symlink_are_handled_correctly() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-staged-large-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&dir)
                .status()
                .expect("run git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "dev@example.com"]);
        git(&["config", "user.name", "Dev"]);
        std::fs::write(dir.join("README.md"), "# app\n").expect("write");
        git(&["add", "README.md"]);
        git(&["commit", "-q", "-m", "init"]);

        // Stage a >512 KiB package-lock.json containing stripe (exceeds MAX_SCAN_FILE_BYTES).
        let mut lock = String::from(
            r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/stripe":{"version":"14.0.0"}"#,
        );
        for i in 0..8000 {
            let _ = write!(
                lock,
                r#","node_modules/pkg-{i}":{{"version":"1.0.0","resolved":"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.0.tgz"}}"#
            );
        }
        lock.push_str("}}\n");
        assert!(lock.len() > 600_000, "lockfile must exceed 512 KiB");
        std::fs::write(dir.join("package-lock.json"), &lock).expect("write lock");
        git(&["add", "package-lock.json"]);

        let report = evaluate(&CheckArgs {
            path: dir.clone(),
            security: false,
            deps: false,
            api: true,
            specs: None,
            staged: true,
            base: None,
            changeset: None,
            full: false,
            offline: true,
            format: ScanFormat::Text,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        })
        .expect("staged check");
        let _ = std::fs::remove_dir_all(&dir);
        let vendors = report.vendors.expect("vendors");
        assert!(
            vendors.iter().any(|v| v.vendor == "stripe"),
            "600 KiB staged lockfile must still detect stripe vendor: {vendors:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_later_in_tree_cannot_starve_earlier_regular_files() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!(
            "gitgo-symlink-starve-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("z_links")).expect("mkdir");
        // Write a secret in `a_secret.rs` (walks BEFORE `z_links/`).
        let fake_key = format!("{}{}", "sk_live_", "9a8b7c6d5e4f3a2b1c0d9e8f");
        std::fs::write(
            dir.join("a_secret.rs"),
            format!("pub const K: &str = \"{fake_key}\";\n"),
        )
        .expect("write");
        for i in 0..10 {
            symlink(
                "../a_secret.rs",
                dir.join("z_links").join(format!("link_{i}")),
            )
            .expect("symlink");
        }
        let args = CheckArgs {
            path: dir.clone(),
            security: true,
            deps: false,
            api: false,
            specs: None,
            staged: false,
            base: None,
            changeset: None,
            full: true,
            offline: true,
            format: ScanFormat::Text,
            json: false,
            fail_on: CheckFailOn::Block,
            allowlist: Vec::new(),
        };
        let mut seen = HashSet::new();
        let mut findings = Vec::new();
        let mut notes = Vec::new();
        let _ = scan_tree_with_limits(
            &dir,
            &args,
            &RepoConfig::default(),
            None,
            None,
            &mut seen,
            &mut findings,
            &mut notes,
            TreeScanLimits {
                max_files: 3,
                max_generated_files: 3,
            },
        )
        .expect("scan");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            findings.iter().any(|f| f.path == "a_secret.rs"),
            "later symlinks must not starve a_secret.rs: {findings:?}"
        );
    }
}
