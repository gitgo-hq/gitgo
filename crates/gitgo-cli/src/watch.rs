//! `gitgo watch`: lightweight local-first daemon that watches a repository's
//! working tree, manifests, and lockfiles for changes and runs deterministic
//! `gitgo check` passes automatically, printing newly introduced and resolved
//! findings as you work.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use clap::Args;
use gitgo_sec::Finding;
use ignore::WalkBuilder;
use serde::Serialize;

use crate::check::{self, CheckArgs, CheckFailOn, CheckReport};
use crate::cli_common::{Style, canonical_dir, exit_gate, plural, write_stdout};
use crate::{CliError, ScanFormat};

const MAX_WATCHED_FILES: usize = 10_000;

#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "CLI flags mirroring gitgo check scopes plus watch options"
)]
pub(crate) struct WatchArgs {
    /// Repository directory to watch.
    #[arg(default_value = ".")]
    pub(crate) path: PathBuf,
    /// Polling interval in seconds between change checks.
    #[arg(long, default_value_t = 5)]
    pub(crate) interval: u64,
    /// Run security checks.
    #[arg(long)]
    pub(crate) security: bool,
    /// Run dependency inventory / advisory checks.
    #[arg(long)]
    pub(crate) deps: bool,
    /// Run external API vendor detection.
    #[arg(long)]
    pub(crate) api: bool,
    /// Query online advisory databases (watch stays offline by default).
    #[arg(long)]
    pub(crate) online: bool,
    /// Emit one JSON object per evaluation cycle (NDJSON).
    #[arg(long)]
    pub(crate) json: bool,
    /// Run a single evaluation pass and exit (useful for scripts and tests).
    #[arg(long)]
    pub(crate) once: bool,
    /// Stop after N poll iterations (0 = run until interrupted).
    #[arg(long, default_value_t = 0)]
    pub(crate) max_iterations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FindingKey {
    rule_code: String,
    path: String,
    line: usize,
    title: String,
    detail: String,
}

impl FindingKey {
    fn from_finding(f: &Finding) -> Self {
        Self {
            rule_code: f.rule_code.clone(),
            path: f.path.clone(),
            line: f.line,
            title: f.title.clone(),
            detail: f.detail.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct WatchEvent<'a> {
    iteration: u64,
    blocking: usize,
    warnings: usize,
    files_scanned: usize,
    added: Vec<&'a Finding>,
    resolved: usize,
}

/// Captures a lightweight modification fingerprint `(len, mtime_nanos)` for
/// non-ignored files under `root`.
fn tree_fingerprint(
    root: &Path,
    sub_prefix: Option<&str>,
    ignore_paths: &[String],
) -> BTreeMap<PathBuf, (u64, u128)> {
    let mut map = BTreeMap::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | ".jj" | "target" | "node_modules" | "__pycache__" | ".venv" | "venv"
            )
        })
        .build();
    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() || ft.is_symlink() {
            continue;
        }
        if let Ok(rel_path) = entry.path().strip_prefix(root) {
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            let repo_rel = check::to_repo_rel(sub_prefix, &rel);
            if check::is_path_ignored(&rel, &repo_rel, ignore_paths) {
                continue;
            }
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if map.len() >= MAX_WATCHED_FILES {
            // Said once: edits to the files past the cap start no check.
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "gitgo watch: more than {MAX_WATCHED_FILES} files; only the first {MAX_WATCHED_FILES} found are watched, so edits to the rest do not start a check. Add large folders to security.ignore_paths in the repository config."
                );
            }
            break;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        map.insert(entry.path().to_path_buf(), (meta.len(), mtime));
    }
    map
}

fn build_check_args(args: &WatchArgs, root: &Path) -> CheckArgs {
    CheckArgs {
        path: root.to_path_buf(),
        security: args.security,
        deps: args.deps,
        api: args.api,
        specs: None,
        staged: false,
        base: None,
        changeset: None,
        full: true,
        offline: !args.online,
        format: ScanFormat::Text,
        json: false,
        fail_on: CheckFailOn::Block,
        allowlist: Vec::new(),
    }
}

fn emit_cycle(
    cycle: u64,
    report: &CheckReport,
    prev: &BTreeSet<FindingKey>,
    json: bool,
) -> Result<BTreeSet<FindingKey>, CliError> {
    let mut current = BTreeSet::new();
    let mut added = Vec::new();
    for f in &report.findings {
        let key = FindingKey::from_finding(f);
        if (cycle == 1 && json) || (cycle > 1 && !prev.contains(&key)) {
            added.push(f);
        }
        current.insert(key);
    }
    let resolved = if cycle > 1 {
        prev.iter().filter(|k| !current.contains(*k)).count()
    } else {
        0
    };

    if json {
        let ev = WatchEvent {
            iteration: cycle,
            blocking: report.blocking,
            warnings: report.warnings,
            files_scanned: report.files_scanned,
            added,
            resolved,
        };
        let line = serde_json::to_string(&ev)?;
        write_stdout(&format!("{line}\n"))?;
    } else {
        let style = Style::stdout();
        let mut out = String::new();
        let header = format!("[gitgo watch #{cycle}]");
        let _ = writeln!(
            out,
            "{} {} scanned — {} blocking, {} (+{} new, -{} resolved)",
            style.bold(&header),
            plural(report.files_scanned, "file", "files"),
            report.blocking,
            plural(report.warnings, "warning", "warnings"),
            added.len(),
            resolved
        );
        let to_show: Vec<&Finding> = if cycle == 1 {
            report.findings.iter().take(10).collect()
        } else {
            added
        };
        for f in to_show {
            let sev = match f.severity {
                gitgo_sec::Severity::Block => style.red_bold(f.severity.as_str()),
                gitgo_sec::Severity::Warn => style.yellow(f.severity.as_str()),
            };
            let _ = writeln!(
                out,
                "  [{sev}] {}:{} {} — {}",
                crate::render::clean(&f.path),
                f.line,
                crate::render::clean(&f.rule_code),
                crate::render::clean(&f.title)
            );
        }
        if cycle == 1 && report.findings.len() > 10 {
            let _ = writeln!(out, "  ... and {} more", report.findings.len() - 10);
        }
        write_stdout(&out)?;
    }
    Ok(current)
}

fn load_watch_ignores(root: &Path, toplevel: Option<&Path>) -> Vec<String> {
    match check::load_worktree_config(root, toplevel) {
        Ok((cfg, _)) => {
            let mut out = cfg.security.ignore_paths;
            out.extend(cfg.security.full_scan_ignore_paths);
            out
        }
        Err(_) => Vec::new(),
    }
}

pub(crate) fn run(args: &WatchArgs) -> Result<ExitCode, CliError> {
    let root = canonical_dir(&args.path)?;
    let check_args = build_check_args(args, &root);
    let interval = Duration::from_secs(args.interval.max(1));
    let toplevel = check::git_toplevel(&root);
    let sub_prefix = toplevel
        .as_deref()
        .and_then(|top| check::scope_prefix(&root, top));

    let mut ignore_paths = load_watch_ignores(&root, toplevel.as_deref());
    let mut last_fp = tree_fingerprint(&root, sub_prefix.as_deref(), &ignore_paths);
    let first = check::evaluate(&check_args)?;
    let mut prev_keys = emit_cycle(1, &first, &BTreeSet::new(), args.json)?;
    let mut last_blocking = first.blocking;

    if args.once || args.max_iterations == 1 {
        return Ok(exit_gate(last_blocking > 0));
    }

    let mut polls = 1u64;
    let mut cycle = 1u64;
    loop {
        if args.max_iterations > 0 && polls >= args.max_iterations {
            break;
        }
        thread::sleep(interval);
        polls += 1;
        ignore_paths = load_watch_ignores(&root, toplevel.as_deref());
        let next_fp = tree_fingerprint(&root, sub_prefix.as_deref(), &ignore_paths);
        if next_fp == last_fp {
            continue;
        }
        match check::evaluate(&check_args) {
            Ok(report) => {
                last_fp = next_fp;
                cycle += 1;
                last_blocking = report.blocking;
                prev_keys = emit_cycle(cycle, &report, &prev_keys, args.json)?;
            }
            Err(err) => {
                eprintln!("gitgo watch: check cycle error (retrying): {err}");
            }
        }
    }

    Ok(exit_gate(last_blocking > 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn watch_once_detects_clean_and_secret_directories() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-watch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("lib.rs"), "pub fn ok() -> i32 { 42 }\n").unwrap();

        let args = WatchArgs {
            path: dir.clone(),
            interval: 1,
            security: true,
            deps: false,
            api: false,
            online: false,
            json: true,
            once: true,
            max_iterations: 1,
        };
        assert_eq!(run(&args).unwrap(), ExitCode::SUCCESS);

        // Introduce a synthetic non-placeholder AWS key and confirm watch detects a blocking finding.
        let synthetic_key = format!("const K: &str = \"{}{}\";\n", "AKIA", "Q7X9M2P4K8R6T5V3");
        fs::write(dir.join("leak.rs"), synthetic_key).unwrap();
        let fp = tree_fingerprint(&dir, None, &[]);
        assert!(fp.len() >= 2);
        let rep = check::evaluate(&build_check_args(&args, &dir)).unwrap();
        assert!(rep.blocking > 0, "expected blocking secret finding");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watch_respects_glob_ignores_and_git_root_config_from_subdirectory() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-watch-glob-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join(".gitgo")).unwrap();
        fs::create_dir_all(dir.join("services/api/gen")).unwrap();
        let git_ok = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}: {out:?}");
        };
        git_ok(&["init", "-q", "-b", "main"]);
        fs::write(
            dir.join(".gitgo/config.toml"),
            "[security]\nignore_paths = [\"*.generated.ts\", \"services/api/gen/**\"]\n",
        )
        .unwrap();
        fs::write(dir.join("services/api/main.ts"), "export const x = 1;\n").unwrap();
        fs::write(
            dir.join("services/api/schema.generated.ts"),
            "export const g = 1;\n",
        )
        .unwrap();
        fs::write(dir.join("services/api/gen/out.ts"), "export const o = 1;\n").unwrap();

        let sub = dir.join("services/api").canonicalize().unwrap();
        let top = check::git_toplevel(&sub);
        let sub_prefix = top.as_deref().and_then(|t| check::scope_prefix(&sub, t));
        let ignores = load_watch_ignores(&sub, top.as_deref());
        // The two user entries plus the generated-output defaults.
        assert!(
            ignores.contains(&"*.generated.ts".to_owned()),
            "{ignores:?}"
        );
        assert!(
            ignores.contains(&"services/api/gen/**".to_owned()),
            "{ignores:?}"
        );
        assert!(ignores.contains(&"*.tsbuildinfo".to_owned()), "{ignores:?}");

        let fp = tree_fingerprint(&sub, sub_prefix.as_deref(), &ignores);
        let names: Vec<String> = fp
            .keys()
            .filter_map(|p| p.strip_prefix(&sub).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names, vec!["main.ts"]);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn watch_inherits_default_ignores_without_config_and_allows_opting_in_dist_and_next() {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-watch-defaults-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("dist")).unwrap();
        fs::create_dir_all(dir.join(".next/server")).unwrap();
        fs::write(dir.join("src/main.ts"), "export const ok = 1;\n").unwrap();
        fs::write(dir.join("dist/bundle.js"), "console.log(1);\n").unwrap();
        fs::write(dir.join(".next/server/app.js"), "console.log(2);\n").unwrap();
        fs::write(dir.join("tsconfig.tsbuildinfo"), "{}\n").unwrap();

        let defaults = load_watch_ignores(&dir, None);
        assert!(defaults.contains(&"dist".to_owned()), "{defaults:?}");
        assert!(defaults.contains(&"**/.next/**".to_owned()), "{defaults:?}");
        assert!(
            defaults.contains(&"*.tsbuildinfo".to_owned()),
            "{defaults:?}"
        );
        let fp_default = tree_fingerprint(&dir, None, &defaults);
        let default_names: Vec<String> = fp_default
            .keys()
            .filter_map(|p| p.strip_prefix(&dir).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(default_names, vec!["src/main.ts"]);

        // Opting out of full_scan_ignore_paths lets watch track dist/ and .next/.
        fs::create_dir_all(dir.join(".gitgo")).unwrap();
        fs::write(
            dir.join(".gitgo/config.toml"),
            "[security]\nfull_scan_ignore_paths = []\n",
        )
        .unwrap();
        let opt_in = load_watch_ignores(&dir, None);
        assert!(opt_in.is_empty(), "{opt_in:?}");
        let fp_opt_in = tree_fingerprint(&dir, None, &opt_in);
        let opt_in_names: Vec<String> = fp_opt_in
            .keys()
            .filter_map(|p| p.strip_prefix(&dir).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(
            opt_in_names.contains(&"dist/bundle.js".to_owned()),
            "{opt_in_names:?}"
        );
        assert!(
            opt_in_names.contains(&".next/server/app.js".to_owned()),
            "{opt_in_names:?}"
        );
        assert!(
            opt_in_names.contains(&"tsconfig.tsbuildinfo".to_owned()),
            "{opt_in_names:?}"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}
