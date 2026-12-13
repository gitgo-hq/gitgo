//! `gitgo merge ship`: cross-platform, hardened wrapper around `gitgo merge train`.
//!
//! Enforces the full safety checklist on macOS, Linux, and Windows without
//! requiring Bash 4 or Python:
//! 1. Requires both `--only BRANCH[@SHA]` and `--check CMD` (never ships
//!    untested or accidental local branches, and never supports `--report-drops`).
//! 2. Checks that repository-local config and `info/attributes` carry no merge
//!    drivers or hook/transport overrides (`Repo::open` enforces `ALLOWED_KEYS`).
//! 3. Fetches only `<target>` from `--remote` into `<remote>/<target>`,
//!    verifies local target equals it (fast-forwarding cleanly if behind;
//!    refusing if ahead, dirty, diverged, being rebased or bisected, or if the
//!    fast-forward would overwrite a local file).
//! 4. Validates every `@SHA` pin and `resolve/<tip8>/<src>` freshness before
//!    running `train::run`.
//! 5. Verifies post-train that every landed branch matches its pin (rolling back
//!    the local target and exiting 4 if anything unpinned landed).
//! 6. Pushes with plain non-force `git push` when every branch the train ran
//!    landed at its pin. Requested branches left out before the train (missing,
//!    moved past their pin, or a stale resolution) do not stop the push; they
//!    raise the exit code to 3 after it. A push git reports as failed but
//!    that the remote has (the connection dropped after it landed) counts as
//!    pushed. Otherwise the local target goes back to `<remote>/<target>`:
//!    exit 2 if the remote refused the push (protection, access, a server
//!    hook), 3 for anything else (a race, a dropped connection, a server
//!    error).
//!
//! Exit codes:
//! * `0`: every requested branch landed (or was already in target) and pushed
//!   (unless `--no-push`).
//! * `1`: a branch was held, skipped, or deferred for a reason a person must fix.
//! * `2`: invalid arguments, unsafe repo state, a refused push, or git/IO error.
//! * `3`: retryable condition (branch moved since pinned, requested branch left
//!   out, transient deferral, push race, a push that failed without being
//!   refused, or another run's lock held).
//! * `4`: a branch landed at an unpinned tip or without being requested (local
//!   target rolled back, nothing pushed).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use clap::Args;
use gitgo_merge::git::{Opts, check_refname};
use gitgo_merge::holds::short_name;
use gitgo_merge::train::{self, Outcome, TargetMove, TrainOptions, TrainReport};
use gitgo_merge::{Error, Oid, Policy, Repo};
use serde::Serialize;

use crate::merge::{compose_check_commands, out_err, out_text, print_json_value};

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools, reason = "each is a command-line flag")]
pub(crate) struct ShipArgs {
    /// Only these branches (required; optionally pinned as `BRANCH@SHA`).
    #[arg(long = "only", required = true, value_name = "BRANCH[@SHA]")]
    pub(crate) only: Vec<String>,
    /// Shell command run in a scratch checkout of the merged result (exit 0
    /// passes). Falls back to `.gitgo/config.toml` `merge.check_commands` when
    /// omitted.
    #[arg(long, value_name = "CMD")]
    pub(crate) check: Option<String>,
    /// Remote to fetch from and push to.
    #[arg(long, default_value = "origin", value_name = "NAME")]
    pub(crate) remote: String,
    /// Leave the verified result on the local target; do not push.
    #[arg(long)]
    pub(crate) no_push: bool,
    /// Skip fetching from `--remote` (implies `--no-push`; for offline or
    /// local-only repositories).
    #[arg(long)]
    pub(crate) no_fetch: bool,
    /// Seconds the check command may run.
    #[arg(long, default_value_t = 1800)]
    pub(crate) check_timeout: u64,
    /// Seconds the drop check may spend on each branch.
    #[arg(long, default_value_t = 30, value_name = "SECS")]
    pub(crate) drop_budget: u64,
    /// Where the check runs (default: outside the repository under cache dir).
    #[arg(long)]
    pub(crate) check_dir: Option<PathBuf>,
    /// Hold branches forked more than this many days ago (0: no limit).
    /// Defaults to `.gitgo/config.toml` or 7.
    #[arg(long)]
    pub(crate) stale_days: Option<u32>,
    /// Merge branches whose commits declare a breaking change.
    #[arg(long)]
    pub(crate) allow_breaking: bool,
    /// Merge branches that change CI configuration or git hooks.
    #[arg(long)]
    pub(crate) allow_ci: bool,
    /// Push the verified train result to a `gitgo/ship-<shortsha>` branch instead
    /// of pushing directly to the target branch, and open a pull request via `gh`
    /// when available (for protected branches).
    #[arg(long, conflicts_with_all = ["no_push", "no_fetch"])]
    pub(crate) pr: bool,
    /// Custom title for the pull request opened with `--pr`.
    #[arg(long, value_name = "TITLE", requires = "pr")]
    pub(crate) pr_title: Option<String>,
    /// Delete landed local branches after a confirmed direct push (only when each
    /// branch still points at its verified tip and is an ancestor of the pushed commit).
    #[arg(long, conflicts_with_all = ["pr", "no_push", "no_fetch"])]
    pub(crate) cleanup: bool,
    /// Explicitly hydrate missing promisor objects in a partial clone before
    /// running branch checks (disabled by default).
    #[arg(long)]
    pub(crate) hydrate_partial: bool,
    /// Ship a branch whose API impact the built-in check could not compare
    /// (no API description for the version). The output says so.
    #[arg(long)]
    pub(crate) allow_unchecked_api: bool,
    /// Ship branches that still have uncommitted changes in a linked worktree
    /// (only their committed tips are merged, with a warning).
    #[arg(long)]
    pub(crate) allow_dirty_branches: bool,
    /// Do not append a GitGo `Co-authored-by` trailer to merge commits.
    #[arg(long)]
    pub(crate) no_co_author: bool,
}

#[derive(Debug, Serialize)]
struct LeftOut {
    branch: String,
    reason: String,
}

#[derive(Debug, Serialize)]
struct ShipReport {
    target: String,
    remote: Option<String>,
    base: String,
    exit_code: u8,
    pushed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr_url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cleaned_branches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    skipped_cleanup: Vec<LeftOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fast_forwarded_to: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    left_out: Vec<LeftOut>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unpinned: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    train: Option<TrainReport>,
}

/// Hardened git config pins for every local and remote call made by `ship`.
const SHIP_GIT_PINS: &[&str] = &[
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "core.attributesFile=/dev/null",
    "core.sshCommand=false",
    "credential.helper=",
    "diff.external=",
    "protocol.ext.allow=never",
    "protocol.fd.allow=never",
    "safe.bareRepository=explicit",
    "submodule.recurse=false",
    "push.gpgSign=false",
    "commit.gpgSign=false",
    "tag.gpgSign=false",
    "merge.verifySignatures=false",
    "gpg.program=false",
    "gpg.openpgp.program=false",
    "gpg.ssh.program=false",
    "gpg.x509.program=false",
];

/// Runs `gitgo merge ship`. Something that moved or was held by another
/// run meanwhile exits 3, as the module docs say, never 1, which is for
/// branches a person must fix.
pub(crate) fn run(
    repo: &Repo,
    base_policy: &Policy,
    args: &ShipArgs,
    json: bool,
) -> Result<ExitCode, Error> {
    match ship(repo, base_policy, args, json) {
        Err(Error::Conflict(msg)) => {
            if json {
                let _ = print_json_value(&serde_json::json!({
                    "target": base_policy.target,
                    "exit_code": 3,
                    "pushed": false,
                    "error": crate::render::clean(&msg),
                    "retryable": true,
                }));
            } else {
                out_err(&format!("gitgo merge: {}\n", crate::render::clean(&msg)));
            }
            Ok(ExitCode::from(3))
        }
        other => other,
    }
}

fn ship(repo: &Repo, base_policy: &Policy, args: &ShipArgs, json: bool) -> Result<ExitCode, Error> {
    let report = run_ship(repo, base_policy, args)?;
    emit_ship_report(&report, json)?;
    Ok(ExitCode::from(report.exit_code))
}

#[allow(
    clippy::too_many_lines,
    reason = "linear safety protocol: validate, sync, pin, train, verify, push"
)]
fn run_ship(repo: &Repo, base_policy: &Policy, args: &ShipArgs) -> Result<ShipReport, Error> {
    if let Some(cmd) = args.check.as_deref()
        && cmd.trim().is_empty()
    {
        return Err(Error::Invalid(
            "--check must not be empty: the train merges untested without it".into(),
        ));
    }
    if args.only.is_empty() {
        return Err(Error::Invalid(
            "--only is required: a bare train merges every local branch".into(),
        ));
    }
    if args.pr && (args.no_push || args.no_fetch) {
        return Err(Error::Invalid(
            "--pr cannot be combined with --no-push or --no-fetch".into(),
        ));
    }
    if args.cleanup && (args.pr || args.no_push || args.no_fetch) {
        return Err(Error::Invalid(
            "--cleanup requires a direct push to the target branch (cannot be combined with --pr, --no-push, or --no-fetch)"
                .into(),
        ));
    }
    let target = &base_policy.target;
    if target.is_empty() || target.starts_with('-') {
        return Err(Error::Invalid(format!("bad --target: {target}")));
    }
    let target_ref = format!("refs/heads/{target}");
    check_refname(&target_ref)?;
    if args.remote.is_empty() || args.remote.starts_with('-') {
        return Err(Error::Invalid(format!("bad --remote: {}", args.remote)));
    }
    refuse_inside(repo, git_program()?)?;
    check_info_attributes(repo)?;

    let use_remote = !args.no_fetch;
    let should_push = use_remote && !args.no_push;
    let net_pins = if use_remote {
        verify_remote_exists(repo, &args.remote)?;
        read_machine_net_config(repo)?
    } else {
        Vec::new()
    };

    // Snapshot local `.gitgo/config.toml` `merge.check_commands` BEFORE
    // fast-forwarding from remote so newly pulled remote config changes are
    // never auto-executed without an explicit `--check` flag or user review.
    let pre_ff_check_commands = gitgo_inventory::RepoConfig::load(repo.dir())
        .map_err(Error::Invalid)?
        .map(|c| c.merge.check_commands)
        .unwrap_or_default();

    let (base, fast_forwarded_to) = if use_remote {
        sync_target_with_remote(repo, target, &target_ref, &args.remote, &net_pins)?
    } else {
        let local_tip = repo
            .ref_target(&target_ref)?
            .ok_or_else(|| Error::NotFound(format!("no local branch `{target}`")))?;
        (local_tip, None)
    };

    let post_ff_cfg = gitgo_inventory::RepoConfig::load(repo.dir()).map_err(Error::Invalid)?;
    let (cfg_deps_enabled, cfg_vendors) = post_ff_cfg.as_ref().map_or_else(
        || (true, Vec::new()),
        |c| (c.deps.enabled, c.apis.vendors.clone()),
    );
    let effective_check: String = if let Some(cmd) = args.check.as_deref() {
        cmd.to_owned()
    } else {
        let cfg_cmds = post_ff_cfg
            .as_ref()
            .map(|c| c.merge.check_commands.clone())
            .unwrap_or_default();
        if fast_forwarded_to.is_some() && cfg_cmds != pre_ff_check_commands {
            return Ok(ShipReport {
                target: target.clone(),
                remote: use_remote.then(|| args.remote.clone()),
                base: base.as_str().to_owned(),
                exit_code: 2,
                pushed: false,
                pr_branch: None,
                pr_url: None,
                cleaned_branches: Vec::new(),
                skipped_cleanup: Vec::new(),
                fast_forwarded_to,
                left_out: Vec::new(),
                unpinned: Vec::new(),
                note: Some(
                    "`.gitgo/config.toml` `merge.check_commands` changed while fast-forwarding from remote; inspect `.gitgo/config.toml` and rerun, or pass `--check` explicitly".into(),
                ),
                train: None,
            });
        }
        compose_check_commands(&cfg_cmds).ok_or_else(|| {
            Error::Invalid(
                "--check is required (or configure `merge.check_commands` in `.gitgo/config.toml`): the train never ships untested".into(),
            )
        })?
    };

    // Validate pins and `resolve/<tip>/<src>` freshness.
    let mut pins: BTreeMap<String, Oid> = BTreeMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut left_out: Vec<LeftOut> = Vec::new();
    for raw in &args.only {
        // Check if `raw` matches an existing literal local branch ref before
        // splitting on `@` so branch names containing `@` (e.g. `user@corp/feat`)
        // are not misparsed as `<branch>@<sha>` pins.
        let literal_name = short_name(raw);
        let literal_exists = !literal_name.is_empty() && !literal_name.starts_with('-') && {
            let literal_ref = format!("refs/heads/{literal_name}");
            check_refname(&literal_ref).is_ok() && repo.ref_target(&literal_ref)?.is_some()
        };
        let (name_raw, pin_prefix) = if literal_exists {
            (raw.as_str(), None)
        } else {
            match raw.rsplit_once('@') {
                Some((n, s)) if !n.is_empty() && !s.is_empty() && !s.contains('/') => (n, Some(s)),
                Some((_, s)) if s.contains('/') => (raw.as_str(), None),
                Some(_) => {
                    return Err(Error::Invalid(format!(
                        "bad branch@sha pin in --only: `{raw}` (expected `<branch>` or `<branch>@<sha>`)"
                    )));
                }
                None => (raw.as_str(), None),
            }
        };
        let name = short_name(name_raw);
        if name.is_empty() || name.starts_with('-') {
            return Err(Error::Invalid(format!(
                "bad branch name in --only: `{raw}`"
            )));
        }
        if name == target {
            return Err(Error::Invalid(format!(
                "cannot ship target branch `{target}` into itself"
            )));
        }
        let branch_ref = format!("refs/heads/{name}");
        check_refname(&branch_ref)?;
        let Some(tip) = repo.ref_target(&branch_ref)? else {
            left_out.push(LeftOut {
                branch: name.to_owned(),
                reason: "no such branch".into(),
            });
            continue;
        };
        if let Some(pin) = pin_prefix {
            if pin.len() < 7 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Invalid(format!(
                    "pin for `{name}` is too short or invalid: `{pin}` (need 7+ hex digits)"
                )));
            }
            if !tip.as_str().starts_with(&pin.to_ascii_lowercase()) {
                left_out.push(LeftOut {
                    branch: name.to_owned(),
                    reason: format!(
                        "moved since it was marked ready ({} -> {}); mark it ready again",
                        &pin[..pin.len().min(8)],
                        tip.short()
                    ),
                });
                continue;
            }
        }
        if let Some((rt, src)) = parse_resolve_branch(name) {
            let src_ref = format!("refs/heads/{src}");
            match repo.ref_target(&src_ref)? {
                None => {
                    left_out.push(LeftOut {
                        branch: name.to_owned(),
                        reason: format!("its branch `{src}` no longer exists; delete `{name}`"),
                    });
                    continue;
                }
                Some(st) if !st.as_str().starts_with(rt) => {
                    left_out.push(LeftOut {
                        branch: name.to_owned(),
                        reason: format!(
                            "`{src}` moved to {} after this resolution was made for {rt}; delete `{name}` and resolve again",
                            st.short()
                        ),
                    });
                    continue;
                }
                Some(_) => {}
            }
        }
        if !pins.contains_key(name) {
            pins.insert(name.to_owned(), tip);
            names.push(name.to_owned());
        }
    }

    if names.is_empty() {
        return Ok(ShipReport {
            target: target.clone(),
            remote: use_remote.then(|| args.remote.clone()),
            base: base.as_str().to_owned(),
            exit_code: 3,
            pushed: false,
            pr_branch: None,
            pr_url: None,
            cleaned_branches: Vec::new(),
            skipped_cleanup: Vec::new(),
            fast_forwarded_to,
            left_out,
            unpinned: Vec::new(),
            note: Some("nothing to merge".into()),
            train: None,
        });
    }

    let mut policy = base_policy.clone();
    if fast_forwarded_to.is_some()
        && let Some(cfg) = post_ff_cfg.as_ref()
    {
        policy.co_author = cfg.git.effective_co_author_trailer();
    }
    if args.no_co_author {
        policy.co_author = None;
    }
    if let Some(days) = args.stale_days {
        policy.stale_days = (days > 0).then_some(days);
    }
    policy.allow_breaking |= args.allow_breaking;
    policy.allow_ci |= args.allow_ci;

    // Refuse cleanly before running checks if any requested branch is checked
    // out dirty (or in an uninspectable worktree), unless `--allow-dirty-branches`.
    if !args.allow_dirty_branches {
        let health = gitgo_merge::map::worktree_health(repo, &policy)?;
        let mut dirty_refusals: Vec<LeftOut> = Vec::new();
        for name in &names {
            let check_name = gitgo_merge::resolve::resolution_of(name).unwrap_or(name.as_str());
            for wt in health.worktrees.iter().filter(|w| {
                w.branch.as_deref() == Some(name.as_str())
                    || w.branch.as_deref() == Some(check_name)
            }) {
                if let Some(ref err) = wt.error {
                    dirty_refusals.push(LeftOut {
                        branch: name.clone(),
                        reason: format!(
                            "checked out in {} which could not be safely inspected: {}",
                            gitgo_merge::one_line(&wt.path),
                            gitgo_merge::one_line(err)
                        ),
                    });
                    break;
                }
                if wt.total_dirty_files > 0 {
                    dirty_refusals.push(LeftOut {
                        branch: name.clone(),
                        reason: format!(
                            "has {} uncommitted file(s) in {} ({} staged, {} modified, {} untracked); commit or stash first, or pass --allow-dirty-branches",
                            wt.total_dirty_files,
                            gitgo_merge::one_line(&wt.path),
                            wt.counts.staged,
                            wt.counts.modified,
                            wt.counts.untracked
                        ),
                    });
                    break;
                }
            }
        }
        if !dirty_refusals.is_empty() {
            left_out.extend(dirty_refusals);
            return Ok(ShipReport {
                target: target.clone(),
                remote: use_remote.then(|| args.remote.clone()),
                base: base.as_str().to_owned(),
                exit_code: 1,
                pushed: false,
                pr_branch: None,
                pr_url: None,
                cleaned_branches: Vec::new(),
                skipped_cleanup: Vec::new(),
                fast_forwarded_to,
                left_out,
                unpinned: Vec::new(),
                note: Some(
                    "refused to ship branch(es) with uncommitted or uninspectable worktree changes; commit/stash first or pass --allow-dirty-branches".into(),
                ),
                train: None,
            });
        }
    }

    // The built-in API and dependency analysis runs as the train's analysis;
    // the user's command above is the only build, and the only thing that verifies.
    let (analysis, deps_check) =
        crate::merge::ship_analysis(repo, &policy, &names, cfg_deps_enabled, &cfg_vendors)?;
    let train_opts = TrainOptions {
        dry_run: false,
        check: Some(effective_check),
        check_is_build: true,
        analysis,
        allow_unchecked_api: args.allow_unchecked_api,
        allow_dirty_branches: args.allow_dirty_branches,
        defer: std::collections::BTreeMap::new(),
        deps_check,
        check_timeout: Duration::from_secs(args.check_timeout),
        block_drops: true,
        drop_budget: Duration::from_secs(args.drop_budget.max(1)),
        only: names,
        // `ship` pins exact branch@SHA targets; never substitute an unpinned `resolve/...` ref.
        auto_resolve: false,
        update_checkout: true,
        check_dir: args.check_dir.clone(),
        hydrate_partial: args.hydrate_partial,
        parallel_gates: true,
    };

    let train_report = match train::run(repo, &policy, &train_opts) {
        Ok(r) => r,
        Err(Error::Conflict(msg)) if msg.contains("is held by another") => {
            let note = if msg.contains("train.lock") {
                "another train is running on this repository; run again later"
            } else {
                "another merge run is using this repository; run again later"
            };
            return Ok(ShipReport {
                target: target.clone(),
                remote: use_remote.then(|| args.remote.clone()),
                base: base.as_str().to_owned(),
                exit_code: 3,
                pushed: false,
                pr_branch: None,
                pr_url: None,
                cleaned_branches: Vec::new(),
                skipped_cleanup: Vec::new(),
                fast_forwarded_to,
                left_out,
                unpinned: Vec::new(),
                note: Some(note.into()),
                train: None,
            });
        }
        Err(e) => return Err(e),
    };

    let (mut code, unpinned) = evaluate_train(&train_report, &pins);
    let moved_to = match &train_report.target_move {
        TargetMove::Moved { to, dry_run: false } => Some(to.clone()),
        _ => None,
    };

    let mut pushed = false;
    let mut pr_branch: Option<String> = None;
    let mut pr_url: Option<String> = None;
    let mut cleaned_branches: Vec<String> = Vec::new();
    let mut skipped_cleanup: Vec<LeftOut> = Vec::new();
    let mut note: Option<String> = None;

    if let Some(to) = moved_to {
        let current = repo
            .ref_target(&target_ref)?
            .ok_or_else(|| Error::Git(format!("local `{target}` disappeared after train")))?;
        if code == 4 {
            let reverted = put_back(repo, &target_ref, &current, &base);
            note = Some(if reverted {
                format!(
                    "not pushed: a branch landed that nobody marked ready; local {target} put back to {}",
                    base.short()
                )
            } else {
                format!(
                    "not pushed: a branch landed that nobody marked ready; put local {target} back from {} to {} by hand",
                    current.short(),
                    base.short()
                )
            });
        } else if code != 0 {
            note = Some(format!(
                "not pushed (exit {code}): local {target} is at {}, ahead of base {}; inspect it or reset to {}",
                current.short(),
                base.short(),
                base.short()
            ));
        } else if current != to || !repo.is_ancestor(&base, &current)? {
            code = 2;
            note = Some(format!(
                "not pushed: local {target} is at {}, which is not the train's result ({}) on top of {}; settle it by hand",
                current.short(),
                to.short(),
                base.short()
            ));
        } else if should_push && args.pr {
            let full_sha = current.as_str();
            let mut pushed_branch: Option<String> = None;
            let mut last_stderr = String::new();
            let mut refused = false;
            for prefix_len in [8usize, 12, 16, full_sha.len()] {
                let len = prefix_len.min(full_sha.len());
                let candidate = format!("gitgo/ship-{}", &full_sha[..len]);
                let remote_ref = format!("refs/heads/{candidate}");
                check_refname(&remote_ref)?;
                let push_refspec = format!("{full_sha}:{remote_ref}");
                let push_out = run_git(
                    repo.dir(),
                    &net_pins,
                    &[
                        "push",
                        "--quiet",
                        "--no-recurse-submodules",
                        "--receive-pack=git-receive-pack",
                        "--end-of-options",
                        &args.remote,
                        &push_refspec,
                    ],
                )?;
                if push_out.status.success() {
                    pushed_branch = Some(candidate);
                    break;
                }
                last_stderr = git_said(&push_out.stderr);
                refused = push_refused(&push_out.stderr);
                if refused {
                    break;
                }
                // A branch of that name with other commits: try a longer one.
                let lower = String::from_utf8_lossy(&push_out.stderr).to_ascii_lowercase();
                let is_collision = lower.contains("[rejected]")
                    || lower.contains("non-fast-forward")
                    || lower.contains("fetch first")
                    || lower.contains("already exists");
                if !is_collision {
                    // The remote may have taken the push before the
                    // connection dropped.
                    if remote_ref_is(repo, &net_pins, &args.remote, &remote_ref, &current) {
                        pushed_branch = Some(candidate);
                    }
                    break;
                }
            }
            if let Some(ship_branch) = pushed_branch {
                pushed = true;
                pr_branch = Some(ship_branch.clone());
                let reverted = put_back(repo, &target_ref, &current, &base);
                let opened = open_pull_request(
                    repo,
                    &args.remote,
                    target,
                    &ship_branch,
                    &train_report,
                    args.pr_title.as_deref(),
                );
                let mut msg = format!(
                    "pushed verified train branch {ship_branch} ({}) to {}",
                    current.short(),
                    args.remote
                );
                match opened {
                    Ok(url) => {
                        let _ = write!(msg, "; opened PR {url}");
                        pr_url = Some(url);
                    }
                    Err(reason) => {
                        let _ = write!(msg, "; open PR targeting `{target}` ({reason})");
                    }
                }
                if !reverted {
                    let _ = write!(
                        msg,
                        "; reset local {target} back to {} before next sync",
                        base.short()
                    );
                }
                note = Some(msg);
            } else {
                let _ = put_back(repo, &target_ref, &current, &base);
                // Refused for good: 2, running again does not help.
                code = if refused { 2 } else { 3 };
                note = Some(format!(
                    "push of gitgo/ship-{} to {} {}: {last_stderr}; local {target} put back to {}",
                    current.short(),
                    args.remote,
                    if refused { "was refused" } else { "failed" },
                    base.short()
                ));
            }
        } else if should_push {
            let push_refspec = format!("{target_ref}:{target_ref}");
            let push_out = run_git(
                repo.dir(),
                &net_pins,
                &[
                    "push",
                    "--quiet",
                    "--no-recurse-submodules",
                    "--receive-pack=git-receive-pack",
                    "--end-of-options",
                    &args.remote,
                    &push_refspec,
                ],
            )?;
            let remote = &args.remote;
            // A failed push: fetch the target again to see what the remote
            // has. The remote may have taken the push before the connection
            // dropped.
            let failed = if push_out.status.success() {
                None
            } else {
                let fetched =
                    fetch_target(repo, &net_pins, remote, target).is_ok_and(|o| o.status.success());
                let remote_ref = format!("refs/remotes/{remote}/{target}");
                let now_tip = repo
                    .ref_target(&remote_ref)?
                    .unwrap_or_else(|| base.clone());
                (!fetched || now_tip != current).then_some((fetched, now_tip))
            };
            if let Some((fetched, now_tip)) = failed {
                let said = git_said(&push_out.stderr);
                let reverted = put_back(repo, &target_ref, &current, &now_tip);
                let back = match (reverted, fetched) {
                    (true, true) => format!(
                        "local {target} put back to {}, nothing landed",
                        now_tip.short()
                    ),
                    (true, false) => format!("local {target} put back to {}", now_tip.short()),
                    (false, _) => format!(
                        "put local {target} back from {} to {} by hand",
                        current.short(),
                        now_tip.short()
                    ),
                };
                if push_refused(&push_out.stderr) {
                    // Branch protection, access, a server hook: running
                    // again does not help.
                    code = 2;
                    note = Some(format!(
                        "push to {remote}/{target} was refused: {said}; {back}"
                    ));
                } else if !fetched {
                    code = 3;
                    note = Some(format!(
                        "push to {remote}/{target} failed ({said}) and {remote}/{target} could not be fetched again; {back}; run again"
                    ));
                } else if now_tip == base {
                    code = 3;
                    note = Some(format!(
                        "push to {remote}/{target} failed: {said}; {back}; run again"
                    ));
                } else {
                    code = 3;
                    note = Some(format!(
                        "push rejected: {remote}/{target} moved to {} during the run; {back}; run again",
                        now_tip.short()
                    ));
                }
            } else {
                pushed = true;
                note = Some(if push_out.status.success() {
                    format!("pushed {target} {} to {remote}", current.short())
                } else {
                    format!(
                        "pushed {target} {} to {remote} (git reported an error, but {remote}/{target} has it: {})",
                        current.short(),
                        git_said(&push_out.stderr)
                    )
                });
                if args.cleanup {
                    (cleaned_branches, skipped_cleanup) =
                        cleanup_landed_branches(repo, target, &current, &train_report)?;
                }
            }
        }
    }

    // Never exit 0 when an explicitly requested `--only` branch was left out
    // (missing, moved past its pin, or stale resolution).
    if !left_out.is_empty() {
        code = worse(code, 3);
        let count = left_out.len();
        let suffix = format!(
            "{count} requested {} left out",
            if count == 1 {
                "branch was"
            } else {
                "branches were"
            }
        );
        note = Some(match note {
            Some(prev) => format!("{prev}; {suffix}"),
            None => suffix,
        });
    }

    Ok(ShipReport {
        target: target.clone(),
        remote: use_remote.then(|| args.remote.clone()),
        base: base.as_str().to_owned(),
        exit_code: code,
        pushed,
        pr_branch,
        pr_url,
        cleaned_branches,
        skipped_cleanup,
        fast_forwarded_to,
        left_out,
        unpinned,
        note,
        train: Some(train_report),
    })
}

/// Extracts an explicit `[HOST/]OWNER/REPO` spec for `gh --repo=...` from a
/// GitHub remote URL so `--remote <non-origin>` targets the right repository.
fn parse_gh_repo_spec(remote_url: &str) -> Option<String> {
    let trimmed = remote_url
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git");
    let (host, path) = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
    {
        let without_user = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
        without_user.split_once('/')?
    } else {
        let after_at = trimmed.strip_prefix("git@")?;
        after_at.split_once(':')?
    };
    let host_no_port = host.split(':').next().unwrap_or(host);
    let mut segs = path.trim_start_matches('/').split('/');
    let owner = segs.next().filter(|s| !s.is_empty())?;
    let repo = segs.next().filter(|s| !s.is_empty())?;
    if segs.next().is_some() {
        return None;
    }
    if host_no_port.eq_ignore_ascii_case("github.com") {
        Some(format!("{owner}/{repo}"))
    } else if !host_no_port.is_empty() && host_no_port.contains('.') {
        Some(format!("{host_no_port}/{owner}/{repo}"))
    } else {
        None
    }
}

/// Wraps `text` in a Markdown inline code span using enough backticks that
/// any backticks inside `text` cannot break out of the span.
fn markdown_code_span(text: &str) -> String {
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for b in text.bytes() {
        if b == b'`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if text.starts_with('`')
        || text.ends_with('`')
        || (text.starts_with(' ') && text.ends_with(' ') && text.bytes().any(|b| b != b' '))
    {
        format!("{fence} {text} {fence}")
    } else {
        format!("{fence}{text}{fence}")
    }
}

fn build_pr_body(target: &str, landed: &[&str], include_badge: bool) -> String {
    let target_span = markdown_code_span(target);
    let mut body = format!(
        "Verified merge train batch into {target_span} via `gitgo merge ship --pr`.\n\n### Landed branches\n"
    );
    for branch in landed {
        let branch_span = markdown_code_span(branch);
        let _ = writeln!(body, "- {branch_span}");
    }
    if include_badge {
        body.push_str(&crate::badge::ship_pr_footer(landed.len()));
    }
    body
}

const GH_GIT_PINS: [(&str, &str); 4] = [
    ("core.hooksPath", "/dev/null"),
    ("core.fsmonitor", "false"),
    ("protocol.allow", "never"),
    ("core.sshCommand", "false"),
];

fn build_gh_pr_command(
    gh: &Path,
    dir: &Path,
    repo_spec: Option<&str>,
    target: &str,
    ship_branch: &str,
    title: &str,
    body: &str,
) -> Command {
    let mut cmd = Command::new(gh);
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && s.starts_with("GIT_")
        {
            cmd.env_remove(&k);
        }
    }
    set_absolute_path(&mut cmd);
    cmd.env("GIT_CONFIG_COUNT", GH_GIT_PINS.len().to_string());
    for (idx, (key, val)) in GH_GIT_PINS.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), val);
    }
    cmd.current_dir(dir)
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args(["pr", "create"]);
    if let Some(spec) = repo_spec {
        cmd.arg(format!("--repo={spec}"));
    }
    cmd.args([
        format!("--base={target}"),
        format!("--head={ship_branch}"),
        format!("--title={title}"),
        format!("--body={body}"),
    ]);
    cmd
}

/// Opens a pull request via `gh` for `--pr` when the repository points at a
/// remote host. Returns the PR URL on success or a human-readable fallback note.
#[allow(
    clippy::too_many_lines,
    reason = "sequential gh CLI validation and PR body formatting"
)]
fn open_pull_request(
    repo: &Repo,
    remote: &str,
    target: &str,
    ship_branch: &str,
    train: &TrainReport,
    custom_title: Option<&str>,
) -> Result<String, String> {
    if std::env::var_os("GITGO_SHIP_NO_GH").is_some() {
        return Err("skipped gh pr create (GITGO_SHIP_NO_GH set)".to_owned());
    }
    let dir = repo.dir();
    // Avoid invoking `gh` for local filesystem bare remotes (tests / offline mirrors).
    let mut repo_spec: Option<String> = None;
    if let Ok(url_out) = run_git(dir, &[], &["remote", "get-url", "--", remote])
        && url_out.status.success()
    {
        let u = String::from_utf8_lossy(&url_out.stdout).trim().to_owned();
        if u.starts_with('/') || u.starts_with("file://") || dir.join(&u).is_dir() {
            return Err("local remote; create PR on your forge when pushing remotely".to_owned());
        }
        repo_spec = parse_gh_repo_spec(&u);
    }
    let landed: Vec<&str> = train
        .branches
        .iter()
        .filter(|b| matches!(b.outcome, Outcome::Merged { .. }))
        .map(|b| b.branch.as_str())
        .collect();
    let title = custom_title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or_else(
            || {
                if landed.len() == 1 {
                    format!("gitgo ship: merge {} into {target}", landed[0])
                } else {
                    format!("gitgo ship: merge {} branches into {target}", landed.len())
                }
            },
            str::to_owned,
        );
    let body = build_pr_body(target, &landed, crate::badge::enabled());
    // Found as git is: never from a relative PATH entry or a checkout.
    let gh = find_program("gh")
        .ok_or_else(|| "`gh` CLI not found in an absolute directory of PATH".to_owned())?;
    refuse_inside(repo, &gh).map_err(|e| e.to_string())?;
    let mut cmd = build_gh_pr_command(
        &gh,
        dir,
        repo_spec.as_deref(),
        target,
        ship_branch,
        &title,
        &body,
    );
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("`gh` CLI unavailable ({e})"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout_pipe {
            let _ = s.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr_pipe {
            let _ = s.take(64 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err("gh pr create timed out after 60s".to_owned());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(format!("gh pr create wait error: {e}"));
            }
        }
    };
    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();
    if status.success() {
        let url = String::from_utf8_lossy(&stdout).trim().to_owned();
        if !url.is_empty() {
            return Ok(url);
        }
        return Ok(format!("branch `{ship_branch}`"));
    }
    let err_text = String::from_utf8_lossy(&stderr).trim().to_owned();
    Err(if err_text.is_empty() {
        "gh pr create exited non-zero".to_owned()
    } else {
        err_text
            .lines()
            .next()
            .unwrap_or("gh pr create failed")
            .to_owned()
    })
}

/// Deletes local branches that were merged by this train, only after proving
/// each branch still sits at its verified tip, is an ancestor of `pushed_tip`,
/// is not checked out in any worktree (even one whose folder is gone), and
/// is not being rebased or bisected. Returns `(cleaned, skipped)` so branches
/// left in place because of a checked-out worktree are reported explicitly.
fn cleanup_landed_branches(
    repo: &Repo,
    target: &str,
    pushed_tip: &Oid,
    train: &TrainReport,
) -> Result<(Vec<String>, Vec<LeftOut>), Error> {
    let mut cleaned = Vec::new();
    let mut skipped = Vec::new();
    let worktrees = train::worktrees(repo)?;
    for b in &train.branches {
        if !matches!(b.outcome, Outcome::Merged { .. } | Outcome::AlreadyMerged) {
            continue;
        }
        if b.branch == target || b.branch.starts_with('-') {
            continue;
        }
        let branch_ref = format!("refs/heads/{}", b.branch);
        if let Some(wt) = worktrees
            .iter()
            .find(|w| w.branch.as_deref() == Some(branch_ref.as_str()))
        {
            skipped.push(LeftOut {
                branch: b.branch.clone(),
                reason: format!(
                    "checked out in worktree {}",
                    gitgo_merge::one_line(&wt.path.to_string_lossy())
                ),
            });
            continue;
        }
        if let Some(why) = train::busy(repo, &b.branch) {
            skipped.push(LeftOut {
                branch: b.branch.clone(),
                reason: gitgo_merge::one_line(&why).into_owned(),
            });
            continue;
        }
        let Some(now_tip) = repo.ref_target(&branch_ref)? else {
            continue;
        };
        if now_tip != b.tip {
            continue;
        }
        if !repo.is_ancestor(&now_tip, pushed_tip)? {
            continue;
        }
        let del = run_git(
            repo.dir(),
            &[],
            &["update-ref", "-d", &branch_ref, b.tip.as_str()],
        )?;
        if del.status.success() {
            cleaned.push(b.branch.clone());
        }
    }
    Ok((cleaned, skipped))
}

fn check_info_attributes(repo: &Repo) -> Result<(), Error> {
    let path = repo.common_dir().join("info").join("attributes");
    let raw = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Error::Invalid(format!(
                "cannot read {} to verify merge attributes: {e}",
                path.display()
            )));
        }
    };
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let has_merge = trimmed.split_whitespace().skip(1).any(|attr| {
            let a = attr.trim_start_matches(['-', '!']);
            a == "merge" || a.starts_with("merge=")
        });
        if has_merge {
            return Err(Error::Invalid(format!(
                "merge attribute found in {}; remove merge attributes from info/attributes and run again",
                path.display()
            )));
        }
    }
    Ok(())
}

fn verify_remote_exists(repo: &Repo, remote: &str) -> Result<(), Error> {
    let out = run_git(repo.dir(), &[], &["remote"])?;
    if !out.status.success() {
        return Err(Error::Git(format!(
            "cannot list remotes: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let found = String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line.trim() == remote);
    if !found {
        return Err(Error::NotFound(format!("no remote named `{remote}`")));
    }
    Ok(())
}

/// Reads the `core.sshCommand` and `credential.*helper` config fetch and
/// push use: this machine's `global` / `system` config, and what whoever
/// ran gitgo set for this command (`GIT_CONFIG_COUNT` and its
/// `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`, or `GIT_CONFIG_PARAMETERS`,
/// as a CI token helper does). Never the repository's own config.
fn read_machine_net_config(repo: &Repo) -> Result<Vec<String>, Error> {
    net_config(repo, std::env::vars_os())
}

/// Whether `name` carries `command`-scope git config.
fn is_command_config_var(name: &str) -> bool {
    matches!(name, "GIT_CONFIG_COUNT" | "GIT_CONFIG_PARAMETERS")
        || name
            .strip_prefix("GIT_CONFIG_KEY_")
            .or_else(|| name.strip_prefix("GIT_CONFIG_VALUE_"))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// [`read_machine_net_config`] with `env` as the environment gitgo got.
fn net_config(
    repo: &Repo,
    env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Result<Vec<String>, Error> {
    let mut cmd = Command::new(git_program()?);
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && s.starts_with("GIT_")
            && !matches!(
                s,
                "GIT_CONFIG_GLOBAL" | "GIT_CONFIG_SYSTEM" | "GIT_CONFIG_NOSYSTEM"
            )
        {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in env {
        if k.to_str().is_some_and(is_command_config_var) {
            cmd.env(k, v);
        }
    }
    set_absolute_path(&mut cmd);
    let out = cmd
        .arg("--no-pager")
        .arg("-C")
        .arg(repo.dir())
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.pager=cat",
            "-c",
            "pager.config=false",
            "-c",
            "safe.bareRepository=explicit",
            "config",
            "-z",
            "--show-scope",
            "--show-origin",
            "--get-regexp",
            r"^(core\.sshcommand|credential\..*helper)$",
        ])
        .output()?;
    if out.status.success() {
        Ok(parse_net_config(&out.stdout, repo.dir()))
    } else {
        Ok(vec!["core.sshCommand=ssh".to_owned()])
    }
}

fn parse_net_config(stdout: &[u8], repo_dir: &Path) -> Vec<String> {
    let repo_canon = repo_dir
        .canonicalize()
        .unwrap_or_else(|_| repo_dir.to_path_buf());
    let mut pins = Vec::new();
    let mut ssh_cmd = "ssh".to_owned();
    let mut fields = stdout.split(|b| *b == 0);
    while let (Some(scope_b), Some(origin_b), Some(kv_b)) =
        (fields.next(), fields.next(), fields.next())
    {
        let scope = String::from_utf8_lossy(scope_b);
        // Include `"unknown"` alongside `"global" | "system" | "command"` so
        // macOS Xcode's distribution gitconfig (`credential.helper=osxkeychain`)
        // is preserved, while still rejecting any file inside the repository.
        if !matches!(scope.as_ref(), "global" | "system" | "command" | "unknown") {
            continue;
        }
        if scope.as_ref() == "unknown" {
            let origin = String::from_utf8_lossy(origin_b);
            let Some(raw_path) = origin.strip_prefix("file:") else {
                continue;
            };
            let p = Path::new(raw_path);
            let abs = if p.is_absolute() {
                p.to_path_buf()
            } else {
                repo_dir.join(p)
            };
            let resolved = abs.canonicalize().unwrap_or(abs);
            if resolved.starts_with(&repo_canon) || resolved.starts_with(repo_dir) {
                continue;
            }
        }
        let kv = String::from_utf8_lossy(kv_b);
        let (key, val) = kv.split_once('\n').unwrap_or((kv.as_ref(), ""));
        if key.contains('=') {
            continue;
        }
        if key.eq_ignore_ascii_case("core.sshcommand") {
            val.clone_into(&mut ssh_cmd);
        } else {
            pins.push(format!("{key}={val}"));
        }
    }
    pins.push(format!("core.sshCommand={ssh_cmd}"));
    pins
}

fn sync_target_with_remote(
    repo: &Repo,
    target: &str,
    target_ref: &str,
    remote: &str,
    net_pins: &[String],
) -> Result<(Oid, Option<String>), Error> {
    let fetch = fetch_target(repo, net_pins, remote, target)?;
    if !fetch.status.success() {
        return Err(Error::Git(format!(
            "git fetch of {remote}/{target} failed: {}",
            git_said(&fetch.stderr)
        )));
    }
    let remote_ref = format!("refs/remotes/{remote}/{target}");
    let lt = repo
        .ref_target(target_ref)?
        .ok_or_else(|| Error::NotFound(format!("no local branch `{target}`")))?;
    let ut = repo
        .ref_target(&remote_ref)?
        .ok_or_else(|| Error::NotFound(format!("no `{remote}/{target}` after fetch")))?;

    if lt == ut {
        return Ok((ut, None));
    }
    if repo.is_ancestor(&lt, &ut)? {
        fast_forward(
            repo,
            target,
            target_ref,
            &lt,
            &ut,
            &format!("{remote}/{target}"),
        )?;
        return Ok((ut.clone(), Some(ut.short().to_owned())));
    }
    if repo.is_ancestor(&ut, &lt)? {
        return Err(Error::Invalid(format!(
            "`{target}` is ahead of {remote}/{target} (an earlier run's result was not pushed): push it, or reset it to {remote}/{target}, then run again"
        )));
    }
    Err(Error::Invalid(format!(
        "`{target}` and {remote}/{target} have diverged; settle that by hand first"
    )))
}

/// Fetches only `target` from `remote`, into `refs/remotes/<remote>/<target>`.
/// Nothing is pruned, and `--refmap=` keeps the remote's configured fetch
/// refspecs out of it (one may write local branches).
fn fetch_target(
    repo: &Repo,
    net_pins: &[String],
    remote: &str,
    target: &str,
) -> Result<std::process::Output, Error> {
    let remote_ref = format!("refs/remotes/{remote}/{target}");
    check_refname(&remote_ref)?;
    let refspec = format!("+refs/heads/{target}:{remote_ref}");
    run_git(
        repo.dir(),
        net_pins,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--refmap=",
            "--upload-pack=git-upload-pack",
            "--end-of-options",
            remote,
            &refspec,
        ],
    )
}

/// Fast-forwards the local target from `from` to `to` (`onto` names `to`)
/// the way the train moves its target. Refused (exit 2) while a worktree
/// rebases or bisects it, when it is checked out more than once, in a folder
/// that is not there, with changes, or where the move adds a file already on
/// disk (git would overwrite an ignored one, such as a local `.env`). A
/// checkout moves by `read-tree -m -u` with the user's own git settings, the
/// ref by compare-and-swap; losing that race is exit 3.
#[allow(
    clippy::too_many_lines,
    reason = "one guarded sequence: rebase, holders, checkout state, local files, move, swap"
)]
fn fast_forward(
    repo: &Repo,
    target: &str,
    target_ref: &str,
    from: &Oid,
    to: &Oid,
    onto: &str,
) -> Result<(), Error> {
    let refuse =
        |why: String| Error::Invalid(format!("cannot fast-forward `{target}` to {onto}: {why}"));
    let raced = || {
        Error::Conflict(format!(
            "fast-forward of `{target}` to {onto} raced another update; run again"
        ))
    };
    let reflog = "gitgo merge ship: fast-forward target to remote";
    if let Some(why) = train::busy(repo, target) {
        return Err(refuse(why));
    }
    let holding = train::holders(repo, target_ref)?;
    if holding.len() > 1 {
        let places: Vec<String> = holding
            .iter()
            .map(|w| w.path.display().to_string())
            .collect();
        return Err(refuse(format!(
            "it is checked out in {} worktrees: {}",
            holding.len(),
            places.join(", ")
        )));
    }
    let Some(wt) = holding.into_iter().next().map(|w| w.path) else {
        return if repo.update_ref_cas(target_ref, to, Some(from), reflog)? {
            Ok(())
        } else {
            Err(raced())
        };
    };
    if !wt.exists() {
        return Err(refuse(format!(
            "it is checked out at {}, which is not there now",
            wt.display()
        )));
    }
    // That checkout's own git: this repository, its config on the allow list.
    let wt_repo = Repo::open(&wt)
        .map_err(|e| refuse(format!("it is checked out at {}: {e}", wt.display())))?;
    let same = |a: &Path, b: &Path| {
        a.canonicalize()
            .ok()
            .zip(b.canonicalize().ok())
            .is_some_and(|(a, b)| a == b)
    };
    if !same(wt_repo.common_dir(), repo.common_dir()) {
        return Err(refuse(format!(
            "{} is not a checkout of this repository",
            wt.display()
        )));
    }
    let as_user = Opts {
        user_config: true,
        // Filters (LFS) may download.
        timeout: Some(Duration::from_secs(1800)),
        ..Opts::default()
    };
    let dirty = wt_repo.ok_with(
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
        &as_user,
    )?;
    if !dirty.is_empty() {
        return Err(refuse(format!(
            "it is checked out at {} with changes",
            wt.display()
        )));
    }
    match train::in_the_way(repo, from, to, &wt) {
        Ok(None) => {}
        Ok(Some(path)) => {
            return Err(refuse(format!(
                "that adds {path}, which is a local file in {}; move it aside first",
                wt.display()
            )));
        }
        Err(e) => {
            return Err(refuse(format!(
                "could not tell what it would overwrite in {}: {e}",
                wt.display()
            )));
        }
    }
    // Still the target at `from` there, read right before the files move.
    let head = wt_repo.run(&["symbolic-ref", "-q", "HEAD"])?;
    if !head.success()
        || head.text() != target_ref
        || repo.ref_target(target_ref)?.as_ref() != Some(from)
    {
        return Err(raced());
    }
    // Never overwrites an untracked file, ignored ones included.
    let moved = wt_repo.run_with(
        &[
            "read-tree",
            "-m",
            "-u",
            "--end-of-options",
            from.as_str(),
            to.as_str(),
        ],
        &as_user,
    )?;
    if !moved.success() {
        return Err(refuse(format!(
            "git read-tree in {} failed: {}",
            wt.display(),
            git_said(moved.stderr.as_bytes())
        )));
    }
    if wt_repo.update_ref_cas(target_ref, to, Some(from), reflog)? {
        return Ok(());
    }
    // Lost the race after the files moved: they go back.
    let _ = wt_repo.run_with(
        &[
            "read-tree",
            "-m",
            "-u",
            "--end-of-options",
            to.as_str(),
            from.as_str(),
        ],
        &as_user,
    );
    Err(raced())
}

fn parse_resolve_branch(name: &str) -> Option<(&str, &str)> {
    let (tip, src) = name.strip_prefix("resolve/")?.split_once('/')?;
    (tip.len() >= 7 && tip.bytes().all(|b| b.is_ascii_hexdigit()) && !src.is_empty())
        .then_some((tip, src))
}

fn worse(cur: u8, cand: u8) -> u8 {
    let rank = |c: u8| match c {
        0 => 0,
        3 => 1,
        1 => 2,
        4 => 3,
        _ => 4,
    };
    if rank(cand) > rank(cur) { cand } else { cur }
}

fn evaluate_train(report: &TrainReport, pins: &BTreeMap<String, Oid>) -> (u8, Vec<String>) {
    let mut code = 0u8;
    let mut unpinned = Vec::new();
    let mut seen = BTreeSet::new();
    for b in &report.branches {
        seen.insert(b.branch.as_str());
        match &b.outcome {
            Outcome::Merged { .. } => match pins.get(&b.branch) {
                None => {
                    unpinned.push(format!(
                        "{} landed without being asked for ({})",
                        b.branch,
                        b.tip.short()
                    ));
                    code = worse(code, 4);
                }
                Some(pin) if *pin != b.tip => {
                    unpinned.push(format!(
                        "{} landed at unpinned tip {} (marked ready at {})",
                        b.branch,
                        b.tip.short(),
                        pin.short()
                    ));
                    code = worse(code, 4);
                }
                Some(_) => {}
            },
            Outcome::AlreadyMerged => {}
            Outcome::Ready { .. } | Outcome::Held { .. } | Outcome::Skipped { .. } => {
                code = worse(code, 1);
            }
            Outcome::Deferred { reason } => {
                if b.outcome.needs_attention() || reason.starts_with("could not be checked") {
                    code = worse(code, 1);
                } else {
                    code = worse(code, 3);
                }
            }
        }
    }
    for name in pins.keys() {
        if !seen.contains(name.as_str()) {
            code = worse(code, 3);
        }
    }
    match &report.target_move {
        TargetMove::Raced { .. } => code = worse(code, 3),
        TargetMove::Parked { .. } | TargetMove::TargetFailsCheck { .. } => code = worse(code, 1),
        TargetMove::Unchanged | TargetMove::Moved { .. } => {}
    }
    (code, unpinned)
}

/// Puts local `target_ref` back from `from` to `to` without ever disturbing
/// uncommitted changes in a checked-out worktree. Not while a worktree
/// rebases or bisects it, or when it is checked out more than once or in a
/// folder that is not there (its files would stay at `from`).
#[allow(
    clippy::too_many_lines,
    reason = "safely rolls back checked-out target using read-tree and CAS without corrupting LFS files"
)]
fn put_back(repo: &Repo, target_ref: &str, from: &Oid, to: &Oid) -> bool {
    let target = target_ref.strip_prefix("refs/heads/").unwrap_or(target_ref);
    if train::busy(repo, target).is_some() {
        return false;
    }
    let Ok(holding) = train::holders(repo, target_ref) else {
        return false;
    };
    if holding.len() > 1 {
        return false;
    }
    if let Some(where_dir) = holding.into_iter().next().map(|w| w.path) {
        if !where_dir.exists() {
            return false;
        }
        let Ok(wt_repo) = Repo::open(&where_dir) else {
            return false;
        };
        let same = |a: &Path, b: &Path| {
            a.canonicalize()
                .ok()
                .zip(b.canonicalize().ok())
                .is_some_and(|(a, b)| a == b)
        };
        if !same(wt_repo.common_dir(), repo.common_dir()) {
            return false;
        }
        // Use the user's own config (matching `fast_forward`) so LFS smudge
        // filters restore real object contents instead of pointer stubs.
        let as_user = Opts {
            user_config: true,
            timeout: Some(Duration::from_secs(1800)),
            ..Opts::default()
        };
        let Ok(dirty) = wt_repo.ok_with(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=no",
                "--ignore-submodules=all",
            ],
            &as_user,
        ) else {
            return false;
        };
        if !dirty.is_empty() {
            return false;
        }
        if !matches!(train::in_the_way(repo, from, to, &where_dir), Ok(None)) {
            return false;
        }
        let Ok(head) = wt_repo.run(&["symbolic-ref", "-q", "HEAD"]) else {
            return false;
        };
        if !head.success()
            || head.text() != target_ref
            || repo.ref_target(target_ref).ok().flatten().as_ref() != Some(from)
        {
            return false;
        }
        let Ok(moved) = wt_repo.run_with(
            &[
                "read-tree",
                "-m",
                "-u",
                "--end-of-options",
                from.as_str(),
                to.as_str(),
            ],
            &as_user,
        ) else {
            return false;
        };
        if !moved.success() {
            return false;
        }
        if wt_repo
            .update_ref_cas(
                target_ref,
                to,
                Some(from),
                "gitgo merge ship: rollback target",
            )
            .unwrap_or(false)
        {
            return true;
        }
        let _ = wt_repo.run_with(
            &[
                "read-tree",
                "-m",
                "-u",
                "--end-of-options",
                to.as_str(),
                from.as_str(),
            ],
            &as_user,
        );
        false
    } else {
        repo.update_ref_cas(
            target_ref,
            to,
            Some(from),
            "gitgo merge ship: rollback target",
        )
        .unwrap_or(false)
    }
}

fn run_git(
    dir: &Path,
    extra_pins: &[String],
    args: &[&str],
) -> Result<std::process::Output, Error> {
    let mut cmd = Command::new(git_program()?);
    // Scrub ambient `GIT_*` hooks/config/template/exec overrides before pinning.
    for (k, _) in std::env::vars_os() {
        if let Some(s) = k.to_str()
            && s.starts_with("GIT_")
        {
            cmd.env_remove(&k);
        }
    }
    set_absolute_path(&mut cmd);
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_LFS_SKIP_SMUDGE", "1");
    if args.first() == Some(&"status") {
        cmd.env("GIT_OPTIONAL_LOCKS", "0");
    }
    for pin in SHIP_GIT_PINS {
        cmd.args(["-c", pin]);
    }
    for pin in extra_pins {
        cmd.args(["-c", pin]);
    }
    cmd.arg("-C").arg(dir).args(args);
    Ok(cmd.output()?)
}

/// What git said on stderr, on one line: control characters (a newline, a
/// terminal escape) become spaces, and it stops at 300 characters.
fn git_said(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut said = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if said.is_empty() {
        return "git gave no reason".to_owned();
    }
    if let Some((cut, _)) = said.char_indices().nth(300) {
        said.truncate(cut);
        said.push_str("...");
    }
    said
}

/// Whether git's push output shows the remote refused the push for good:
/// branch protection, access, a server hook. A non-fast-forward rejection
/// is a race, and a dropped connection or a server error may pass next time.
fn push_refused(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    text.lines().any(|line| {
        line.contains("[remote rejected]")
            || (line.contains("[rejected]")
                && !line.contains("non-fast-forward")
                && !line.contains("fetch first")
                && !line.contains("already exists"))
            || line.contains("denied")
            || line.contains("protected branch")
            || line.contains("pre-receive hook declined")
            || says_403(line)
    })
}

/// `403` on its own as an HTTP status, not inside a path or a number.
fn says_403(line: &str) -> bool {
    line.match_indices("403").any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + 3..].chars().next();
        before.is_none_or(|c| c.is_whitespace() || c == ':' || c == '(')
            && after.is_none_or(|c| c.is_whitespace() || ":),.".contains(c))
    })
}

/// Whether `remote` has `remote_ref` at `want`. False when it cannot tell.
fn remote_ref_is(
    repo: &Repo,
    net_pins: &[String],
    remote: &str,
    remote_ref: &str,
    want: &Oid,
) -> bool {
    let Ok(out) = run_git(
        repo.dir(),
        net_pins,
        &[
            "ls-remote",
            "--upload-pack=git-upload-pack",
            "--end-of-options",
            remote,
            remote_ref,
        ],
    ) else {
        return false;
    };
    out.status.success()
        && String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.split_once('\t')
                .is_some_and(|(sha, name)| name == remote_ref && sha == want.as_str())
        })
}

/// `name` found as the library finds git: the first executable in an
/// absolute `PATH` entry. An empty or relative entry resolves against the
/// current directory, which may be a branch's checkout.
fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .flat_map(|d| {
            [d.join(name)]
                .into_iter()
                .chain(cfg!(windows).then(|| d.join(format!("{name}.exe"))))
        })
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// The `git` every call here runs, found once.
fn git_program() -> Result<&'static Path, Error> {
    static GIT: OnceLock<Option<PathBuf>> = OnceLock::new();
    GIT.get_or_init(|| find_program("git"))
        .as_deref()
        .ok_or_else(|| Error::Git("cannot find git in an absolute directory of PATH".into()))
}

/// An error when `program` lies inside a checkout of `repo`: a branch would
/// choose what runs.
fn refuse_inside(repo: &Repo, program: &Path) -> Result<(), Error> {
    let real = program
        .canonicalize()
        .map_err(|e| Error::Invalid(format!("cannot resolve {}: {e}", program.display())))?;
    let mut dirs = vec![repo.dir().to_path_buf()];
    dirs.extend(train::worktrees(repo)?.into_iter().map(|w| w.path));
    for dir in dirs {
        if let Ok(dir) = dir.canonicalize()
            && real.starts_with(&dir)
        {
            return Err(Error::Invalid(format!(
                "{} is inside {}, so a branch would choose what runs; put one from outside the repository first in PATH",
                program.display(),
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Hands a child only the absolute `PATH` entries, as the library does.
fn set_absolute_path(cmd: &mut Command) {
    let abs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    match std::env::join_paths(abs) {
        Ok(p) if !p.is_empty() => cmd.env("PATH", p),
        _ => cmd.env_remove("PATH"),
    };
}

fn emit_ship_report(report: &ShipReport, json: bool) -> Result<(), Error> {
    if json {
        return print_json_value(report);
    }
    let mut text = String::new();
    if let Some(ff) = &report.fast_forwarded_to {
        let remote = report.remote.as_deref().unwrap_or("origin");
        let _ = writeln!(
            text,
            "fast-forwarded {} to {remote}/{} ({ff})",
            report.target, report.target
        );
    }
    for lo in &report.left_out {
        let _ = writeln!(text, "left out {}: {}", lo.branch, lo.reason);
    }
    if let Some(train) = &report.train {
        if let Some(note) = &train.api_not_checked {
            let _ = writeln!(
                text,
                "API impact not checked: {}",
                gitgo_merge::one_line(note)
            );
        }
        for b in &train.branches {
            let label = match &b.outcome {
                Outcome::Merged { .. } => "merged    ",
                Outcome::Ready { .. } => "ready     ",
                Outcome::AlreadyMerged => "already   ",
                Outcome::Skipped { .. } => "skipped   ",
                Outcome::Deferred { .. } => "deferred  ",
                Outcome::Held { .. } => "held      ",
            };
            let why = match &b.outcome {
                Outcome::Skipped { reason }
                | Outcome::Deferred { reason }
                | Outcome::Held { reason } => format!(": {reason}"),
                _ => String::new(),
            };
            let _ = writeln!(text, "{label} {}{why}", b.branch);
            for p in &b.problems {
                let at = p
                    .path
                    .as_deref()
                    .map(|x| format!(" {x}"))
                    .unwrap_or_default();
                let _ = writeln!(text, "  {:?}: {}{at}: {}", p.severity, p.code, p.detail);
            }
        }
    }
    for msg in &report.unpinned {
        let _ = writeln!(text, "UNPINNED: {msg}");
    }
    if let Some(branch) = &report.pr_branch {
        let _ = writeln!(text, "pr branch : {}", crate::render::clean(branch));
    }
    if let Some(url) = &report.pr_url {
        let _ = writeln!(text, "pr url    : {}", crate::render::clean(url));
    }
    if !report.cleaned_branches.is_empty() {
        let _ = writeln!(text, "cleaned   : {}", report.cleaned_branches.join(", "));
    }
    for sk in &report.skipped_cleanup {
        let _ = writeln!(
            text,
            "kept      : {} ({})",
            gitgo_merge::one_line(&sk.branch),
            gitgo_merge::one_line(&sk.reason)
        );
    }
    if let Some(note) = &report.note {
        let safe_note = crate::render::clean(note);
        if report.exit_code == 0 {
            let _ = writeln!(text, "{safe_note}");
        } else {
            out_err(&format!("{safe_note}\n"));
        }
    }
    if let Some(train) = &report.train
        && let Some(line) = crate::badge::train_line(train)
    {
        let _ = writeln!(text, "{line}");
    }
    out_text(&text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ShipArgs, run};
    use gitgo_merge::{Error, Policy, Repo};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode};

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gitgo-ship-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn setup_with_origin(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = scratch(tag);
        let origin = root.join("origin.git");
        let local = root.join("local");
        std::fs::create_dir_all(&origin).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        git(&origin, &["init", "-q", "--bare", "-b", "main"]);
        git(&local, &["init", "-q", "-b", "main"]);
        git(
            &local,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        std::fs::write(local.join("README.md"), "hello\n").unwrap();
        git(&local, &["add", "README.md"]);
        git(&local, &["commit", "-q", "-m", "init"]);
        git(&local, &["push", "-q", "-u", "origin", "main"]);
        (root, origin, local)
    }

    fn base_args(only: Vec<String>, check: &str) -> ShipArgs {
        ShipArgs {
            only,
            check: Some(check.to_owned()),
            remote: "origin".to_owned(),
            no_push: false,
            no_fetch: false,
            check_timeout: 120,
            drop_budget: 30,
            check_dir: None,
            stale_days: None,
            allow_breaking: false,
            allow_ci: false,
            pr: false,
            pr_title: None,
            cleanup: false,
            hydrate_partial: false,
            allow_unchecked_api: false,
            allow_dirty_branches: false,
            no_co_author: false,
        }
    }

    #[test]
    fn ship_verifies_pin_runs_check_and_pushes_to_remote() {
        let (root, origin, local) = setup_with_origin("clean");
        git(&local, &["checkout", "-q", "-b", "feat/a"]);
        std::fs::write(local.join("a.txt"), "feature a\n").unwrap();
        git(&local, &["add", "a.txt"]);
        git(&local, &["commit", "-q", "-m", "add a"]);
        let tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/a@{}", &tip[..8])], "test -f a.txt");
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);

        // Origin received the fast-forward push.
        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        let local_main = git(&local, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(origin_main, local_main);
        assert_eq!(origin_main, tip);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_exits_3_when_branch_moved_past_pin() {
        let (root, _origin, local) = setup_with_origin("moved");
        git(&local, &["checkout", "-q", "-b", "feat/b"]);
        std::fs::write(local.join("b.txt"), "v1\n").unwrap();
        git(&local, &["add", "b.txt"]);
        git(&local, &["commit", "-q", "-m", "v1"]);
        let old_tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        std::fs::write(local.join("b.txt"), "v2\n").unwrap();
        git(&local, &["add", "b.txt"]);
        git(&local, &["commit", "-q", "-m", "v2"]);
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/b@{}", &old_tip[..8])], "true");
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(3));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_rolls_back_local_target_and_exits_3_on_push_race() {
        let (root, origin, local) = setup_with_origin("race");
        let other = root.join("other");
        git(
            &root,
            &[
                "clone",
                "-q",
                origin.to_str().unwrap(),
                other.to_str().unwrap(),
            ],
        );
        git(&local, &["checkout", "-q", "-b", "feat/c"]);
        std::fs::write(local.join("c.txt"), "c\n").unwrap();
        git(&local, &["add", "c.txt"]);
        git(&local, &["commit", "-q", "-m", "add c"]);
        let tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);

        // Simulate another developer pushing to `origin/main` while our `--check` runs.
        let check_cmd = format!(
            "git -C '{}' -c user.name=o -c user.email=o@example.com -c commit.gpgsign=false commit --allow-empty -q -m 'concurrent push' && git -C '{}' push -q origin main",
            other.display(),
            other.display()
        );
        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/c@{}", &tip[..8])], &check_cmd);
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(3));

        // Local main was rolled back to the new remote tip (not left diverged ahead).
        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        let local_main = git(&local, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(local_main, origin_main);
        assert_ne!(local_main, tip);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_exits_3_when_some_requested_branches_are_left_out() {
        let (root, origin, local) = setup_with_origin("partial-left-out");
        git(&local, &["checkout", "-q", "-b", "feat/good"]);
        std::fs::write(local.join("good.txt"), "ok\n").unwrap();
        git(&local, &["add", "good.txt"]);
        git(&local, &["commit", "-q", "-m", "good"]);
        let good_tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();

        git(&local, &["checkout", "-q", "main"]);
        git(&local, &["checkout", "-q", "-b", "feat/moved"]);
        std::fs::write(local.join("moved.txt"), "v1\n").unwrap();
        git(&local, &["add", "moved.txt"]);
        git(&local, &["commit", "-q", "-m", "v1"]);
        let stale_pin = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        std::fs::write(local.join("moved.txt"), "v2\n").unwrap();
        git(&local, &["add", "moved.txt"]);
        git(&local, &["commit", "-q", "-m", "v2"]);
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let args = base_args(
            vec![
                format!("feat/good@{}", &good_tip[..8]),
                format!("feat/moved@{}", &stale_pin[..8]),
            ],
            "test -f good.txt",
        );
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(3));

        // The valid branch still landed and pushed so local main is not left stranded ahead.
        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        let local_main = git(&local, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(origin_main, local_main);
        assert_eq!(origin_main, good_tip);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_rejects_malformed_pin_target_self_and_never_auto_picks_unpinned_resolve() {
        use gitgo_merge::resolve::{self, FinishOptions, Prepared};

        let (root, _origin, local) = setup_with_origin("guardrails");
        // Malformed trailing `@` pin.
        let repo = Repo::open(&local).unwrap();
        let err = run(
            &repo,
            &Policy::default(),
            &base_args(vec!["feat/a@".into()], "true"),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("bad branch@sha pin"), "{err}");

        // Shipping target branch into itself.
        let err = run(
            &repo,
            &Policy::default(),
            &base_args(vec!["main".into()], "true"),
            true,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot ship target branch"),
            "{err}"
        );

        // Conflicting branch with a fresh `resolve/<tip8>/feat/c`: `ship --only feat/c@<tip>`
        // must NOT silently substitute the unpinned `resolve/...` branch.
        std::fs::write(local.join("README.md"), "main line\n").unwrap();
        git(&local, &["add", "README.md"]);
        git(&local, &["commit", "-q", "-m", "main edit"]);
        git(&local, &["push", "-q", "origin", "main"]);
        git(&local, &["checkout", "-q", "-b", "feat/c", "HEAD~1"]);
        std::fs::write(local.join("README.md"), "branch line\n").unwrap();
        git(&local, &["add", "README.md"]);
        git(&local, &["commit", "-q", "-m", "branch edit"]);
        let tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);

        let Prepared::Job { job } =
            resolve::prepare(&repo, &Policy::default(), "feat/c", "tester", false).unwrap()
        else {
            panic!("expected conflict job");
        };
        std::fs::write(job.work_dir().join("README.md"), "main line\nbranch line\n").unwrap();
        resolve::finish(
            &repo,
            &Policy::default(),
            "feat/c",
            &FinishOptions::default(),
        )
        .unwrap();

        let code = run(
            &repo,
            &Policy::default(),
            &base_args(vec![format!("feat/c@{}", &tip[..8])], "true"),
            true,
        )
        .unwrap();
        // `feat/c` is held for conflict (exit 1), NOT unpinned-substituted (exit 4) or landed (exit 0).
        assert_eq!(code, ExitCode::from(1));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_pr_pushes_ship_branch_directly_and_keeps_target_and_local_branches_clean() {
        let (root, origin, local) = setup_with_origin("pr-direct");
        let base_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();

        git(&local, &["checkout", "-q", "-b", "feat/pr-land"]);
        std::fs::write(local.join("pr.txt"), "protected landing\n").unwrap();
        git(&local, &["add", "pr.txt"]);
        git(&local, &["commit", "-q", "-m", "add pr feature"]);
        let tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(
            vec![format!("feat/pr-land@{}", &tip[..8])],
            "test -f pr.txt",
        );
        args.pr = true;
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);

        // Protected `origin/main` was NOT moved directly.
        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(origin_main, base_main);

        // Local `main` was cleanly rolled back to `base_main`.
        let local_main = git(&local, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(local_main, base_main);

        // The verified train result was pushed to `refs/heads/gitgo/ship-<short>`
        // without leaving a stray local `gitgo/ship-*` branch behind.
        let ship_ref = format!("refs/heads/gitgo/ship-{}", &tip[..8]);
        let pushed_tip = git(&origin, &["rev-parse", &ship_ref]).trim().to_owned();
        assert_eq!(pushed_tip, tip);
        let stray_local = git(&local, &["branch", "--list", "gitgo/ship-*"]);
        assert!(
            stray_local.trim().is_empty(),
            "unexpected local ship branch: {stray_local}"
        );

        // `--pr` must not delete the local branch before the PR is merged.
        let branches = git(&local, &["branch", "--list", "feat/pr-land"]);
        assert!(
            branches.contains("feat/pr-land"),
            "expected feat/pr-land preserved: {branches}"
        );

        // Combining `--pr` and `--cleanup` is rejected.
        args.cleanup = true;
        let err = run(&repo, &Policy::default(), &args, true).unwrap_err();
        assert!(err.to_string().contains("--cleanup"), "{err}");

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn build_pr_body_renders_understated_footer_and_respects_opt_out() {
        let one = super::build_pr_body("main", &["feat/auth"], true);
        assert_eq!(
            one,
            "Verified merge train batch into `main` via `gitgo merge ship --pr`.\n\n\
             ### Landed branches\n\
             - `feat/auth`\n\
             \n---\n\
             Checked by [GitGo](https://gitgo.dev) — 1 branch verified\n"
        );

        let two = super::build_pr_body("main", &["feat/auth", "feat/billing"], true);
        assert!(
            two.ends_with("\n---\nChecked by [GitGo](https://gitgo.dev) — 2 branches verified\n"),
            "{two}"
        );

        let no_badge = super::build_pr_body("main", &["feat/auth"], false);
        assert!(
            !no_badge.contains("Checked by [GitGo]"),
            "expected badge omitted when opted out: {no_badge}"
        );
        assert_eq!(
            no_badge,
            "Verified merge train batch into `main` via `gitgo merge ship --pr`.\n\n\
             ### Landed branches\n\
             - `feat/auth`\n"
        );

        // Backticks in branch or target names must be fenced so they cannot break out
        // of inline code spans and inject raw Markdown.
        let backticks = super::build_pr_body("main", &["feat/`injected`", "fix/a``b"], false);
        assert!(
            backticks.contains("- `` feat/`injected` ``\n"),
            "trailing backtick must be fenced and space-padded: {backticks}"
        );
        assert!(
            backticks.contains("- ```fix/a``b```\n"),
            "double backtick must be fenced with triple backticks: {backticks}"
        );

        // `build_gh_pr_command` must pin git safety overrides via GIT_CONFIG_COUNT.
        let cmd = super::build_gh_pr_command(
            Path::new("/usr/bin/gh"),
            Path::new("/tmp"),
            Some("org/repo"),
            "main",
            "gitgo/ship-12345678",
            "title",
            "body",
        );
        let envs: std::collections::BTreeMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs.get("GIT_CONFIG_COUNT").and_then(Option::as_deref),
            Some("4")
        );
        let pairs: Vec<(&str, &str)> = (0..4)
            .map(|i| {
                (
                    envs.get(&format!("GIT_CONFIG_KEY_{i}"))
                        .and_then(Option::as_deref)
                        .unwrap_or(""),
                    envs.get(&format!("GIT_CONFIG_VALUE_{i}"))
                        .and_then(Option::as_deref)
                        .unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("core.hooksPath", "/dev/null"),
                ("core.fsmonitor", "false"),
                ("protocol.allow", "never"),
                ("core.sshCommand", "false"),
            ]
        );
    }

    fn feature(local: &Path, branch: &str, file: &str) -> String {
        git(local, &["checkout", "-q", "-b", branch, "main"]);
        std::fs::write(local.join(file), "feature\n").unwrap();
        git(local, &["add", file]);
        git(local, &["commit", "-q", "-m", file]);
        let tip = git(local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(local, &["checkout", "-q", "main"]);
        tip
    }

    // The sync ran `git fetch --prune <remote>` with the repository's own
    // refspecs: it pruned remote-tracking refs nobody asked about, and a
    // refspec onto `refs/heads/` force-reset a local branch.
    #[test]
    fn ship_fetches_only_the_target_and_leaves_other_refs_alone() {
        let (root, _origin, local) = setup_with_origin("fetch-target");
        git(&local, &["checkout", "-q", "-b", "side"]);
        std::fs::write(local.join("s.txt"), "remote\n").unwrap();
        git(&local, &["add", "s.txt"]);
        git(&local, &["commit", "-q", "-m", "remote side"]);
        git(&local, &["push", "-q", "origin", "side"]);
        git(&local, &["reset", "-q", "--hard", "main"]);
        std::fs::write(local.join("s.txt"), "local\n").unwrap();
        git(&local, &["add", "s.txt"]);
        git(&local, &["commit", "-q", "-m", "local side"]);
        let local_side = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);
        git(
            &local,
            &[
                "config",
                "--add",
                "remote.origin.fetch",
                "+refs/heads/side:refs/heads/side",
            ],
        );
        // The remote-tracking ref of a branch the remote no longer has.
        git(&local, &["update-ref", "refs/remotes/origin/gone", "HEAD"]);
        let tip = feature(&local, "feat/f", "f.txt");

        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/f@{}", &tip[..8])], "test -f f.txt");
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            git(&local, &["rev-parse", "refs/heads/side"]).trim(),
            local_side
        );
        git(
            &local,
            &["rev-parse", "--verify", "-q", "refs/remotes/origin/gone"],
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Every failed push was reported as "moved during the run", exit 3,
    // with git's reason dropped: a protected branch had CI retry forever.
    #[test]
    fn ship_exits_2_when_the_remote_refuses_the_push() {
        let root = scratch("refused");
        let origin = root.join("origin");
        let local = root.join("local");
        std::fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "main"]);
        std::fs::write(origin.join("README.md"), "hello\n").unwrap();
        git(&origin, &["add", "README.md"]);
        git(&origin, &["commit", "-q", "-m", "init"]);
        // A checked-out branch refuses pushes: a refusal, not a race.
        git(&origin, &["config", "receive.denyCurrentBranch", "refuse"]);
        git(
            &root,
            &[
                "clone",
                "-q",
                origin.to_str().unwrap(),
                local.to_str().unwrap(),
            ],
        );
        let base = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        let tip = feature(&local, "feat/r", "r.txt");

        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/r@{}", &tip[..8])], "test -f r.txt");
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(git(&origin, &["rev-parse", "main"]).trim(), base);
        assert_eq!(git(&local, &["rev-parse", "main"]).trim(), base);
        let said = super::git_said(b"To /x\n ! [remote rejected] main -> main (branch is currently checked out)\n\x1b[31merror\x1b[0m: failed\n");
        assert!(!said.chars().any(char::is_control), "{said}");
        assert!(said.contains("[remote rejected] main -> main"), "{said}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    // The target was fast-forwarded with `git merge --ff-only`, which
    // overwrites an ignored local file the remote starts to track.
    #[test]
    fn ship_never_fast_forwards_over_a_local_ignored_file() {
        let (root, origin, local) = setup_with_origin("ff-local-file");
        let other = root.join("other");
        git(
            &root,
            &[
                "clone",
                "-q",
                origin.to_str().unwrap(),
                other.to_str().unwrap(),
            ],
        );
        std::fs::write(other.join(".env"), "SHARED=1\n").unwrap();
        git(&other, &["add", ".env"]);
        git(&other, &["commit", "-q", "-m", "track env"]);
        git(&other, &["push", "-q", "origin", "main"]);
        std::fs::write(local.join(".git/info/exclude"), ".env\n").unwrap();
        std::fs::write(local.join(".env"), "SECRET=mine\n").unwrap();
        let tip = feature(&local, "feat/e", "e.txt");

        let repo = Repo::open(&local).unwrap();
        let args = base_args(vec![format!("feat/e@{}", &tip[..8])], "test -f e.txt");
        let err = run(&repo, &Policy::default(), &args, true).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{err}");
        assert!(err.to_string().contains(".env"), "{err}");
        assert_eq!(
            std::fs::read_to_string(local.join(".env")).unwrap(),
            "SECRET=mine\n"
        );
        // Moved aside, the next run fast-forwards and lands.
        std::fs::remove_file(local.join(".env")).unwrap();
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(local.join(".env")).unwrap(),
            "SHARED=1\n"
        );
        assert_eq!(
            git(&origin, &["rev-parse", "main"]),
            git(&local, &["rev-parse", "main"])
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_direct_push_with_cleanup_deletes_landed_local_branch() {
        let (root, origin, local) = setup_with_origin("direct-cleanup");

        git(&local, &["checkout", "-q", "-b", "feat/direct-clean"]);
        std::fs::write(local.join("clean.txt"), "direct landing\n").unwrap();
        git(&local, &["add", "clean.txt"]);
        git(&local, &["commit", "-q", "-m", "add clean feature"]);
        let tip = git(&local, &["rev-parse", "HEAD"]).trim().to_owned();
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(
            vec![format!("feat/direct-clean@{}", &tip[..8])],
            "test -f clean.txt",
        );
        args.cleanup = true;
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);

        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(origin_main, tip);

        let branches = git(&local, &["branch", "--list", "feat/direct-clean"]);
        assert!(
            branches.trim().is_empty(),
            "expected feat/direct-clean to be deleted: {branches}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parse_gh_repo_spec_skips_ssh_aliases_without_dot() {
        assert_eq!(
            super::parse_gh_repo_spec("git@github.com:org/repo.git").as_deref(),
            Some("org/repo")
        );
        assert_eq!(
            super::parse_gh_repo_spec("https://ghe.company.com/org/repo.git").as_deref(),
            Some("ghe.company.com/org/repo")
        );
        // SSH config host alias without a dot must return None so `gh pr create`
        // does not fail with an invalid hostname.
        assert_eq!(
            super::parse_gh_repo_spec("git@github-work:org/repo.git"),
            None
        );
        assert_eq!(
            super::parse_gh_repo_spec("ssh://git@github-personal/org/repo"),
            None
        );
    }

    #[test]
    fn ship_handles_branch_names_containing_at_and_preserves_config_stale_days() {
        let (root, origin, local) = setup_with_origin("at-branch-and-stale");
        let commit_dated = |date: &str, file: &str, body: &str| {
            std::fs::write(local.join(file), body).unwrap();
            git(&local, &["add", file]);
            let out = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(["commit", "-q", "-m", file])
                .current_dir(&local)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_DATE", date)
                .env("GIT_COMMITTER_DATE", date)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "dated commit {file}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        // Create an old branch containing `@` that is >7 days behind `main`, so
        // if `ShipArgs::stale_days` clobbered `policy.stale_days = None` to `Some(7)`
        // the train would hold it as stale instead of landing it.
        git(&local, &["checkout", "-q", "-b", "user@corp/feat", "main"]);
        commit_dated("2020-01-01T00:00:00Z", "at.txt", "at branch\n");
        git(&local, &["checkout", "-q", "main"]);
        commit_dated("2020-01-02T00:00:00Z", "main_old.txt", "old target\n");

        // Unpinned literal branch name containing `@` works and preserves `stale_days: None`.
        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(vec!["user@corp/feat".into()], "test -f at.txt");
        args.no_fetch = true;
        args.no_push = true;
        let policy = Policy {
            stale_days: None,
            ..Policy::default()
        };
        let code = run(&repo, &policy, &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(local.join("at.txt").is_file());
        assert!(local.join("main_old.txt").is_file());

        // Pinned branch name containing `@` (`branch@part@sha`) also works.
        git(&local, &["push", "-q", "origin", "main"]);
        let tip2 = feature(&local, "team@v2/next", "next.txt");
        let args2 = base_args(
            vec![format!("team@v2/next@{}", &tip2[..8])],
            "test -f next.txt",
        );
        let code2 = run(&repo, &policy, &args2, true).unwrap();
        assert_eq!(code2, ExitCode::SUCCESS);
        let origin_main = git(&origin, &["rev-parse", "refs/heads/main"])
            .trim()
            .to_owned();
        assert_eq!(origin_main, tip2);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_check_falls_back_to_repo_config_and_refuses_when_unconfigured() {
        let (root, _origin, local) = setup_with_origin("config-check-fallback");
        git(&local, &["checkout", "-q", "-b", "feat/cfg"]);
        std::fs::write(local.join("cfg.txt"), "hello\n").unwrap();
        git(&local, &["add", "cfg.txt"]);
        git(&local, &["commit", "-q", "-m", "add cfg.txt"]);
        git(&local, &["checkout", "-q", "main"]);

        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(vec!["feat/cfg".into()], "unused");
        args.check = None;
        args.no_fetch = true;
        args.no_push = true;

        // Without --check and without .gitgo/config.toml check_commands: refused.
        assert!(run(&repo, &Policy::default(), &args, false).is_err());

        // With .gitgo/config.toml merge.check_commands: succeeds using configured
        // commands, a trailing `# comment` included.
        std::fs::create_dir_all(local.join(".gitgo")).unwrap();
        std::fs::write(
            local.join(".gitgo/config.toml"),
            "[merge]\ncheck_commands = [\"test -f cfg.txt # the file landed\", \"true # lint\"]\n",
        )
        .unwrap();
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(local.join("cfg.txt").is_file());

        std::fs::remove_dir_all(&root).unwrap();
    }

    // A server hook's refusal exited 3 on the `--pr` path: CI retried a
    // push that can never land.
    #[cfg(unix)]
    #[test]
    fn ship_exits_2_when_a_server_hook_declines_the_push_direct_or_pr() {
        use std::os::unix::fs::PermissionsExt as _;
        let (root, origin, local) = setup_with_origin("hook-says-no");
        let hooks = root.join("server-hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("pre-receive");
        std::fs::write(&hook, "#!/bin/sh\necho 'no pushes today' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        git(
            &origin,
            &["config", "core.hooksPath", hooks.to_str().unwrap()],
        );
        let base = git(&origin, &["rev-parse", "main"]).trim().to_owned();
        let tip = feature(&local, "feat/h", "h.txt");

        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(vec![format!("feat/h@{}", &tip[..8])], "test -f h.txt");
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(git(&origin, &["rev-parse", "main"]).trim(), base);
        assert_eq!(git(&local, &["rev-parse", "main"]).trim(), base);

        args.pr = true;
        let code = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(
            git(&origin, &["for-each-ref", "refs/heads/gitgo/"]).trim(),
            ""
        );
        assert_eq!(git(&local, &["rev-parse", "main"]).trim(), base);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_a_refusal_counts_as_final() {
        for refused in [
            " ! [remote rejected] main -> main (pre-receive hook declined)",
            " ! [remote rejected] main -> main (protected branch hook declined)",
            "remote: error: GH006: Protected branch update failed for refs/heads/main.",
            "remote: Permission to org/repo.git denied to bot.\nfatal: unable to access 'https://github.com/org/repo.git/': The requested URL returned error: 403",
            "fatal: unable to access 'https://h.example/r.git/': The requested URL returned error: 403",
            "git@h.example: Permission denied (publickey).",
        ] {
            assert!(super::push_refused(refused.as_bytes()), "{refused}");
        }
        for retry in [
            " ! [rejected] main -> main (fetch first)\nerror: failed to push some refs to '/tmp/x403/origin'",
            " ! [rejected] main -> main (non-fast-forward)",
            "error: RPC failed; HTTP 502 curl 22 The requested URL returned error: 502\nsend-pack: unexpected disconnect while reading sideband packet\nfatal: the remote end hung up unexpectedly",
            "fatal: unable to access 'https://h.example/r-403-x.git/': Could not resolve host: h.example",
            "error: failed to push some refs to '/tmp/gitgo-1403/origin.git'",
        ] {
            assert!(!super::push_refused(retry.as_bytes()), "{retry}");
        }
    }

    // Command-scope config from whoever ran gitgo (a CI token helper) was
    // dropped for fetch and push; repository config must still never count.
    #[test]
    fn fetch_and_push_keep_command_scope_credential_and_ssh_config_only() {
        let (root, _origin, local) = setup_with_origin("command-scope");
        let repo = Repo::open(&local).unwrap();
        git(&local, &["config", "credential.helper", "repo-helper"]);
        let env = [
            ("GIT_CONFIG_COUNT", "3"),
            ("GIT_CONFIG_KEY_0", "core.sshCommand"),
            ("GIT_CONFIG_VALUE_0", "/opt/ci/ssh -i key"),
            ("GIT_CONFIG_KEY_1", "credential.https://ci.example.helper"),
            ("GIT_CONFIG_VALUE_1", "!ci-token"),
            ("GIT_CONFIG_KEY_2", "core.editor"),
            ("GIT_CONFIG_VALUE_2", "ci-editor"),
            (
                "GIT_CONFIG_PARAMETERS",
                "'credential.helper'='param-helper'",
            ),
            ("GIT_DIR", "/nowhere"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let pins = super::net_config(&repo, env).unwrap();
        assert_eq!(
            pins.last().map(String::as_str),
            Some("core.sshCommand=/opt/ci/ssh -i key"),
            "{pins:?}"
        );
        for want in [
            "credential.https://ci.example.helper=!ci-token",
            "credential.helper=param-helper",
        ] {
            assert!(pins.iter().any(|p| p == want), "{want}: {pins:?}");
        }
        assert!(
            !pins
                .iter()
                .any(|p| p.contains("repo-helper") || p.contains("ci-editor")),
            "{pins:?}"
        );

        let pins = super::net_config(&repo, std::iter::empty::<(OsString, OsString)>()).unwrap();
        assert!(
            !pins
                .iter()
                .any(|p| p.contains("ci-token") || p.contains("param-helper")),
            "{pins:?}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_pins_gpg_openpgp_handles_deleted_at_branch_and_refuses_newly_pulled_check_commands() {
        assert!(super::SHIP_GIT_PINS.contains(&"gpg.openpgp.program=false"));

        let (root, origin, local) = setup_with_origin("deleted-at-and-post-ff");
        let repo = Repo::open(&local).unwrap();

        // Deleted branch containing `@` (`user@corp/gone`) must be left out with
        // "no such branch" (exit 3), not rejected as an invalid `@<sha>` pin.
        let mut gone_args = base_args(vec!["user@corp/gone".into()], "true");
        gone_args.no_fetch = true;
        gone_args.no_push = true;
        let code = run(&repo, &Policy::default(), &gone_args, true).unwrap();
        assert_eq!(code, ExitCode::from(3));

        // Remote advances `main` with a `.gitgo/config.toml` defining `merge.check_commands`.
        // `ship` without explicit `--check` must REFUSE to auto-execute newly pulled commands!
        let peer = root.join("peer");
        let marker = root.join("pulled-cmd-ran.txt");
        git(
            &root,
            &[
                "clone",
                "-q",
                origin.to_str().unwrap(),
                peer.to_str().unwrap(),
            ],
        );
        std::fs::create_dir_all(peer.join(".gitgo")).unwrap();
        std::fs::write(
            peer.join(".gitgo/config.toml"),
            format!(
                "[merge]\ncheck_commands = [\"touch '{}' && test -f shipped.txt\"]\n",
                marker.display()
            ),
        )
        .unwrap();
        git(&peer, &["add", ".gitgo/config.toml"]);
        git(&peer, &["commit", "-q", "-m", "add check_commands on main"]);
        git(&peer, &["push", "-q", "origin", "main"]);

        let tip = feature(&local, "feat/post-ff", "shipped.txt");
        let mut args = base_args(vec![format!("feat/post-ff@{}", &tip[..8])], "unused");
        args.check = None;
        let report = super::run_ship(&repo, &Policy::default(), &args).unwrap();
        assert_eq!(report.exit_code, 2);
        assert!(!report.pushed);
        assert!(
            report.fast_forwarded_to.is_some(),
            "structured report must preserve fast_forwarded_to: {report:?}"
        );
        let note = report.note.as_deref().unwrap_or("");
        assert!(
            note.contains("merge.check_commands") && note.contains("--check"),
            "expected actionable refusal note for newly pulled check_commands, got: {note}"
        );
        let json_val = serde_json::to_value(&report).unwrap();
        assert_eq!(json_val["exit_code"], 2);
        assert_eq!(json_val["pushed"], false);
        assert_eq!(
            json_val["fast_forwarded_to"].as_str(),
            report.fast_forwarded_to.as_deref()
        );
        assert!(
            json_val["note"]
                .as_str()
                .is_some_and(|n| n.contains("merge.check_commands"))
        );
        assert!(
            !marker.exists(),
            "newly pulled remote check_commands must NEVER execute automatically"
        );

        // Passing an explicit `--check` still succeeds even when remote modified config.toml.
        args.check = Some("test -f shipped.txt".into());
        let code2 = run(&repo, &Policy::default(), &args, true).unwrap();
        assert_eq!(code2, ExitCode::SUCCESS);
        assert!(local.join("shipped.txt").is_file());
        assert!(!marker.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn ship_appends_co_author_by_default_and_honors_no_co_author_flag() {
        let (root, _origin, local) = setup_with_origin("ship-coauthor");

        // Diverge `feat/with-coauthor` from `main` so `ship` creates a merge commit.
        let tip1 = feature(&local, "feat/with-coauthor", "f1.txt");
        std::fs::write(local.join("m1.txt"), "m1\n").unwrap();
        git(&local, &["add", "m1.txt"]);
        git(&local, &["commit", "-q", "-m", "main 1"]);

        let repo = Repo::open(&local).unwrap();
        let mut args1 = base_args(
            vec![format!("feat/with-coauthor@{}", &tip1[..8])],
            "test -f f1.txt",
        );
        args1.no_fetch = true;
        args1.no_push = true;
        assert_eq!(
            run(&repo, &Policy::default(), &args1, true).unwrap(),
            ExitCode::SUCCESS
        );
        let msg1 = git(&local, &["log", "-1", "--format=%B", "main"]);
        assert!(
            msg1.contains(gitgo_core::attribution::DEFAULT_CO_AUTHOR_TRAILER),
            "expected default co-author trailer in ship merge commit:\n{msg1}"
        );

        // With `--no-co-author`, the merge commit omits the trailer.
        let tip2 = feature(&local, "feat/without-coauthor", "f2.txt");
        std::fs::write(local.join("m2.txt"), "m2\n").unwrap();
        git(&local, &["add", "m2.txt"]);
        git(&local, &["commit", "-q", "-m", "main 2"]);

        let mut args2 = base_args(
            vec![format!("feat/without-coauthor@{}", &tip2[..8])],
            "test -f f2.txt",
        );
        args2.no_fetch = true;
        args2.no_push = true;
        args2.no_co_author = true;
        assert_eq!(
            run(&repo, &Policy::default(), &args2, true).unwrap(),
            ExitCode::SUCCESS
        );
        let msg2 = git(&local, &["log", "-1", "--format=%B", "main"]);
        assert!(
            !msg2.contains("Co-authored-by:"),
            "expected --no-co-author to omit trailer:\n{msg2}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn parse_net_config_preserves_unknown_scope_osxkeychain_and_rejects_repo_files_m7() {
        let repo_dir = Path::new("/tmp/ship-m7-repo");
        let stdout = concat!(
            "unknown\0file:/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig\0credential.helper\nosxkeychain\0",
            "unknown\0file:/tmp/ship-m7-repo/.git/config\0credential.helper\n!evil-repo-helper\0",
            "local\0file:.git/config\0credential.helper\n!local-helper\0",
            "global\0file:/var/lib/dev-home/.gitconfig\0credential.https://github.com.helper\n!gh-helper\0",
            "system\0file:/etc/gitconfig\0core.sshCommand\n/usr/bin/ssh -F /etc/ssh\0",
        );
        let pins = super::parse_net_config(stdout.as_bytes(), repo_dir);
        assert!(
            pins.iter().any(|p| p == "credential.helper=osxkeychain"),
            "macOS Xcode unknown-scope osxkeychain must be preserved: {pins:?}"
        );
        assert!(
            pins.iter()
                .any(|p| p == "credential.https://github.com.helper=!gh-helper"),
            "{pins:?}"
        );
        assert_eq!(
            pins.last().map(String::as_str),
            Some("core.sshCommand=/usr/bin/ssh -F /etc/ssh"),
            "{pins:?}"
        );
        assert!(
            !pins
                .iter()
                .any(|p| p.contains("evil-repo-helper") || p.contains("local-helper")),
            "repo-local and in-repo unknown-scope helpers must be rejected: {pins:?}"
        );
    }

    #[test]
    fn ship_refuses_dirty_linked_worktree_unless_allow_dirty_branches() {
        let (root, _origin, local) = setup_with_origin("ship-dirty-wt");
        let wt = root.join("wt-feat");
        let wt_str = wt.to_string_lossy().into_owned();
        git(
            &local,
            &["worktree", "add", "-q", "-b", "feat/dirty", &wt_str, "main"],
        );
        std::fs::write(wt.join("committed.txt"), "ok\n").unwrap();
        git(&wt, &["add", "committed.txt"]);
        git(&wt, &["commit", "-q", "-m", "add committed"]);
        let tip = git(&wt, &["rev-parse", "HEAD"]);
        // Leave uncommitted file in the linked worktree.
        std::fs::write(wt.join("wip.txt"), "uncommitted\n").unwrap();

        let repo = Repo::open(&local).unwrap();
        let mut args = base_args(
            vec![format!("feat/dirty@{}", &tip[..8])],
            "test -f committed.txt",
        );
        args.no_fetch = true;
        args.no_push = true;

        // Default `ship` refuses dirty linked-worktree branches cleanly before checks run.
        let report = super::run_ship(&repo, &Policy::default(), &args).unwrap();
        assert_eq!(report.exit_code, 1, "{report:#?}");
        assert!(
            report.train.is_none(),
            "must refuse before running train checks"
        );
        assert!(
            report
                .left_out
                .iter()
                .any(|lo| lo.branch == "feat/dirty" && lo.reason.contains("uncommitted")),
            "{report:#?}"
        );

        // With `--allow-dirty-branches`, ship proceeds and warns on the merged branch.
        args.allow_dirty_branches = true;
        let report_allow = super::run_ship(&repo, &Policy::default(), &args).unwrap();
        assert_eq!(report_allow.exit_code, 0, "{report_allow:#?}");
        let train_report = report_allow.train.as_ref().expect("train ran");
        let br = train_report
            .branches
            .iter()
            .find(|b| b.branch == "feat/dirty")
            .expect("feat/dirty result");
        assert!(
            br.problems
                .iter()
                .any(|p| p.code == "dirty_source_worktree"),
            "{br:#?}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }
}
