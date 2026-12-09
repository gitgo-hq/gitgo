//! MCP Resources (`resources/list`, `resources/read`) and Prompts
//! (`prompts/list`, `prompts/get`) giving coding agents structured playbooks
//! and live local/account snapshots without leaving their IDE or terminal.

use serde_json::{Map, Value, json};

use crate::account_tools::{call_account_auth, call_account_overview};
use crate::cloud::CloudClient;
use crate::local::run_doctor_json;
use crate::{INVALID_PARAMS, Runner, show_all, shown};

const WORKFLOW_GUIDE: &str = "\
# GitGo MCP Workflows

Use GitGo directly from your coding agent — zero dashboard clicks needed.

## 1. Pre-flight Intelligence & Changeset Gate (Git, Colocated `jj`, or Custom VCS)
1. `gitgo_repo_intelligence` — fetch server-side area ownership, churn hotspots, co-change partners, sensitive surfaces, recent checkpoints, and active blocking patterns before editing (no clone or full-tree grep needed).
2. `gitgo_branch_map` — check local branch conflicts, overlapping edits, and dirty worktrees (works seamlessly in Git repos and colocated Jujutsu `jj` repos).
3. `gitgo_changeset_gate` (Cloud) or `gitgo_check` (local, or offline `changeset_file` via `gitgo check --changeset`) — run deterministic security, secret, conflict-marker, overwritten-edit (drop), and OpenAPI/GraphQL contract checks before committing or pushing (`vcs_kind: \"git\" | \"jj\" | \"scion\" | \"perforce\" | \"custom\"`).
4. `gitgo_bump` (or `gitgo_scan`) — detect breaking vendor SDK/API upgrades.
5. If connected to a GitGo Cloud account: `gitgo_prs` (`action: \"gate\"` or `action: \"evaluate\"`) to verify cloud merge gates.

## 2. Safe Local Merging & Shipping
1. `gitgo_snapshot` — save uncommitted work to `refs/gitgo/snapshots/*` before risky edits.
2. `gitgo_merge_resolve` (`action: \"start\"` → edit → `action: \"finish\"`) — resolve any conflicting branches cleanly.
3. `gitgo_merge_train` (`dry_run: true`, then `dry_run: false`; pass `hydrate_partial: true` only when intentionally hydrating missing blobs in a partial/blobless clone) — verify batch merges with silent-drop protection.
4. `gitgo_merge_ship` (`only: [\"branch@sha\"]`, `check: \"<test cmd>\"`, `no_push: false` when ready) — pin-verified merge and fast-forward push.

## 3. Full Programmatic GitGo Cloud Account Control
- `gitgo_account_auth` & `gitgo_account_overview` — org health, repos needing attention, AI credits, runners.
- `gitgo_inbox` — list and acknowledge breaking/risky change events.
- `gitgo_alerts` (`action: \"list_vendor_alerts\"`) — breaking changes GitGo found in the vendor APIs and packages your repositories use, and which repository each one affects.
- `gitgo_trackers` — inspect 24/7 upstream API/SDK trackers (135+ curated repos plus custom trackers), sync cross-repo dependency links, trigger or list hosted vendor-upgrade PRs, and submit breaking/not_breaking feedback.
- `gitgo_repos` — connect/disconnect repos, read insights, trigger scans, manage schedules.
- `gitgo_repo_intelligence` & `gitgo_changeset_gate` — derived repository intelligence and VCS-agnostic pre-flight changeset gates.
- `gitgo_findings` — triage security/breaking findings and launch fix PRs (`action: \"fix\"`).
- `gitgo_prs` — list, inspect, dry-run evaluate, execute gated merges, revert merged PRs, check windows & audit log.
- `gitgo_commits`, `gitgo_runs`, `gitgo_chat`, `gitgo_codebase_audit`, `gitgo_teams_and_requests`, `gitgo_alerts`.
";

pub(crate) fn resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": "gitgo://workflows",
                "name": "GitGo MCP Workflows",
                "description": "Playbook for checking, reviewing, merging, shipping, and operating a GitGo account via MCP.",
                "mimeType": "text/markdown"
            },
            {
                "uri": "gitgo://doctor",
                "name": "Local GitGo Diagnostics",
                "description": "Live `gitgo doctor` snapshot: git version, dirty overlaps, saved snapshots, and agent MCP registrations.",
                "mimeType": "application/json"
            },
            {
                "uri": "gitgo://account/status",
                "name": "GitGo Account Connection",
                "description": "Live connection status, API origin, organisation ID, plan tier, and assistant allowance summary.",
                "mimeType": "application/json"
            },
            {
                "uri": "gitgo://account/overview",
                "name": "GitGo Account Overview",
                "description": "Live 7-day GitGo Home dashboard snapshot: repositories needing attention, events, entitlements, and credits.",
                "mimeType": "application/json"
            }
        ]
    })
}

pub(crate) fn resources_read(
    params: &Value,
    runner: &dyn Runner,
    cloud: &dyn CloudClient,
) -> Result<Value, (i64, String)> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| (INVALID_PARAMS, "missing resource uri".to_owned()))?;
    match uri {
        "gitgo://workflows" => Ok(json!({
            "contents": [{
                "uri": uri,
                "mimeType": "text/markdown",
                "text": WORKFLOW_GUIDE,
            }]
        })),
        "gitgo://doctor" => {
            let res = run_doctor_json(runner);
            let text = res.get("structuredContent").map_or_else(
                || {
                    res["content"][0]["text"]
                        .as_str()
                        .unwrap_or("{}")
                        .to_owned()
                },
                |v| serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".to_owned()),
            );
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": shown(&text, false),
                }]
            }))
        }
        "gitgo://account/status" => {
            let empty = Map::new();
            let mut val = call_account_auth(&empty, cloud)
                .unwrap_or_else(|err| json!({"connected": false, "error": err}));
            show_all(&mut val);
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned());
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text,
                }]
            }))
        }
        "gitgo://account/overview" => {
            let empty = Map::new();
            let mut val =
                call_account_overview(&empty, cloud).unwrap_or_else(|err| json!({"error": err}));
            show_all(&mut val);
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned());
            Ok(json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text,
                }]
            }))
        }
        other => Err((INVALID_PARAMS, format!("unknown resource uri: {other}"))),
    }
}

pub(crate) fn prompts_list() -> Value {
    json!({
        "prompts": [
            {
                "name": "check_and_review",
                "title": "Check & review current branch",
                "description": "Run deterministic security, conflict, overlap, and vendor-API checks on the current branch before committing or opening a PR.",
                "arguments": [
                    {"name": "base", "description": "Base branch to diff against (default: main).", "required": false}
                ]
            },
            {
                "name": "safe_merge_ship",
                "title": "Safely merge and ship branches",
                "description": "Snapshot uncommitted work, map conflicts, resolve any conflicts, dry-run the merge train, and run pin-verified shipping.",
                "arguments": [
                    {"name": "target", "description": "Target branch (default: main).", "required": false},
                    {"name": "check", "description": "Verification test command (e.g. `cargo test` or `pnpm test`).", "required": false}
                ]
            },
            {
                "name": "review_and_merge_pr",
                "title": "Review and merge a cloud PR",
                "description": "Inspect a PR in your GitGo account, evaluate every merge gate, verify findings and maintenance window, and merge when green.",
                "arguments": [
                    {"name": "pr_id", "description": "GitGo PR ID (optional; lists open PRs if omitted).", "required": false}
                ]
            },
            {
                "name": "triage_account",
                "title": "Triage GitGo account without the dashboard",
                "description": "Pull account overview, open inbox alerts, critical/high findings, and failing agent runs, then propose or execute fixes.",
                "arguments": []
            },
            {
                "name": "upgrade_vendor_sdk",
                "title": "Safely upgrade a vendor SDK or API version",
                "description": "Diff old/new API specs, locate every impacted call site, fix breaking usages, and verify until gate is pass.",
                "arguments": [
                    {"name": "from", "description": "Path to older API spec.", "required": true},
                    {"name": "to", "description": "Path to target API spec.", "required": true}
                ]
            },
            {
                "name": "preflight_agent_changeset",
                "title": "Pre-flight an agent changeset with derived intelligence",
                "description": "Fetch server-side codebase intelligence before editing, check local overlaps, run the VCS-agnostic changeset gate (Git, jj, or custom), and verify with the merge train.",
                "arguments": [
                    {"name": "repo_id", "description": "Connected GitGo repository ID (optional; resolve via `gitgo_repos` `detect_local` if omitted).", "required": false},
                    {"name": "paths", "description": "Comma-separated repository paths you plan to edit (optional).", "required": false},
                    {"name": "vcs_kind", "description": "VCS kind: git, jj, scion, perforce, or custom (default: git).", "required": false}
                ]
            }
        ]
    })
}

pub(crate) fn prompts_get(params: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| (INVALID_PARAMS, "missing prompt name".to_owned()))?;
    let args = params.get("arguments").and_then(Value::as_object);
    let arg = |k: &str| args.and_then(|m| m.get(k)).and_then(Value::as_str);

    let (description, text) = match name {
        "check_and_review" => {
            let base = arg("base").unwrap_or("main");
            (
                "Pre-commit and branch review checklist",
                format!(
                    "Review this branch safely with GitGo MCP tools:\n\
                     1. Call `gitgo_branch_map` (target: `{base}`) to detect conflicts or dirty-worktree overlaps.\n\
                     2. Call `gitgo_check` on working-tree changes AND `gitgo_check` with `base: \"{base}\"` on committed changes.\n\
                     3. Call `gitgo_bump` with `base: \"{base}\"` to catch vendor SDK or API version bumps.\n\
                     4. Report any blocking findings with exact file:line citations and fix them until every gate returns `pass`."
                ),
            )
        }
        "safe_merge_ship" => {
            let target = arg("target").unwrap_or("main");
            let check = arg("check").unwrap_or("<test command>");
            (
                "Safe snapshot, conflict resolution, merge train, and ship workflow",
                format!(
                    "Ship branches cleanly into `{target}` using GitGo MCP tools:\n\
                     1. Call `gitgo_snapshot` first so all uncommitted work is safely preserved.\n\
                     2. Call `gitgo_branch_map` (target: `{target}`) and `gitgo_check`.\n\
                     3. For any conflicting branch, use `gitgo_merge_resolve` (`start` → edit → `finish`).\n\
                     4. Run `gitgo_merge_train` with `target: \"{target}\"` and `dry_run: true` to inspect the merge plan.\n\
                     5. Run `gitgo_merge_ship` with pinned `only: [\"BRANCH@SHA\"]`, `check: \"{check}\"`, and `no_push: true` first; confirm before setting `no_push: false`."
                ),
            )
        }
        "review_and_merge_pr" => {
            let pr_step = match arg("pr_id") {
                Some(id) => format!("1. Call `gitgo_prs` with `action: \"get\"` and `pr_id: \"{id}\"`.\n2. Call `gitgo_prs` with `action: \"evaluate\"` and `pr_id: \"{id}\"` to inspect every gate."),
                None => "1. Call `gitgo_prs` with `action: \"list\"` to find open pull requests.\n2. For each candidate PR, call `gitgo_prs` (`action: \"get\"` and `action: \"evaluate\"`).".to_owned(),
            };
            (
                "Review and merge a pull request through GitGo Cloud",
                format!(
                    "Review and safely merge via your GitGo account without opening the dashboard:\n\
                     {pr_step}\n\
                     3. Check related open findings via `gitgo_findings` (`status: \"open\"`).\n\
                     4. Once all gates pass and the user approves, call `gitgo_prs` with `action: \"merge\"`."
                ),
            )
        }
        "triage_account" => (
            "Full GitGo account triage without the dashboard",
            "Triage my GitGo account programmatically:\n\
             1. Call `gitgo_account_overview` (`section: \"all\"`) for repos needing attention and allowance status.\n\
             2. Call `gitgo_inbox` (`action: \"list\"`, `open: true`) and `gitgo_trackers` (`action: \"overview\"` and `action: \"list_upgrade_prs\"`) for unacknowledged breaking/risky changes and pending vendor-upgrade PRs.\n\
             3. Call `gitgo_findings` (`action: \"list\"`, `status: \"open\"`) and `gitgo_prs` (`action: \"list\"`).\n\
             4. Summarize priorities clearly and offer to trigger `gitgo_findings` (`action: \"fix\"`), evaluate/merge PRs, or acknowledge handled inbox events."
                .to_owned(),
        ),
        "upgrade_vendor_sdk" => {
            let from = arg("from").ok_or_else(|| (INVALID_PARAMS, "`from` argument is required".to_owned()))?;
            let to = arg("to").ok_or_else(|| (INVALID_PARAMS, "`to` argument is required".to_owned()))?;
            (
                "Upgrade vendor SDK / API version safely",
                format!(
                    "Upgrade the codebase from `{from}` to `{to}` using GitGo:\n\
                     1. Call `gitgo_diff` (`old: \"{from}\"`, `new: \"{to}\"`) to see all breaking and risky spec changes.\n\
                     2. Call `gitgo_scan` (`from: \"{from}\"`, `to: \"{to}\"`) to locate every affected call site.\n\
                     3. Fix each finding, re-run `gitgo_scan` until `gate: \"pass\"`, then finish with `gitgo_check`."
                ),
            )
        }
        "preflight_agent_changeset" => preflight_agent_changeset_prompt(
            arg("repo_id"),
            arg("paths"),
            arg("vcs_kind"),
        ),
        other => return Err((INVALID_PARAMS, format!("unknown prompt: {other}"))),
    };

    Ok(json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    }))
}

fn preflight_agent_changeset_prompt(
    repo_id: Option<&str>,
    paths: Option<&str>,
    vcs_kind: Option<&str>,
) -> (&'static str, String) {
    let vcs_kind = vcs_kind.unwrap_or("git");
    let intel_step = match (repo_id, paths) {
        (Some(rid), Some(paths)) => format!(
            "1. Call `gitgo_repo_intelligence` with `repo_id: \"{rid}\"` and `paths` parsed from `{paths}` to inspect area ownership, churn hotspots, co-change partners, sensitive surfaces, and active blocking patterns before editing."
        ),
        (Some(rid), None) => format!(
            "1. Call `gitgo_repo_intelligence` with `repo_id: \"{rid}\"` (pass `paths` once you pick target files) to inspect area ownership, churn hotspots, co-change partners, sensitive surfaces, and active blocking patterns before editing."
        ),
        (None, Some(paths)) => format!(
            "1. Resolve the connected `repo_id` via `gitgo_repos` (`action: \"detect_local\"`), then call `gitgo_repo_intelligence` with `paths` parsed from `{paths}` to inspect area ownership, churn hotspots, co-change partners, sensitive surfaces, and active blocking patterns before editing."
        ),
        (None, None) => "1. Resolve the connected `repo_id` via `gitgo_repos` (`action: \"detect_local\"`), then call `gitgo_repo_intelligence` (with planned `paths`) to inspect area ownership, churn hotspots, co-change partners, sensitive surfaces, and active blocking patterns before editing.".to_owned(),
    };
    (
        "Pre-flight an agent changeset using derived intelligence and deterministic gates",
        format!(
            "Run a safe pre-flight workflow before landing this `{vcs_kind}` changeset:\n\
             {intel_step}\n\
             2. Call `gitgo_branch_map` to detect conflicting branches and dirty-worktree overlaps (and call `gitgo_snapshot` before risky edits).\n\
             3. Before committing or pushing, run `gitgo_changeset_gate` (Cloud, `vcs_kind: \"{vcs_kind}\"`, `dry_run: true`) or offline `gitgo_check` (pass `changeset_file` for VCS-agnostic JSON payloads) to verify zero secrets, security defects, overwritten edits, breaking API diffs, or missed co-change partners.\n\
             4. Verify landing with `gitgo_merge_train` (`dry_run: true` first; set `hydrate_partial: true` only when intentionally hydrating a partial/blobless clone) until every gate returns `pass`."
        ),
    )
}
