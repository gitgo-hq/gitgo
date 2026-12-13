//! Programmatic GitGo Cloud Account MCP tools covering every dashboard area
//! (Home, Inbox, Repositories, Schedules, Security Findings, PR Checking / Reviewing /
//! Gating / Merging / Reverting, Commits, Agent Runs, Assistant Chat, Codebase Audits,
//! Teams / Areas / Requests, Alerts / Vendors, and Account Status) so coding agents
//! never have to open the web dashboard.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::{Map, Value, json};

use crate::cloud::{
    BatchRequest, CloudClient, CloudReply, build_query, encode_segment, parse_chat_sse,
};
use crate::{Args, bool_arg, check_keys, json_tool_result, required_arg, string_arg, tool_error};

/// Bounded concurrency for multi-repo `gitgo_repos` `connect` batches.
const CONNECT_BATCH_CONCURRENCY: usize = 6;

fn cloud_read_only() -> Value {
    json!({"readOnlyHint": true, "openWorldHint": true})
}

fn cloud_read_write(destructive: bool) -> Value {
    json!({
        "readOnlyHint": false,
        "destructiveHint": destructive,
        "idempotentHint": false,
        "openWorldHint": true
    })
}

pub(crate) fn tool_definitions() -> Vec<Value> {
    vec![
        account_auth_tool(),
        account_overview_tool(),
        inbox_tool(),
        repos_tool(),
        findings_tool(),
        crate::prs_schema::prs_tool(),
        commits_tool(),
        runs_tool(),
        chat_tool(),
        codebase_audit_tool(),
        repo_intelligence_tool(),
        changeset_gate_tool(),
        trackers_tool(),
        teams_and_requests_tool(),
        alerts_tool(),
    ]
}

pub(crate) fn is_account_tool(name: &str) -> bool {
    matches!(
        name,
        "gitgo_account_auth"
            | "gitgo_account_overview"
            | "gitgo_inbox"
            | "gitgo_repos"
            | "gitgo_findings"
            | "gitgo_prs"
            | "gitgo_commits"
            | "gitgo_runs"
            | "gitgo_chat"
            | "gitgo_codebase_audit"
            | "gitgo_repo_intelligence"
            | "gitgo_changeset_gate"
            | "gitgo_trackers"
            | "gitgo_teams_and_requests"
            | "gitgo_alerts"
    )
}

pub(crate) fn call_account_tool(name: &str, args: &Args, cloud: &dyn CloudClient) -> Value {
    let outcome = match name {
        "gitgo_account_auth" => call_account_auth(args, cloud),
        "gitgo_account_overview" => call_account_overview(args, cloud),
        "gitgo_inbox" => call_inbox(args, cloud),
        "gitgo_repos" => call_repos(args, cloud),
        "gitgo_findings" => call_findings(args, cloud),
        "gitgo_prs" => call_prs(args, cloud),
        "gitgo_commits" => call_commits(args, cloud),
        "gitgo_runs" => call_runs(args, cloud),
        "gitgo_chat" => call_chat(args, cloud),
        "gitgo_codebase_audit" => call_codebase_audit(args, cloud),
        "gitgo_repo_intelligence" => call_repo_intelligence(args, cloud),
        "gitgo_changeset_gate" => call_changeset_gate(args, cloud),
        "gitgo_trackers" => call_trackers(args, cloud),
        "gitgo_teams_and_requests" => call_teams_and_requests(args, cloud),
        "gitgo_alerts" => call_alerts(args, cloud),
        _ => Err(format!("unknown account tool: {name}")),
    };
    match outcome {
        Ok(value) => json_tool_result(value),
        Err(msg) if msg.starts_with("unknown action") => {
            tool_error(&format!("{name}: {msg}{}", valid_actions(name)))
        }
        Err(msg) => tool_error(&format!("{name}: {msg}")),
    }
}

/// `; use one of: a, b, c`: the actions a tool's schema lists, so an agent
/// can correct its call.
fn valid_actions(name: &str) -> String {
    let actions: Vec<String> = tool_definitions()
        .iter()
        .find(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|tool| tool.pointer("/inputSchema/properties/action/enum"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|action| format!("`{action}`"))
        .collect();
    if actions.is_empty() {
        String::new()
    } else {
        format!("; use one of: {}", actions.join(", "))
    }
}

// ---- Tool Schemas -----------------------------------------------------------------------------

fn account_auth_tool() -> Value {
    json!({
        "name": "gitgo_account_auth",
        "title": "Check GitGo account connection and credentials status",
        "description": "Checks whether this MCP server is connected to a GitGo Cloud account \
    (via GITGO_API_KEY or `gitgo auth login`), verifies live connectivity against `/v1/cloud/entitlements`, \
    and reports organisation ID, plan tier, API origin, and credential source. Never returns raw secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": false
        },
        "annotations": cloud_read_only(),
    })
}

fn account_overview_tool() -> Value {
    json!({
        "name": "gitgo_account_overview",
        "title": "Read GitGo account home overview, credits, runners, and limits",
        "description": "Programmatic equivalent of the GitGo Home dashboard: returns organisation \
    overview, repositories needing attention (`attention`, at most 25) and each repository whose \
    checks are failing or blocked (`checks`, worst first; `checks_total` when more than 200), event \
    counts, plan entitlements, AI credits/allowance status, paired runners, activity timeline, or \
    agent settings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "section": {
                    "type": "string",
                    "enum": ["all", "overview", "entitlements", "status", "activity", "runners", "settings"],
                    "default": "all",
                    "description": "Which dashboard home section to fetch (default: \"all\")."
                },
                "days": {
                    "type": "integer",
                    "enum": [1, 7, 30],
                    "default": 7,
                    "description": "Window in days for overview or activity (1, 7, or 30)."
                },
                "tz": {
                    "type": "string",
                    "description": "IANA timezone for activity buckets (default UTC)."
                }
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_only(),
    })
}

fn inbox_tool() -> Value {
    json!({
        "name": "gitgo_inbox",
        "title": "Read and acknowledge GitGo Inbox change events",
        "description": "Programmatic equivalent of the GitGo Inbox (`/activity`): list breaking, \
    risky, or informational upstream/repository events with filters, acknowledge one event, or \
    acknowledge all open events (only one repository's, or only those at or above a severity, \
    when `repo` or `min_severity` is given).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "ack", "ack_all"],
                    "default": "list",
                    "description": "Inbox operation."
                },
                "min_severity": {"type": "string", "enum": ["info", "risky", "breaking"], "description": "Minimum severity filter (for list and ack_all)."},
                "open": {"type": "boolean", "description": "Only unacknowledged events when true (for list)."},
                "repo": {"type": "string", "description": "Only this repository, by `owner/name` or UUID (for list and ack_all)."},
                "before": {"type": "integer", "description": "Pagination cursor event ID (for list)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max events to return (for list)."},
                "event_id": {"type": "integer", "description": "Event ID to acknowledge (required for ack)."},
                "up_to": {"type": "integer", "description": "Optional upper event ID bound (for ack_all)."}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(false),
    })
}

fn repos_tool() -> Value {
    json!({
        "name": "gitgo_repos",
        "title": "Discover, customise, and manage connected GitGo repositories, insights, scans, and schedules",
        "description": "Programmatic equivalent of Connect Repositories, Repositories, and Schedules: \
    auto-detect local workspace git remotes (`detect_local`), discover repositories on a GitHub \
    account or organisation (`discover_github` / `list_github`), connect one or multiple repositories \
    with optional custom check interval (`interval_secs`) and API spec path (`spec_path`), disconnect \
    repositories, inspect repository insights, trigger scans, and manage recurring scan schedules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list",
                        "discover_github",
                        "detect_local",
                        "connect",
                        "connect_all_github",
                        "disconnect",
                        "insight",
                        "scan",
                        "list_github",
                        "list_forges",
                        "list_forge_repos",
                        "connect_forge_repo",
                        "list_schedules",
                        "create_schedule",
                        "toggle_schedule",
                        "delete_schedule"
                    ],
                    "default": "list",
                    "description": "Repository discovery, connection, customisation, or schedule operation."
                },
                "repo_id": {"type": "string", "description": "Connected repository UUID (for disconnect, insight, scan, create_schedule; `repo` as `owner/name` or UUID is also accepted for disconnect, insight, and scan — pass either `repo_id` or `repo`, not both)."},
                "repo": {"type": "string", "description": "GitHub `owner/name`, GitHub URL, or git remote (for connect), or connected repository `owner/name` or UUID (for disconnect, insight, scan; pass either `repo_id` or `repo`, not both)."},
                "repos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Multiple GitHub `owner/name` entries or URLs to connect in one call (for connect)."
                },
                "github_repo_id": {"type": "integer", "description": "Numeric GitHub repository ID (for connect)."},
                "account": {"type": "string", "description": "GitHub username or organisation to auto-detect repositories from (for discover_github / list_github)."},
                "query": {"type": "string", "description": "Optional substring filter on repository name, language, or description (for discover_github / list_github)."},
                "visibility": {
                    "type": "string",
                    "enum": ["all", "public", "private"],
                    "description": "Optional visibility filter (for discover_github / list_github)."
                },
                "path": {"type": "string", "description": "Local workspace directory for `detect_local` or `connect` with `auto_detect_local: true` (defaults to current directory)."},
                "auto_detect_local": {"type": "boolean", "description": "When true on `connect`, detect the GitHub repository from local git remotes and connect it automatically."},
                "interval_secs": {"type": "integer", "minimum": 60, "description": "Optional custom watch check interval in seconds (for connect / connect_all_github)."},
                "spec_path": {"type": "string", "description": "Optional custom OpenAPI or GraphQL spec path inside the repository (for single-repository connect)."},
                "forge_id": {"type": "string", "description": "Custom forge ID (for list_forge_repos / connect_forge_repo)."},
                "forge_repo_path": {"type": "string", "description": "Repository path on the custom forge."},
                "forge_repo_url": {"type": "string", "description": "Repository URL on the custom forge."},
                "schedule_id": {"type": "string", "description": "Schedule ID (for toggle_schedule / delete_schedule)."},
                "cron": {"type": "string", "description": "5-field cron expression (for create_schedule)."},
                "enabled": {"type": "boolean", "description": "Enable or pause a schedule (for toggle_schedule)."}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(true),
    })
}

fn findings_tool() -> Value {
    json!({
        "name": "gitgo_findings",
        "title": "Inspect security findings and trigger automated PR fixes",
        "description": "Programmatic equivalent of Security (`/security`): list open vulnerabilities, \
    breaking vendor changes, and code-scan findings filtered by status/severity/kind/repo, or \
    trigger an automated fix run (`action: \"fix\"`) that opens a pull request.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "fix"], "default": "list", "description": "List findings or trigger an automated fix PR."},
                "finding_id": {"type": "string", "description": "Finding ID (required for action=\"fix\")."},
                "status": {"type": "string", "enum": ["open", "fixing", "fixed", "ignored"], "description": "Filter by finding status."},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter by severity."},
                "kind": {"type": "string", "enum": ["vulnerability", "breaking_change", "code_scan", "secret"], "description": "Filter by finding kind."},
                "repo_id": {"type": "string", "description": "Filter by connected repository ID."},
                "before": {"type": "string", "description": "Pagination cursor."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Max items per page (default 50)."}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(false),
    })
}

fn commits_tool() -> Value {
    json!({
        "name": "gitgo_commits",
        "title": "Inspect tracked commits and agent commit review checks",
        "description": "Programmatic equivalent of Commits (`/commits`): list commits on tracked \
    branches with their automated agent review findings, or read current branch tracking settings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "tracking"], "default": "list"},
                "repo_id": {"type": "string", "description": "Filter by repository ID."},
                "branch": {"type": "string", "description": "Filter by branch name."},
                "before": {"type": "string", "description": "Pagination cursor."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_only(),
    })
}

fn runs_tool() -> Value {
    json!({
        "name": "gitgo_runs",
        "title": "Inspect and manage GitGo agent runs, actions, and automations",
        "description": "Programmatic equivalent of Agent runs and Automations (`/runs`, `/automations`): \
    list runs, read a full agent node tree and artifacts (`get`), cancel an active run (`cancel`), \
    inspect a proposed action payload (`get_action`), and list configured automations and recipes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "get", "cancel", "get_action", "automations", "recipes"],
                    "default": "list"
                },
                "run_id": {"type": "string", "description": "Agent run ID (for get, cancel)."},
                "action_id": {"type": "string", "description": "Proposed action ID (for get_action)."},
                "automation_id": {"type": "string", "description": "Filter runs by automation ID."},
                "repo_id": {"type": "string", "description": "Filter runs by repository ID."},
                "status": {"type": "string", "enum": ["queued", "running", "reviewing", "succeeded", "failed", "cancelled", "needs_approval"]},
                "before": {"type": "string", "description": "Pagination cursor."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(false),
    })
}

fn chat_tool() -> Value {
    json!({
        "name": "gitgo_chat",
        "title": "Programmatically chat with your GitGo Assistant",
        "description": "Programmatic equivalent of GitGo Assistant Chat (`/chat`, `/chats`): list, \
    create, read, rename, delete, stop, or send messages to chat threads. `send_message` streams \
    the assistant's reply and returns the finished response, tool calls, proposed actions, and \
    any launched agent runs directly as structured JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list_threads", "create_thread", "get_thread", "rename_thread", "delete_thread", "send_message", "stop_thread"],
                    "default": "list_threads"
                },
                "thread_id": {"type": "string", "description": "Thread ID (for get_thread, rename_thread, delete_thread, send_message, stop_thread)."},
                "title": {"type": "string", "description": "Thread title (for create_thread or rename_thread)."},
                "content": {"type": "string", "description": "Message text to send to the assistant (for send_message)."},
                "source": {"type": "string", "description": "Optional model source (e.g. \"auto\", \"gitgo\", \"gitgo:<model>\")."},
                "context": {"type": "object", "description": "Optional context object (`repo_id`, `automation_id`, `run_id`, `finding_id`, and `page`: a dashboard page name of 1 to 60 visible characters on one line). On send_message it applies to that reply only."},
                "before": {"type": "string", "description": "Pagination cursor (for list_threads)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(true),
    })
}

fn codebase_audit_tool() -> Value {
    json!({
        "name": "gitgo_codebase_audit",
        "title": "Inspect codebase memory, defect patterns, and run full repo audits",
        "description": "Programmatic access to GitGo's Codebase Memory & Pattern Gate engine: \
    view defect pattern summaries, inspect indexed codebase architecture/sensitive surfaces/codeowners, \
    trigger a targeted or full codebase scan, scan all connected repositories, or list scan history.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["overview", "list_codebases", "get_codebase", "scan_codebase", "scan_all", "list_scans", "scan_snippet"],
                    "default": "overview"
                },
                "team_id": {"type": "string", "description": "Optional team ID filter (for overview)."},
                "repo_id": {"type": "string", "description": "Repository ID (for get_codebase, scan_codebase, list_scans)."},
                "git_ref": {"type": "string", "description": "Optional git ref/branch to scan (for scan_codebase)."},
                "scope_path": {"type": "string", "description": "Optional directory scope inside the repository (for scan_codebase)."},
                "full_rescan": {"type": "boolean", "description": "Bypass blob cache and rescan all files."},
                "stale_only": {"type": "boolean", "description": "Only scan stale repositories (for scan_all)."},
                "path": {"type": "string", "description": "Repository-relative file path (for scan_snippet)."},
                "content": {"type": "string", "description": "File content snippet to evaluate against built-in and org defect gates (for scan_snippet, <= 256 KiB)."},
                "repo_full_name": {"type": "string", "description": "Optional owner/repo name for area/pattern matching (for scan_snippet)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(false),
    })
}

fn repo_intelligence_tool() -> Value {
    json!({
        "name": "gitgo_repo_intelligence",
        "title": "Fetch server-side derived repository intelligence before editing",
        "description": "Fetch server-side derived repository intelligence before editing — area \
    ownership, churn hotspots, co-change partners, sensitive surfaces, recent checkpoint status, \
    and active blocking defect patterns — without cloning or grepping large trees.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_id": {"type": "string", "description": "Connected repository ID."},
                "paths": {
                    "type": "array",
                    "maxItems": 50,
                    "items": {"type": "string"},
                    "description": "Optional repository-relative POSIX file paths (up to 50) you plan to edit; filters area ownership matches and returns path-specific hotspots, sensitive surfaces, and co-change partners."
                }
            },
            "required": ["repo_id"],
            "additionalProperties": false
        },
        "annotations": cloud_read_only(),
    })
}

fn changeset_gate_tool() -> Value {
    json!({
        "name": "gitgo_changeset_gate",
        "title": "Pre-flight VCS-agnostic changeset safety, drop, and API contract gate",
        "description": "Evaluate a Git, colocated Jujutsu (`jj`), Scion, Perforce, or custom agent \
    changeset before committing or pushing. Returns deterministic security, secret, conflict-marker, \
    overwritten-edit (silent drop), and OpenAPI/GraphQL contract findings along with owning teams/areas \
    and missing co-change partner hints. Cloud API limits: 1–100 files, <= 256 KiB per content/spec \
    field, <= 768 KiB cumulative content (1 MiB request body); for larger offline payloads up to \
    200 files / 4 MiB use `gitgo_check` with `changeset_file` or `gitgo check --changeset`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "changeset_id": {"type": "string", "minLength": 1, "maxLength": 128, "description": "Commit SHA, Jujutsu change ID, or custom changeset identifier (1–128 chars, no whitespace). Required."},
                "repo_id": {"type": "string", "description": "Optional connected repository ID for ownership, pattern rules, and co-change partner hints."},
                "vcs_kind": {
                    "type": "string",
                    "enum": ["git", "jj", "scion", "perforce", "custom"],
                    "default": "git",
                    "description": "Source VCS or changeset origin (default: \"git\")."
                },
                "base_ref": {"type": "string", "maxLength": 255, "description": "Optional base ref, branch, or ancestor change ID (<= 255 chars)."},
                "head_ref": {"type": "string", "maxLength": 255, "description": "Optional head ref, branch, or bookmark name (<= 255 chars)."},
                "files": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 100,
                    "description": "Changed files to evaluate (required, 1–100 files, <= 256 KiB per content field, <= 768 KiB cumulative content).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string", "maxLength": 512, "description": "Clean repository-relative POSIX file path (<= 512 bytes)."},
                            "status": {
                                "type": "string",
                                "enum": ["added", "modified", "deleted", "renamed"],
                                "description": "File change status."
                            },
                            "previous_path": {"type": "string", "maxLength": 512, "description": "Clean relative previous path when `status` is \"renamed\"."},
                            "blob_sha": {"type": "string", "maxLength": 128, "description": "Optional blob SHA or content digest (<= 128 chars, no whitespace)."},
                            "base_content": {"type": "string", "description": "Optional common-ancestor file content (<= 256 KiB, for overwritten-edit detection)."},
                            "target_content": {"type": "string", "description": "Optional current target/main file content (<= 256 KiB, for overwritten-edit detection)."},
                            "head_content": {"type": "string", "description": "Optional proposed file content to scan (<= 256 KiB)."}
                        },
                        "required": ["path"],
                        "additionalProperties": false
                    }
                },
                "spec_diff": {
                    "type": "object",
                    "description": "Optional OpenAPI or GraphQL contract diff to evaluate alongside the changeset (<= 256 KiB per side).",
                    "properties": {
                        "format": {
                            "type": "string",
                            "enum": ["openapi", "graphql"],
                            "description": "API specification format."
                        },
                        "from": {"type": "string", "description": "Previous API specification text (<= 256 KiB)."},
                        "to": {"type": "string", "description": "Proposed API specification text (<= 256 KiB)."}
                    },
                    "required": ["format", "from", "to"],
                    "additionalProperties": false
                },
                "dry_run": {
                    "type": "boolean",
                    "default": true,
                    "description": "Pre-flight read-only evaluation mode (default: true)."
                }
            },
            "required": ["changeset_id", "files"],
            "additionalProperties": false
        },
        "annotations": cloud_read_only(),
    })
}

fn trackers_tool() -> Value {
    json!({
        "name": "gitgo_trackers",
        "title": "Monitor 24/7 upstream API/SDK trackers, dependency graphs, and vendor-upgrade PRs",
        "description": "Programmatic equivalent of Vendor Upgrades: inspect 24/7 upstream public-repository \
    trackers (135+ curated repos plus custom org trackers), manage per-org watch conditions and live \
    pings, sync and update cross-repo dependency links, list or trigger hosted vendor-upgrade pull \
    requests, and submit breaking/not_breaking feedback.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "overview",
                        "list",
                        "get",
                        "add",
                        "bulk_add",
                        "delete",
                        "update_conditions",
                        "evaluate",
                        "ping",
                        "sync",
                        "list_relations",
                        "update_relation",
                        "list_upgrade_prs",
                        "trigger_upgrade_pr",
                        "upgrade_pr_feedback"
                    ],
                    "default": "overview",
                    "description": "Tracker, dependency-graph, or vendor-upgrade PR operation."
                },
                "tracker_id": {"type": "string", "description": "Tracker UUID (for get, delete, update_conditions, evaluate, ping, list_relations, trigger_upgrade_pr)."},
                "relation_id": {"type": "string", "description": "Dependency link UUID (for update_relation)."},
                "upgrade_pr_id": {"type": "string", "description": "Vendor-upgrade PR UUID (for upgrade_pr_feedback)."},
                "repo_id": {"type": "string", "description": "Connected repository UUID (for list_relations, list_upgrade_prs, trigger_upgrade_pr)."},
                "detection_id": {"type": "string", "description": "Optional detection UUID (for trigger_upgrade_pr)."},
                "repo": {"type": "string", "description": "Public upstream repository `owner/name` or URL (for add)."},
                "repos": {"type": "array", "items": {"type": "string"}, "description": "List of public upstream repositories to import (for bulk_add, up to 1000)."},
                "q": {"type": "string", "description": "Search query substring filter (for list)."},
                "vendor": {"type": "string", "description": "Vendor slug filter or label (e.g. `stripe`, `shopify`, `openai`)."},
                "ecosystem": {"type": "string", "description": "Package ecosystem filter or label (e.g. `npm`, `pypi`, `cargo`, `go`)."},
                "status": {"type": "string", "description": "Status filter (for list or list_upgrade_prs)."},
                "linked_only": {"type": "boolean", "description": "Only return trackers linked to this org's repositories (for list)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum rows to return (for list or list_upgrade_prs)."},
                "offset": {"type": "integer", "minimum": 0, "description": "Pagination offset (for list)."},
                "package_names": {"type": "array", "items": {"type": "string"}, "description": "Optional package names for add."},
                "openapi_paths": {"type": "array", "items": {"type": "string"}, "description": "Optional OpenAPI spec paths in the upstream repo (for add)."},
                "graphql_paths": {"type": "array", "items": {"type": "string"}, "description": "Optional GraphQL schema paths in the upstream repo (for add)."},
                "changelog_paths": {"type": "array", "items": {"type": "string"}, "description": "Optional changelog paths in the upstream repo (for add)."},
                "interval_secs": {"type": "integer", "minimum": 300, "description": "Optional custom tracker polling interval in seconds (for add)."},
                "enabled": {"type": "boolean", "description": "Enable or pause tracker for this org (for update_conditions)."},
                "auto_open_pr": {"type": "boolean", "description": "Whether to open upgrade PRs automatically (for add, bulk_add, update_conditions)."},
                "auto_pr_enabled": {"type": "boolean", "description": "Enable or disable upgrade PRs for one dependency link (for update_relation)."},
                "pr_mode": {
                    "type": "string",
                    "enum": ["auto", "draft", "alert_only", "follow"],
                    "description": "Upgrade PR policy (`auto`, `draft`, `alert_only`, or `follow` to inherit tracker policy on update_relation)."
                },
                "conditions": {"type": "object", "description": "Optional partial watch conditions JSON patch (for update_conditions)."},
                "apply": {"type": "boolean", "description": "Apply recommended condition improvements (for evaluate, default false)."},
                "verdict": {
                    "type": "string",
                    "enum": ["breaking", "not_breaking"],
                    "description": "Feedback verdict on whether a flagged upgrade actually broke your code (for upgrade_pr_feedback)."
                }
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(true),
    })
}

fn teams_and_requests_tool() -> Value {
    json!({
        "name": "gitgo_teams_and_requests",
        "title": "Manage GitGo teams, code areas, and cross-area handoff requests",
        "description": "Full CRUD for GitGo's ownership topology: engineering teams, team members, \
    code areas (`path_globs` and leads), and cross-area handoff/review requests and dependency links.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_teams",
                        "create_team",
                        "update_team",
                        "delete_team",
                        "add_team_member",
                        "remove_team_member",
                        "list_areas",
                        "create_area",
                        "update_area",
                        "delete_area",
                        "list_requests",
                        "create_request",
                        "update_request",
                        "delete_request",
                        "link_request",
                        "unlink_request"
                    ],
                    "default": "list_teams"
                },
                "team_id": {"type": "string"},
                "member_id": {"type": "string"},
                "area_id": {"type": "string"},
                "request_id": {"type": "string"},
                "link_id": {"type": "string"},
                "status": {"type": "string", "description": "Optional request status filter (for list_requests)."},
                "payload": {"type": "object", "description": "JSON request body for create/update/add/link actions."}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(true),
    })
}

fn alerts_tool() -> Value {
    json!({
        "name": "gitgo_alerts",
        "title": "Manage GitGo alert channels, routing rules, and vendor watches",
        "description": "Programmatic management of alert channels (Slack, email, PagerDuty, Datadog), \
    channel delivery tests, alert routing rules, and vendor alerts. `list_vendor_alerts`: the breaking \
    changes GitGo found, each with its versions, the repositories it affects and the version each is on. \
    `list_vendors`: each vendor's `alerts` (whether you get its alerts), `followed` (you get them even \
    when no repository uses it), `muted` (you turned them off) and `used_by`. `follow_vendor` turns a \
    vendor's alerts on, also un-muting it; `mute_vendor` turns them off; `reset_vendor` undoes either, \
    so alerts come only while a repository uses the vendor. Pass `vendor` to `list_vendor_alerts` for \
    one vendor's alerts, and its `next` as `payload` (with the same `vendor`) for older ones; `next: null` \
    is the last page. An `API version` in a summary is the vendor's API, not its SDK package.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list_channels",
                        "create_channel",
                        "update_channel",
                        "delete_channel",
                        "test_channel",
                        "list_rules",
                        "create_rule",
                        "update_rule",
                        "delete_rule",
                        "list_vendors",
                        "list_vendor_alerts",
                        "follow_vendor",
                        "mute_vendor",
                        "reset_vendor",
                        "watch_vendor",
                        "unwatch_vendor"
                    ],
                    "default": "list_channels"
                },
                "channel_id": {"type": "string"},
                "rule_id": {"type": "string"},
                "vendor": {"type": "string", "description": "Vendor slug, as `list_vendors` names it (for follow_vendor / mute_vendor / reset_vendor, and to filter list_vendor_alerts; watch_vendor and unwatch_vendor are older names for follow and mute)."},
                "payload": {"type": "object", "description": "JSON request body for create/update actions; for list_vendor_alerts, the previous page's `next` ({before, before_id})."}
            },
            "additionalProperties": false
        },
        "annotations": cloud_read_write(true),
    })
}

// ---- Tool Implementations ---------------------------------------------------------------------

fn u64_opt(args: &Args, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("`{key}` must be a non-negative integer")),
        Some(_) => Err(format!("`{key}` must be a non-negative integer")),
    }
}

fn bool_opt(args: &Args, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("`{key}` must be true or false")),
    }
}

fn object_opt<'a>(args: &'a Args, key: &str) -> Result<Option<&'a Map<String, Value>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(format!("`{key}` must be a JSON object")),
    }
}

fn parse_reply(reply: &CloudReply, path: &str) -> Result<Value, String> {
    use std::fmt::Write as _;
    if (200..300).contains(&reply.status) {
        if reply.status == 204 || reply.body.trim().is_empty() {
            return Ok(json!({"ok": true, "status": reply.status}));
        }
        return match serde_json::from_str::<Value>(&reply.body) {
            Ok(val) => Ok(val),
            Err(_) => Ok(json!({"ok": true, "status": reply.status, "text": reply.body})),
        };
    }
    let parsed: Option<Value> = serde_json::from_str(&reply.body).ok();
    let code_field = parsed
        .as_ref()
        .and_then(|v| v.get("code"))
        .and_then(Value::as_str);
    let error_field = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_str);
    let code = code_field.or(error_field);
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("detail").or_else(|| v.get("message")))
        .and_then(Value::as_str);
    let field = parsed
        .as_ref()
        .and_then(|v| v.get("field"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let required_tier = parsed
        .as_ref()
        .and_then(|v| v.get("required_tier"))
        .and_then(Value::as_str);

    let mut msg = format!("HTTP {}", reply.status);
    if let Some(c) = code {
        msg.push_str(": ");
        msg.push_str(c);
    }
    if reply.status == 400
        && let Some(f) = field
    {
        let _ = write!(msg, " ({f})");
    }
    if let Some(d) = detail {
        msg.push_str(" — ");
        msg.push_str(d);
    } else if reply.status == 413 && !reply.body.trim().is_empty() {
        let trimmed = reply.body.trim();
        let mut end = trimmed.len().min(200);
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        let snippet = crate::shown(&trimmed[..end], false);
        msg.push_str(" — ");
        msg.push_str(&snippet);
    }
    if reply.status == 413 {
        msg.push_str(" (limits: 256 KiB/field, 768 KiB total content, 1 MiB request body)");
    }
    if let Some(t) = required_tier {
        let _ = write!(msg, " (requires plan tier: {t})");
    }
    let is_session_only = matches!(code_field, Some("member_required" | "session_required"))
        || matches!(error_field, Some("member_required" | "session_required"));
    if reply.status == 401 {
        msg.push_str(". Verify your GITGO_API_KEY or run `gitgo auth login`.");
    } else if reply.status == 403 && is_session_only {
        msg.push_str(". This sensitive policy action requires a signed-in dashboard member session (API keys cannot modify this setting).");
    } else if reply.status == 404 {
        if path.starts_with("/v1/cloud/forges") {
            msg.push_str(". Custom git host routes are not enabled on this GitGo server; connect repositories via the GitHub App or public owner/repo instead.");
        } else if path.starts_with("/v1/cloud/flow/") {
            msg.push_str(". Hosted PR merge-queue routes are not enabled on this GitGo server; use `gitgo_trackers` (`action: \"list_upgrade_prs\"`) for hosted vendor-upgrade PRs or local `gitgo_merge_*` tools instead.");
        } else if path == "/v1/cloud/agents/audit/changeset" {
            msg.push_str(". Hosted changeset gate is not enabled on this GitGo server; run offline `gitgo_check` with `changeset_file` (or `gitgo check --changeset`) instead.");
        } else if path.starts_with("/v1/cloud/agents/audit/codebases/")
            && path.contains("/intelligence")
        {
            msg.push_str(". Server-side derived codebase intelligence is not enabled on this GitGo server; use `gitgo_codebase_audit` and `gitgo_branch_map` instead.");
        } else if path.starts_with("/v1/cloud/trackers")
            || path.starts_with("/v1/cloud/upgrade-prs")
        {
            msg.push_str(". Upstream tracker and vendor-upgrade PR routes are not enabled on this GitGo server.");
        }
    }
    Err(msg)
}

fn api_call(
    cloud: &dyn CloudClient,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, String> {
    let reply = cloud.request(method, path, body, false)?;
    parse_reply(&reply, path)
}

pub(crate) fn call_account_auth(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    call_account_auth_with_placeholder_note(args, cloud, crate::cloud::placeholder_key_note())
}

pub(crate) fn call_account_auth_with_placeholder_note(
    args: &Args,
    cloud: &dyn CloudClient,
    raw_placeholder_note: Option<String>,
) -> Result<Value, String> {
    check_keys(args, &[])?;
    let Some((api_url, key_masked, source)) = cloud.auth_info()? else {
        let hint = raw_placeholder_note.unwrap_or_else(|| {
            "Set GITGO_API_KEY (or run `gitgo auth login`), or click Add Claude/Codex/Cursor in the top-right of the GitGo dashboard to generate an MCP API key.".to_owned()
        });
        return Ok(json!({
            "connected": false,
            "hint": hint
        }));
    };
    let mut replies = cloud
        .request_batch(&[
            BatchRequest::get("/v1/cloud/entitlements"),
            BatchRequest::get("/v1/cloud/agents/status"),
        ])
        .into_iter();
    let entitlements = replies
        .next()
        .unwrap_or_else(|| Err("missing entitlements response".to_owned()))
        .and_then(|reply| parse_reply(&reply, "/v1/cloud/entitlements"));
    let status_reply = replies
        .next()
        .unwrap_or_else(|| Err("missing agent status response".to_owned()))
        .and_then(|reply| parse_reply(&reply, "/v1/cloud/agents/status"));
    // Fell back to a saved login because the config's key is an unreplaced
    // variable: report it on both Ok and Err arms when not using CredSource::Env.
    let placeholder_note = (source != crate::cloud::CredSource::Env)
        .then_some(raw_placeholder_note)
        .flatten()
        .map(|note| format!("{note} Using the saved login instead."));
    match entitlements {
        Ok(ent) => {
            let status = status_reply.ok();
            let mut out = json!({
                "connected": true,
                "api_url": api_url,
                "key_masked": key_masked,
                "source": source.as_str(),
                "org_id": ent.get("org_id").cloned().unwrap_or(Value::Null),
                "tier": ent.get("tier").cloned().unwrap_or(Value::Null),
                "features": ent.get("features").cloned().unwrap_or_else(|| json!([])),
            });
            if let Some(s) = status.and_then(|v| sanitize_agent_status(&v)) {
                out["assistant"] = s;
            }
            if let Some(note) = placeholder_note {
                out["note"] = json!(note);
            }
            Ok(out)
        }
        Err(err) => {
            let mut out = json!({
                "connected": false,
                "api_url": api_url,
                "key_masked": key_masked,
                "source": source.as_str(),
                "error": err,
            });
            if let Some(note) = placeholder_note {
                out["note"] = json!(note);
            }
            Ok(out)
        }
    }
}

/// Why an organisation gets a vendor's alerts, in words: `dep:acme/api:stripe`
/// reads "acme/api depends on stripe". Unknown keys are dropped.
fn vendor_reason(reason: &str, vendor: Option<&str>) -> Option<String> {
    let reason = reason.trim();
    // Fan-out writes `follow` for a followed vendor.
    if reason == "follow" {
        return Some(vendor.map_or_else(
            || "You follow this vendor".to_owned(),
            |v| format!("You follow {v}"),
        ));
    }
    let Some((kind, rest)) = reason.split_once(':') else {
        return (!reason.is_empty()).then(|| reason.to_owned());
    };
    if kind.contains(char::is_whitespace) || rest.starts_with(' ') {
        return Some(reason.to_owned());
    }
    let rest = rest.trim();
    if rest.is_empty() {
        return None;
    }
    match kind {
        "dep" => Some(match rest.split_once(':') {
            Some((repo, package)) if !package.is_empty() => format!("{repo} depends on {package}"),
            _ => format!("Used in {rest}"),
        }),
        "repo" => Some(format!("Used in {rest}")),
        "vendor" | "github" => Some(format!("You follow {rest}")),
        "npm" => Some(format!("You follow {rest} on npm")),
        "crates" => Some(format!("You follow {rest} on crates.io")),
        "pypi" => Some(format!("You follow {rest} on PyPI")),
        "openapi" => Some(format!("You follow the {rest} API")),
        _ => None,
    }
}

fn vendor_reasons(v: Option<&Value>, vendor: Option<&str>) -> Value {
    let raw: Vec<&str> = v
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    // `repo:owner/repo` repeats a `dep:owner/repo:package` beside it.
    let named = |reason: &str| {
        reason.trim().strip_prefix("repo:").is_some_and(|repo| {
            let dep = format!("dep:{}:", repo.trim());
            raw.iter().any(|r| r.trim().starts_with(&dep))
        })
    };
    let reasons: Vec<String> = raw
        .iter()
        .copied()
        .filter(|r| !named(r))
        .filter_map(|r| vendor_reason(r, vendor))
        .fold(Vec::new(), |mut seen, r| {
            if !seen.contains(&r) {
                seen.push(r);
            }
            seen
        });
    json!(reasons)
}

/// Vendor alerts for agents: what changed, the versions and why the
/// organisation is affected, without scoring or storage keys.
fn shape_vendor_alerts(v: &Value) -> Value {
    let alerts: Vec<Value> = v
        .get("alerts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|a| {
            json!({
                "id": a.get("detection_id").cloned().unwrap_or(Value::Null),
                "vendor": a.get("vendor").cloned().unwrap_or(Value::Null),
                "summary": a.get("summary").cloned().unwrap_or(Value::Null),
                "changes": a.get("subjects").cloned().unwrap_or_else(|| json!([])),
                // The server's own words, with each repository's version.
                "why_you_got_it": a
                    .get("why")
                    .filter(|why| why.as_array().is_some_and(|w| !w.is_empty()))
                    .cloned()
                    .unwrap_or_else(|| vendor_reasons(a.get("reasons"), a.get("vendor").and_then(Value::as_str))),
                "at": a.get("broadcast_at").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    json!({ "alerts": alerts, "next": v.get("next").cloned().unwrap_or(Value::Null) })
}

/// Vendors for agents: followed, muted, and what of the organisation's
/// uses each one, in words.
fn shape_vendors(v: &Value) -> Value {
    let vendors: Vec<Value> = v
        .get("vendors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|o| {
            json!({
                "vendor": o.get("vendor").cloned().unwrap_or(Value::Null),
                "followed": o.get("followed").cloned().unwrap_or(Value::Null),
                "muted": o.get("muted").cloned().unwrap_or(Value::Null),
                "alerts": o.get("alerts").cloned().unwrap_or(Value::Null),
                "used_by": vendor_reasons(o.get("watched"), o.get("vendor").and_then(Value::as_str)),
            })
        })
        .collect();
    json!({ "vendors": vendors })
}

/// Strip internal ledger details (holds, raw daily ceiling) while keeping useful overview fields.
fn sanitize_agent_status(v: &Value) -> Option<Value> {
    let obj = v.as_object()?;
    let credits = obj.get("credits").and_then(Value::as_object).map(|c| {
        json!({
            "granted": c.get("granted").cloned().unwrap_or(Value::Null),
            "used": c.get("used").cloned().unwrap_or(Value::Null),
            "remaining": c.get("remaining").cloned().unwrap_or(Value::Null),
            "period_end": c.get("period_end").cloned().unwrap_or(Value::Null),
        })
    });
    Some(json!({
        "tier": obj.get("tier").cloned().unwrap_or(Value::Null),
        "allowed": obj.get("allowed").cloned().unwrap_or(Value::Null),
        "credits": credits.unwrap_or(Value::Null),
        "limits": obj.get("limits").cloned().unwrap_or(Value::Null),
        "route": obj.get("route").cloned().unwrap_or(Value::Null),
        "runners_online": obj.get("sources").and_then(|s| s.get("runners_online")).cloned().unwrap_or(json!(0)),
    }))
}

/// Most `checks` entries an overview result carries.
const OVERVIEW_CHECKS: usize = 200;
/// Maximum Unicode scalar values kept per string field inside each `checks[*]`
/// entry so verbose strings cannot blow past the MCP text limit.
const OVERVIEW_CHECK_STRING_MAX_CHARS: usize = 240;
/// Byte budget across serialized (and `shown()`-escaped) `checks` entries so
/// trailing overview fields always survive well below `MAX_TEXT` (200 KB).
const OVERVIEW_CHECKS_MAX_BYTES: usize = 80_000;

/// Recursively clips every string value inside one overview check entry to at
/// most `max_chars` Unicode scalar values.
fn clip_check_strings(v: &mut Value, max_chars: usize) {
    match v {
        Value::String(s) if s.chars().count() > max_chars => {
            let mut clipped: String = s.chars().take(max_chars).collect();
            clipped.push('…');
            *s = clipped;
        }
        Value::Array(items) => {
            for item in items {
                clip_check_strings(item, max_chars);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                clip_check_strings(val, max_chars);
            }
        }
        _ => {}
    }
}

/// The overview with at most [`OVERVIEW_CHECKS`] of its `checks` (worst
/// first, as the server orders them), bounded string fields and serialized
/// escaped byte budget (including for `keep == 0`), and `checks_total` when
/// some were left out. The server lists every repository whose checks fail; on
/// a large organisation that alone could pass the result's size limit and cut
/// off the counts after it.
fn shape_overview(mut v: Value) -> Value {
    if let Some(checks) = v.get_mut("checks").and_then(Value::as_array_mut) {
        let total = checks.len();
        if checks.len() > OVERVIEW_CHECKS {
            checks.truncate(OVERVIEW_CHECKS);
        }
        let mut used_bytes = 2usize;
        let mut keep = 0usize;
        for check in checks.iter_mut() {
            clip_check_strings(check, OVERVIEW_CHECK_STRING_MAX_CHARS);
            let entry_bytes = serde_json::to_string(check).map_or(
                OVERVIEW_CHECKS_MAX_BYTES.saturating_add(1),
                |s| {
                    let escaped = crate::shown(&s, true)
                        .len()
                        .max(crate::shown(&s, false).len());
                    escaped.max(s.len()).saturating_add(1)
                },
            );
            if used_bytes.saturating_add(entry_bytes) > OVERVIEW_CHECKS_MAX_BYTES {
                break;
            }
            used_bytes = used_bytes.saturating_add(entry_bytes);
            keep += 1;
        }
        checks.truncate(keep);
        if keep < total {
            v["checks_total"] = json!(total);
        }
    }
    v
}

pub(crate) fn call_account_overview(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(args, &["section", "days", "tz"])?;
    let section = string_arg(args, "section")?.unwrap_or("all");
    let days = u64_opt(args, "days")?.unwrap_or(7);
    if !matches!(days, 1 | 7 | 30) {
        return Err("`days` must be 1, 7, or 30".to_owned());
    }
    match section {
        "all" => {
            let overview_path = format!("/v1/cloud/overview?days={days}");
            let mut replies = cloud
                .request_batch(&[
                    BatchRequest::get(&overview_path),
                    BatchRequest::get("/v1/cloud/entitlements"),
                    BatchRequest::get("/v1/cloud/agents/status"),
                ])
                .into_iter();
            let overview = replies
                .next()
                .unwrap_or_else(|| Err("missing overview response".to_owned()))
                .and_then(|reply| parse_reply(&reply, &overview_path))
                .map(shape_overview)?;
            let entitlements = replies
                .next()
                .unwrap_or_else(|| Err("missing entitlements response".to_owned()))
                .and_then(|reply| parse_reply(&reply, "/v1/cloud/entitlements"))
                .ok();
            let status = replies
                .next()
                .unwrap_or_else(|| Err("missing agent status response".to_owned()))
                .and_then(|reply| parse_reply(&reply, "/v1/cloud/agents/status"))
                .ok()
                .and_then(|v| sanitize_agent_status(&v));
            let mut out = Map::new();
            out.insert("overview".to_owned(), overview);
            if let Some(ent) = entitlements {
                out.insert("entitlements".to_owned(), ent);
            }
            if let Some(st) = status {
                out.insert("assistant".to_owned(), st);
            }
            Ok(Value::Object(out))
        }
        "overview" => api_call(
            cloud,
            "GET",
            &format!("/v1/cloud/overview?days={days}"),
            None,
        )
        .map(shape_overview),
        "entitlements" => api_call(cloud, "GET", "/v1/cloud/entitlements", None),
        "status" => {
            let raw = api_call(cloud, "GET", "/v1/cloud/agents/status", None)?;
            Ok(sanitize_agent_status(&raw).unwrap_or(raw))
        }
        "activity" => {
            let tz = string_arg(args, "tz")?.unwrap_or("UTC");
            let q = build_query(&[
                ("days", Some(days.to_string())),
                ("tz", Some(tz.to_owned())),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/activity{q}"), None)
        }
        "runners" => api_call(cloud, "GET", "/v1/cloud/agents/runners", None),
        "settings" => api_call(cloud, "GET", "/v1/cloud/agents/settings", None),
        other => Err(format!("unknown section `{other}`")),
    }
}

fn call_inbox(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "min_severity",
            "open",
            "repo",
            "before",
            "limit",
            "event_id",
            "up_to",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    match action {
        "list" => {
            let min_sev = string_arg(args, "min_severity")?.map(ToOwned::to_owned);
            let open = bool_opt(args, "open")?.map(|b| b.to_string());
            let repo = repo_id_of(string_arg(args, "repo")?, cloud)?;
            let before = u64_opt(args, "before")?.map(|n| n.to_string());
            let limit = u64_opt(args, "limit")?.map(|n| n.to_string());
            let q = build_query(&[
                ("min_severity", min_sev),
                ("open", open),
                ("repo", repo),
                ("before", before),
                ("limit", limit),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/events{q}"), None)
        }
        "ack" => {
            let id = u64_opt(args, "event_id")?
                .ok_or_else(|| "`event_id` is required for action=\"ack\"".to_owned())?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/events/{id}/ack"),
                Some(&json!({})),
            )
        }
        "ack_all" => {
            // Scoped like the list it follows: without these the server
            // marks every open event in the organisation handled.
            let up_to = u64_opt(args, "up_to")?.map(|n| n.to_string());
            let min_sev = string_arg(args, "min_severity")?.map(ToOwned::to_owned);
            let repo = repo_id_of(string_arg(args, "repo")?, cloud)?;
            let q = build_query(&[("up_to", up_to), ("repo", repo), ("min_severity", min_sev)]);
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/events/ack{q}"),
                Some(&json!({})),
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

/// Whether `s` is written as a UUID the server reads: `8-4-4-4-12` hex
/// digits, or 32 without hyphens, either one in braces or after `urn:uuid:`.
fn is_uuid(s: &str) -> bool {
    let s = s
        .strip_prefix("urn:uuid:")
        .or_else(|| s.strip_prefix('{').and_then(|r| r.strip_suffix('}')))
        .unwrap_or(s);
    match s.len() {
        32 => s.chars().all(|c| c.is_ascii_hexdigit()),
        36 => s.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        }),
        _ => false,
    }
}

/// Normalize a GitHub repo/URL to `owner/repo`, or sanitize any non-GitHub URL
/// fallback via [`strip_url_userinfo`] so embedded credentials can never leak.
fn normalize_or_sanitize_repo(raw: &str) -> String {
    let trimmed = raw.trim();
    normalize_github_repo(trimmed).unwrap_or_else(|| strip_url_userinfo(trimmed))
}

/// Look up a connected repository's `(id, canonical_full_name)` from a UUID
/// or `owner/name` (via `/v1/cloud/repos`).
fn lookup_repo_id(repo: &str, cloud: &dyn CloudClient) -> Result<(String, Option<String>), String> {
    let clean = strip_url_userinfo(repo.trim());
    if is_uuid(&clean) {
        return Ok((clean, None));
    }
    if !clean.contains('/') {
        return Err("`repo` must be a repository UUID or `owner/name`".to_owned());
    }
    let listed = api_call(cloud, "GET", "/v1/cloud/repos", None)?;
    let repos: Vec<(&str, &str)> = listed
        .get("repos")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| Some((r.get("full_name")?.as_str()?, r.get("id")?.as_str()?)))
        .collect();
    // Exact match first; if two connected repositories (e.g. GitHub and a custom
    // forge) share the exact same `full_name`, refuse to guess and ask for `repo_id`.
    let mut exact = repos.iter().filter(|(name, _)| *name == clean);
    match (exact.next(), exact.next()) {
        (Some((name, id)), None) => return Ok(((*id).to_owned(), Some((*name).to_owned()))),
        (Some(_), Some(_)) => {
            return Err(format!(
                "more than one connected repository is named `{}`: give its `repo_id`",
                crate::shown(&clean, false)
            ));
        }
        (None, _) => {}
    }
    let mut folded = repos
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(&clean));
    match (folded.next(), folded.next()) {
        (Some((name, id)), None) => Ok(((*id).to_owned(), Some((*name).to_owned()))),
        (Some(_), Some(_)) => Err(format!(
            "more than one connected repository is named `{}` apart from case: give its `repo_id`",
            crate::shown(&clean, false)
        )),
        (None, _) => Err(format!(
            "no connected repository named `{}`",
            crate::shown(&clean, false)
        )),
    }
}

/// The id of the connected repository `repo` names: a UUID as given, or an
/// `owner/name` looked up in `/v1/cloud/repos` (the inbox routes take ids).
fn repo_id_of(repo: Option<&str>, cloud: &dyn CloudClient) -> Result<Option<String>, String> {
    let Some(repo) = repo.map(str::trim) else {
        return Ok(None);
    };
    // A blank repo is a mistake, not "every repository".
    if repo.is_empty() {
        return Err("`repo` is empty: give a repository UUID or `owner/name`".to_owned());
    }
    lookup_repo_id(repo, cloud).map(|(id, _)| Some(id))
}

/// Resolve a connected repository for `gitgo_repos` actions (`disconnect`,
/// `insight`, `scan`) from either `repo_id` or `repo` (`owner/name`, GitHub
/// URL, or repository UUID). Rejects passing both simultaneously and returns
/// `(repo_id, canonical_full_name_from_lookup)`.
fn resolve_repo_target(
    args: &Args,
    cloud: &dyn CloudClient,
) -> Result<(String, Option<String>), String> {
    let raw_id = string_arg(args, "repo_id")?;
    let raw_repo = string_arg(args, "repo")?;
    if raw_id.is_some() && raw_repo.is_some() {
        return Err("pass either `repo_id` or `repo`, not both".to_owned());
    }
    if let Some(raw_id) = raw_id {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            return Err(
                "`repo_id` is empty: give a repository UUID or `repo` as `owner/name`".to_owned(),
            );
        }
        if trimmed.contains('/') || trimmed.contains("://") {
            let normalized = normalize_or_sanitize_repo(trimmed);
            return lookup_repo_id(&normalized, cloud);
        }
        if !is_uuid(trimmed) {
            return Err(
                "`repo_id` must be a repository UUID (or pass `repo` as `owner/name`)".to_owned(),
            );
        }
        return Ok((trimmed.to_owned(), None));
    }
    if let Some(raw_repo) = raw_repo {
        let trimmed = raw_repo.trim();
        if trimmed.is_empty() {
            return Err("`repo` is empty: give a repository UUID or `owner/name`".to_owned());
        }
        if is_uuid(trimmed) {
            return Ok((trimmed.to_owned(), None));
        }
        let normalized = normalize_or_sanitize_repo(trimmed);
        return lookup_repo_id(&normalized, cloud);
    }
    Err("`repo_id` or `repo` (`owner/name`) is required".to_owned())
}

fn string_array_opt(args: &Args, key: &str) -> Result<Option<Vec<String>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("every entry in `{key}` must be a string"))?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("`{key}` must be an array of strings")),
    }
}

/// Strip embedded `userinfo@` credentials (both `scheme://userinfo@host` and
/// SCP `user:pass@host:path`), backslash authority delimiters, and `?`/`#`
/// query/fragment suffixes before exposing remote URLs in MCP responses.
fn strip_url_userinfo(raw: &str) -> String {
    if let Some(scheme_end) = raw.find("://") {
        let after_scheme = &raw[scheme_end + 3..];
        let authority_end = after_scheme
            .find(['/', '?', '#', '\\'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let tail = &after_scheme[authority_end..];
        let path_only = tail.split(['?', '#']).next().unwrap_or(tail);
        return format!("{}{}{}", &raw[..scheme_end + 3], host, path_only);
    }
    // SCP-style remote: `[user[:pass]@]host:path` (no `://`, `:` after `@` before `/` or `\`).
    let prefix_end = raw.find(['/', '\\', '?', '#']).unwrap_or(raw.len());
    let head = &raw[..prefix_end];
    if let Some((userinfo, host_part)) = head.rsplit_once('@')
        && let Some((host, _)) = host_part.split_once(':')
        && !host.is_empty()
    {
        let rest = &raw[prefix_end..];
        let rest_clean = rest.split(['?', '#']).next().unwrap_or(rest);
        if let Some((user, _pass)) = userinfo.split_once(':') {
            return if user.is_empty() {
                format!("{host_part}{rest_clean}")
            } else {
                format!("{user}@{host_part}{rest_clean}")
            };
        }
        return format!("{userinfo}@{host_part}{rest_clean}");
    }
    raw.split(['?', '#']).next().unwrap_or(raw).to_owned()
}

/// Normalize a GitHub `owner/repo`, HTTPS URL (with or without embedded userinfo), or SSH
/// remote (`git@github.com:owner/repo.git`) to canonical `owner/repo`. Returns `None` for
/// non-GitHub URLs or malformed inputs.
fn normalize_github_repo(raw: &str) -> Option<String> {
    let cleaned = strip_url_userinfo(raw.trim());
    let s = cleaned.trim_end_matches('/');
    let rest = if let Some(r) = s.strip_prefix("git@github.com:") {
        r
    } else if let Some(r) = s.strip_prefix("ssh://github.com/") {
        r
    } else if let Some(r) = s.strip_prefix("https://github.com/") {
        r
    } else if let Some(r) = s.strip_prefix("http://github.com/") {
        r
    } else if let Some(r) = s.strip_prefix("github.com/") {
        r
    } else if s.contains("://") || s.contains('@') {
        return None;
    } else {
        s
    };
    let clean = rest.trim_end_matches(".git").trim_end_matches('/');
    let (owner, repo) = clean.split_once('/')?;
    if owner.is_empty()
        || repo.is_empty()
        || repo.contains('/')
        || owner.len() > 39
        || repo.len() > 100
        || owner.starts_with('-')
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || !repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || repo == "."
        || repo == ".."
    {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

pub(crate) fn local_git_remotes_command(dir: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "safe.bareRepository=explicit",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.https.allow=never",
        "-c",
        "protocol.ssh.allow=never",
        "-c",
        "protocol.git.allow=never",
        "-c",
        "core.sshCommand=false",
        "-C",
        dir,
        "remote",
        "-v",
    ])
    .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

/// Inspect `git remote -v` in `dir` and return unique `(remote_name, sanitized_url)` pairs.
fn read_local_git_remotes(dir: &str) -> Result<Vec<(String, String)>, String> {
    let output = local_git_remotes_command(dir)
        .output()
        .map_err(|e| format!("could not run git remote -v: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "not a git repository or could not read remotes ({})",
            stderr.trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(name), Some(raw_url)) = (parts.next(), parts.next()) else {
            continue;
        };
        let url = strip_url_userinfo(raw_url);
        let key = format!("{name}\0{url}");
        if seen.insert(key) {
            out.push((name.to_owned(), url));
        }
    }
    Ok(out)
}

fn filter_discovered_repos(
    mut payload: Value,
    query: Option<&str>,
    visibility: Option<&str>,
) -> Value {
    let q = query
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let vis = visibility.filter(|v| *v != "all");
    if q.is_none() && vis.is_none() {
        return payload;
    }
    if let Some(arr) = payload.get_mut("repos").and_then(Value::as_array_mut) {
        arr.retain(|item| {
            let is_private = item
                .get("private")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if vis == Some("public") && is_private {
                return false;
            }
            if vis == Some("private") && !is_private {
                return false;
            }
            if let Some(ref needle) = q {
                let full_name = item.get("full_name").and_then(Value::as_str).unwrap_or("");
                let lang = item.get("language").and_then(Value::as_str).unwrap_or("");
                let desc = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                return full_name.to_ascii_lowercase().contains(needle)
                    || lang.to_ascii_lowercase().contains(needle)
                    || desc.to_ascii_lowercase().contains(needle);
            }
            true
        });
    }
    payload
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches all repository/forge/schedule management actions"
)]
fn call_repos(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "repo_id",
            "repo",
            "repos",
            "github_repo_id",
            "account",
            "query",
            "visibility",
            "path",
            "auto_detect_local",
            "interval_secs",
            "spec_path",
            "forge_id",
            "forge_repo_path",
            "forge_repo_url",
            "schedule_id",
            "cron",
            "enabled",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    let interval_secs = u64_opt(args, "interval_secs")?;
    let spec_path = string_arg(args, "spec_path")?;
    let attach_opts = |obj: &mut Map<String, Value>| {
        if let Some(secs) = interval_secs {
            obj.insert("interval_secs".to_owned(), json!(secs));
        }
        if let Some(sp) = spec_path {
            obj.insert("spec_path".to_owned(), json!(sp));
        }
    };

    match action {
        "list" => api_call(cloud, "GET", "/v1/cloud/repos", None),
        "discover_github" | "list_github" => {
            let account = string_arg(args, "account")?
                .map(|s| s.trim().trim_start_matches('@').to_owned())
                .filter(|s| !s.is_empty());
            let query = string_arg(args, "query")?;
            let visibility = string_arg(args, "visibility")?;
            let q = build_query(&[("account", account)]);
            let discover_path = format!("/v1/cloud/github/discover{q}");
            let reply = cloud.request("GET", &discover_path, None, false)?;
            let payload = if reply.status == 404 {
                api_call(cloud, "GET", "/v1/cloud/github/repositories", None)?
            } else {
                parse_reply(&reply, &discover_path)?
            };
            Ok(filter_discovered_repos(payload, query, visibility))
        }
        "detect_local" => {
            let dir = string_arg(args, "path")?.unwrap_or(".");
            let (remotes_res, repos_res) = if Path::new(dir).is_dir() {
                thread::scope(|s| {
                    let repos_handle = s.spawn(|| api_call(cloud, "GET", "/v1/cloud/repos", None));
                    let remotes_res = read_local_git_remotes(dir);
                    let repos_res = repos_handle.join().unwrap_or_else(|_| {
                        Err("failed to fetch connected repositories".to_owned())
                    });
                    (remotes_res, repos_res)
                })
            } else {
                (read_local_git_remotes(dir), Err(String::new()))
            };
            let remotes = remotes_res?;
            let connected_map: std::collections::HashMap<String, String> = repos_res
                .ok()
                .and_then(|v| v.get("repos").cloned().or(Some(v)))
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|r| {
                    let name = r.get("full_name")?.as_str()?.to_ascii_lowercase();
                    let id = r.get("id")?.as_str()?.to_owned();
                    Some((name, id))
                })
                .collect();

            let mut remote_rows = Vec::new();
            let mut github_rows = Vec::new();
            let mut seen_gh = std::collections::HashSet::new();
            for (name, url) in remotes {
                let gh = normalize_github_repo(&url);
                if let Some(ref full_name) = gh
                    && seen_gh.insert(full_name.to_ascii_lowercase())
                {
                    let repo_id = connected_map.get(&full_name.to_ascii_lowercase()).cloned();
                    github_rows.push(json!({
                        "remote": name,
                        "full_name": full_name,
                        "url": url,
                        "connected": repo_id.is_some(),
                        "repo_id": repo_id,
                    }));
                }
                remote_rows.push(json!({
                    "remote": name,
                    "url": url,
                    "github_repo": gh,
                }));
            }
            Ok(json!({
                "workspace": dir,
                "remotes": remote_rows,
                "github_repos": github_rows,
            }))
        }
        "connect" => {
            if let Some(gid) = u64_opt(args, "github_repo_id")? {
                let mut body = Map::new();
                body.insert("github_repo_id".to_owned(), json!(gid));
                attach_opts(&mut body);
                return api_call(cloud, "POST", "/v1/cloud/repos", Some(&Value::Object(body)));
            }
            if let Some(batch) = string_array_opt(args, "repos")? {
                const MAX_CONNECT_BATCH: usize = 100;
                if batch.is_empty() {
                    return Err("`repos` must contain at least one repository".to_owned());
                }
                if batch.len() > MAX_CONNECT_BATCH {
                    return Err(format!(
                        "`repos` accepts at most {MAX_CONNECT_BATCH} repositories per call (got {})",
                        batch.len()
                    ));
                }
                let worker_count = batch.len().min(CONNECT_BATCH_CONCURRENCY);
                let next_idx = AtomicUsize::new(0);
                let mut outcomes: Vec<(usize, Result<Value, String>)> = if worker_count <= 1 {
                    let target = normalize_or_sanitize_repo(&batch[0]);
                    let mut body = Map::new();
                    body.insert("repo".to_owned(), json!(target));
                    attach_opts(&mut body);
                    vec![(
                        0,
                        api_call(cloud, "POST", "/v1/cloud/repos", Some(&Value::Object(body))),
                    )]
                } else {
                    let attach = &attach_opts;
                    thread::scope(|s| {
                        let handles: Vec<_> = (0..worker_count)
                            .map(|_| {
                                s.spawn(|| {
                                    let mut local = Vec::new();
                                    loop {
                                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                                        let Some(raw) = batch.get(idx) else {
                                            break;
                                        };
                                        let target = normalize_or_sanitize_repo(raw);
                                        let mut body = Map::new();
                                        body.insert("repo".to_owned(), json!(target));
                                        attach(&mut body);
                                        let res = api_call(
                                            cloud,
                                            "POST",
                                            "/v1/cloud/repos",
                                            Some(&Value::Object(body)),
                                        );
                                        local.push((idx, res));
                                    }
                                    local
                                })
                            })
                            .collect();
                        let mut all = Vec::with_capacity(batch.len());
                        for handle in handles {
                            if let Ok(part) = handle.join() {
                                all.extend(part);
                            }
                        }
                        all
                    })
                };
                outcomes.sort_by_key(|(idx, _)| *idx);
                let mut connected = Vec::new();
                let mut failed = Vec::new();
                for (idx, res) in outcomes {
                    match res {
                        Ok(val) => connected.push(val),
                        Err(err) => failed.push(json!({
                            "repo": strip_url_userinfo(&batch[idx]),
                            "error": err,
                        })),
                    }
                }
                return Ok(json!({ "connected": connected, "failed": failed }));
            }
            let target_repo = if bool_opt(args, "auto_detect_local")?.unwrap_or(false) {
                let dir = string_arg(args, "path")?.unwrap_or(".");
                let remotes = read_local_git_remotes(dir)?;
                remotes
                    .iter()
                    .find(|(name, _)| name == "origin")
                    .and_then(|(_, url)| normalize_github_repo(url))
                    .or_else(|| {
                        remotes
                            .iter()
                            .find_map(|(_, url)| normalize_github_repo(url))
                    })
                    .ok_or_else(|| {
                        format!("no GitHub git remote found in `{dir}`; pass `repo` explicitly")
                    })?
            } else {
                let raw = required_arg(args, "repo")?;
                normalize_or_sanitize_repo(raw)
            };
            let mut body = Map::new();
            body.insert("repo".to_owned(), json!(target_repo));
            attach_opts(&mut body);
            api_call(cloud, "POST", "/v1/cloud/repos", Some(&Value::Object(body)))
        }
        "connect_all_github" => {
            if spec_path.is_some() {
                return Err(
                    "`spec_path` names one repository's file and cannot be used with `connect_all_github`"
                        .to_owned(),
                );
            }
            let mut body = Map::new();
            body.insert("connect_all".to_owned(), json!(true));
            if let Some(secs) = interval_secs {
                body.insert("interval_secs".to_owned(), json!(secs));
            }
            api_call(cloud, "POST", "/v1/cloud/repos", Some(&Value::Object(body)))
        }
        "disconnect" => {
            let (raw_id, repo_name) = resolve_repo_target(args, cloud)?;
            let id = encode_segment(&raw_id, "repo_id")?;
            let reply = api_call(cloud, "DELETE", &format!("/v1/cloud/repos/{id}"), None)?;
            let mut out = match reply {
                Value::Object(map) => map,
                other => {
                    let mut map = Map::new();
                    map.insert("response".to_owned(), other);
                    map
                }
            };
            out.insert("disconnected".to_owned(), Value::Bool(true));
            out.insert("repo_id".to_owned(), Value::String(raw_id));
            if let Some(name) = repo_name {
                out.insert("repo".to_owned(), Value::String(name));
            }
            Ok(Value::Object(out))
        }
        "insight" => {
            let (raw_id, _) = resolve_repo_target(args, cloud)?;
            let id = encode_segment(&raw_id, "repo_id")?;
            api_call(cloud, "GET", &format!("/v1/cloud/repos/{id}/insight"), None)
        }
        "scan" => {
            let (raw_id, _) = resolve_repo_target(args, cloud)?;
            let id = encode_segment(&raw_id, "repo_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/repos/{id}/scan"),
                Some(&json!({})),
            )
        }
        "list_forges" => api_call(cloud, "GET", "/v1/cloud/forges", None),
        "list_forge_repos" => {
            let id = encode_segment(required_arg(args, "forge_id")?, "forge_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/forges/{id}/repositories"),
                None,
            )
        }
        "connect_forge_repo" => {
            let id = encode_segment(required_arg(args, "forge_id")?, "forge_id")?;
            let body = if let Some(path) = string_arg(args, "forge_repo_path")? {
                json!({"path": path})
            } else if let Some(url) = string_arg(args, "forge_repo_url")? {
                json!({"url": url})
            } else {
                return Err("`forge_repo_path` or `forge_repo_url` is required".to_owned());
            };
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/forges/{id}/repos"),
                Some(&body),
            )
        }
        "list_schedules" => api_call(cloud, "GET", "/v1/cloud/schedules", None),
        "create_schedule" => {
            let repo_id = required_arg(args, "repo_id")?;
            let cron = required_arg(args, "cron")?;
            api_call(
                cloud,
                "POST",
                "/v1/cloud/schedules",
                Some(&json!({"repo_id": repo_id, "cron": cron})),
            )
        }
        "toggle_schedule" => {
            let id = encode_segment(required_arg(args, "schedule_id")?, "schedule_id")?;
            let enabled = bool_opt(args, "enabled")?
                .ok_or_else(|| "`enabled` (true/false) is required".to_owned())?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/schedules/{id}"),
                Some(&json!({"enabled": enabled})),
            )
        }
        "delete_schedule" => {
            let id = encode_segment(required_arg(args, "schedule_id")?, "schedule_id")?;
            api_call(cloud, "DELETE", &format!("/v1/cloud/schedules/{id}"), None)
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

fn call_findings(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "finding_id",
            "status",
            "severity",
            "kind",
            "repo_id",
            "before",
            "limit",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    match action {
        "list" => {
            let q = build_query(&[
                ("status", string_arg(args, "status")?.map(ToOwned::to_owned)),
                (
                    "severity",
                    string_arg(args, "severity")?.map(ToOwned::to_owned),
                ),
                ("kind", string_arg(args, "kind")?.map(ToOwned::to_owned)),
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("before", string_arg(args, "before")?.map(ToOwned::to_owned)),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/findings{q}"), None)
        }
        "fix" => {
            let id = encode_segment(required_arg(args, "finding_id")?, "finding_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/findings/{id}/fix"),
                Some(&json!({})),
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches all PR review/gate/merge/audit flow actions"
)]
fn call_prs(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "pr_id",
            "repo_id",
            "reason",
            "diff",
            "pr_number",
            "head_sha",
            "post_check",
            "toml",
            "at",
            "fixes",
            "before",
            "limit",
            "expect_seq",
            "expect_hash",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    match action {
        "list" => api_call(cloud, "GET", "/v1/cloud/flow/prs", None),
        "get" => {
            let id = encode_segment(required_arg(args, "pr_id")?, "pr_id")?;
            api_call(cloud, "GET", &format!("/v1/cloud/flow/prs/{id}"), None)
        }
        "evaluate" => {
            let id = encode_segment(required_arg(args, "pr_id")?, "pr_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/prs/{id}/evaluate"),
                Some(&json!({"execute": false})),
            )
        }
        "merge" => {
            let id = encode_segment(required_arg(args, "pr_id")?, "pr_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/prs/{id}/evaluate"),
                Some(&json!({"execute": true})),
            )
        }
        "revert" => {
            let id = encode_segment(required_arg(args, "pr_id")?, "pr_id")?;
            let mut body = Map::new();
            if let Some(r) = string_arg(args, "reason")? {
                body.insert("reason".to_owned(), Value::String(r.to_owned()));
            }
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/prs/{id}/revert"),
                Some(&Value::Object(body)),
            )
        }
        "gate" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            let mut body = Map::new();
            if let Some(diff) = string_arg(args, "diff")? {
                body.insert("diff".to_owned(), Value::String(diff.to_owned()));
            }
            if let Some(n) = u64_opt(args, "pr_number")? {
                body.insert("pr_number".to_owned(), json!(n));
            }
            if let Some(sha) = string_arg(args, "head_sha")? {
                body.insert("head_sha".to_owned(), Value::String(sha.to_owned()));
            }
            if let Some(pc) = bool_opt(args, "post_check")? {
                body.insert("post_check".to_owned(), Value::Bool(pc));
            }
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/repos/{repo_id}/gate"),
                Some(&Value::Object(body)),
            )
        }
        "gate_runs" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/flow/repos/{repo_id}/gate-runs"),
                None,
            )
        }
        "merges" => {
            let q = build_query(&[
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/flow/merges{q}"), None)
        }
        "config" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/flow/repos/{repo_id}/config"),
                None,
            )
        }
        "validate_config" => {
            let repo_id = required_arg(args, "repo_id")?;
            let toml = required_arg(args, "toml")?;
            api_call(
                cloud,
                "POST",
                "/v1/cloud/flow/config/validate",
                Some(&json!({"repo_id": repo_id, "toml": toml})),
            )
        }
        "window" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            let q = build_query(&[("at", string_arg(args, "at")?.map(ToOwned::to_owned))]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/flow/repos/{repo_id}/window{q}"),
                None,
            )
        }
        "pause_status" => api_call(cloud, "GET", "/v1/cloud/flow/pause", None),
        "caps" => {
            let q = build_query(&[(
                "repo_id",
                string_arg(args, "repo_id")?.map(ToOwned::to_owned),
            )]);
            api_call(cloud, "GET", &format!("/v1/cloud/flow/caps{q}"), None)
        }
        "link_repo" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/repos/{repo_id}/link"),
                Some(&json!({})),
            )
        }
        "shadow_run" => {
            let repo_id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/flow/repos/{repo_id}/shadow/run"),
                Some(&json!({})),
            )
        }
        "plan_batches" => {
            let fixes = match args.get("fixes") {
                Some(Value::Array(arr)) => Value::Array(arr.clone()),
                _ => return Err("`fixes` array is required for action=\"plan_batches\"".to_owned()),
            };
            let mut body = Map::new();
            body.insert("fixes".to_owned(), fixes);
            if let Some(at) = string_arg(args, "at")? {
                body.insert("at".to_owned(), Value::String(at.to_owned()));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/flow/batches/plan",
                Some(&Value::Object(body)),
            )
        }
        "audit" => {
            let q = build_query(&[
                ("before", u64_opt(args, "before")?.map(|n| n.to_string())),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/flow/audit{q}"), None)
        }
        "verify_audit" => {
            let q = build_query(&[
                (
                    "expect_seq",
                    u64_opt(args, "expect_seq")?.map(|n| n.to_string()),
                ),
                (
                    "expect_hash",
                    string_arg(args, "expect_hash")?.map(ToOwned::to_owned),
                ),
            ]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/flow/audit/verify{q}"),
                None,
            )
        }
        "policy_changes" => {
            let q = build_query(&[
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/flow/policy/changes{q}"),
                None,
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

fn call_commits(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(args, &["action", "repo_id", "branch", "before", "limit"])?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    match action {
        "list" => {
            let q = build_query(&[
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("branch", string_arg(args, "branch")?.map(ToOwned::to_owned)),
                ("before", string_arg(args, "before")?.map(ToOwned::to_owned)),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/commits{q}"), None)
        }
        "tracking" => api_call(cloud, "GET", "/v1/cloud/agents/tracking", None),
        other => Err(format!("unknown action `{other}`")),
    }
}

fn call_runs(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "run_id",
            "action_id",
            "automation_id",
            "repo_id",
            "status",
            "before",
            "limit",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list");
    match action {
        "list" => {
            let q = build_query(&[
                (
                    "automation_id",
                    string_arg(args, "automation_id")?.map(ToOwned::to_owned),
                ),
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("status", string_arg(args, "status")?.map(ToOwned::to_owned)),
                ("before", string_arg(args, "before")?.map(ToOwned::to_owned)),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/runs{q}"), None)
        }
        "get" => {
            let id = encode_segment(required_arg(args, "run_id")?, "run_id")?;
            api_call(cloud, "GET", &format!("/v1/cloud/agents/runs/{id}"), None)
        }
        "cancel" => {
            let id = encode_segment(required_arg(args, "run_id")?, "run_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/runs/{id}/cancel"),
                Some(&json!({})),
            )
        }
        "get_action" => {
            let id = encode_segment(required_arg(args, "action_id")?, "action_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/agents/actions/{id}"),
                None,
            )
        }
        "automations" => api_call(cloud, "GET", "/v1/cloud/agents/automations", None),
        "recipes" => api_call(cloud, "GET", "/v1/cloud/agents/recipes", None),
        other => Err(format!("unknown action `{other}`")),
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per chat action")]
fn call_chat(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "thread_id",
            "title",
            "content",
            "source",
            "context",
            "before",
            "limit",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list_threads");
    match action {
        "list_threads" => {
            let q = build_query(&[
                ("before", string_arg(args, "before")?.map(ToOwned::to_owned)),
                (
                    "limit",
                    Some(u64_opt(args, "limit")?.unwrap_or(50).to_string()),
                ),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/threads{q}"), None)
        }
        "create_thread" => {
            let mut body = Map::new();
            if let Some(title) = string_arg(args, "title")? {
                body.insert("title".to_owned(), Value::String(title.to_owned()));
            }
            if let Some(ctx) = object_opt(args, "context")? {
                body.insert("context".to_owned(), Value::Object(ctx.clone()));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/agents/threads",
                Some(&Value::Object(body)),
            )
        }
        "get_thread" => {
            let id = encode_segment(required_arg(args, "thread_id")?, "thread_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/agents/threads/{id}"),
                None,
            )
        }
        "rename_thread" => {
            let id = encode_segment(required_arg(args, "thread_id")?, "thread_id")?;
            let title = required_arg(args, "title")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/agents/threads/{id}"),
                Some(&json!({"title": title})),
            )
        }
        "delete_thread" => {
            let id = encode_segment(required_arg(args, "thread_id")?, "thread_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/threads/{id}"),
                None,
            )
        }
        "stop_thread" => {
            let id = encode_segment(required_arg(args, "thread_id")?, "thread_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/threads/{id}/stop"),
                Some(&json!({})),
            )
        }
        "send_message" => {
            let id = encode_segment(required_arg(args, "thread_id")?, "thread_id")?;
            let content = required_arg(args, "content")?;
            let mut body = Map::new();
            body.insert("content".to_owned(), Value::String(content.to_owned()));
            if let Some(source) = string_arg(args, "source")? {
                body.insert("source".to_owned(), Value::String(source.to_owned()));
            }
            if let Some(ctx) = object_opt(args, "context")? {
                body.insert("context".to_owned(), Value::Object(ctx.clone()));
            }
            let path = format!("/v1/cloud/agents/threads/{id}/messages");
            let reply = cloud.request("POST", &path, Some(&Value::Object(body)), true)?;
            if !(200..300).contains(&reply.status) {
                return parse_reply(&reply, &path);
            }
            if reply.body.trim_start().starts_with('{') {
                parse_reply(&reply, &path)
            } else {
                Ok(parse_chat_sse(&reply.body))
            }
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one match arm per codebase-audit action"
)]
fn call_codebase_audit(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "team_id",
            "repo_id",
            "git_ref",
            "scope_path",
            "full_rescan",
            "stale_only",
            "path",
            "content",
            "repo_full_name",
            "limit",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("overview");
    match action {
        "overview" => {
            let q = build_query(&[(
                "team_id",
                string_arg(args, "team_id")?.map(ToOwned::to_owned),
            )]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/agents/audit/overview{q}"),
                None,
            )
        }
        "list_codebases" => api_call(cloud, "GET", "/v1/cloud/agents/audit/codebases", None),
        "get_codebase" => {
            let id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/agents/audit/codebases/{id}"),
                None,
            )
        }
        "scan_codebase" => {
            let id = encode_segment(required_arg(args, "repo_id")?, "repo_id")?;
            let mut body = Map::new();
            if let Some(r) = string_arg(args, "git_ref")? {
                if r.trim().is_empty() {
                    return Err("`git_ref` is empty: give a branch, tag, or commit SHA".to_owned());
                }
                body.insert("git_ref".to_owned(), Value::String(r.to_owned()));
            }
            if let Some(sp) = string_arg(args, "scope_path")? {
                // The server reads a blank path as none and scans the whole repository.
                if sp.trim().is_empty() {
                    return Err(
                        "`scope_path` is empty: give a directory in the repository".to_owned()
                    );
                }
                body.insert("scope_path".to_owned(), Value::String(sp.to_owned()));
            }
            if bool_arg(args, "full_rescan")? {
                body.insert("full_rescan".to_owned(), Value::Bool(true));
            }
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/audit/codebases/{id}/scan"),
                Some(&Value::Object(body)),
            )
        }
        "scan_all" => {
            let mut body = Map::new();
            if bool_arg(args, "full_rescan")? {
                body.insert("full_rescan".to_owned(), Value::Bool(true));
            }
            if bool_arg(args, "stale_only")? {
                body.insert("stale_only".to_owned(), Value::Bool(true));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/agents/audit/scan-all",
                Some(&Value::Object(body)),
            )
        }
        "list_scans" => {
            let q = build_query(&[
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("limit", u64_opt(args, "limit")?.map(|n| n.to_string())),
            ]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/agents/audit/scans{q}"),
                None,
            )
        }
        "scan_snippet" => {
            let path = required_arg(args, "path")?;
            validate_clean_rel_path(path, "path", false)?;
            let content = required_arg(args, "content")?;
            if content.len() > MAX_CHANGESET_FIELD_BYTES {
                return Err(format!(
                    "`content` exceeds maximum size of {MAX_CHANGESET_FIELD_BYTES} bytes (256 KiB)"
                ));
            }
            let mut body = Map::new();
            body.insert("path".to_owned(), Value::String(path.to_owned()));
            body.insert("content".to_owned(), Value::String(content.to_owned()));
            if let Some(repo) = string_arg(args, "repo_full_name")? {
                body.insert("repo_full_name".to_owned(), Value::String(repo.to_owned()));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/agents/audit/scan",
                Some(&Value::Object(body)),
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

const MAX_INTELLIGENCE_PATHS: usize = 50;
const MAX_CHANGESET_FILES: usize = 100;
const MAX_CHANGESET_FIELD_BYTES: usize = 256 * 1024;
const MAX_CHANGESET_TOTAL_BYTES: usize = 768 * 1024;
const MAX_PATH_BYTES: usize = 512;

fn has_unsafe_char(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || crate::hidden(c))
}

fn validate_token_id(val: &str, key: &str, max_len: usize) -> Result<(), String> {
    if val.is_empty()
        || val.len() > max_len
        || val
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::hidden(c))
    {
        return Err(format!(
            "`{key}` must be 1..={max_len} bytes with no whitespace, control, or hidden Unicode characters"
        ));
    }
    Ok(())
}

fn validate_clean_rel_path(path: &str, label: &str, reject_comma: bool) -> Result<(), String> {
    if path.is_empty() || path.trim() != path {
        return Err(format!(
            "`{label}` entries must be non-empty without leading or trailing whitespace"
        ));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(format!(
            "`{label}` exceeds maximum path length of {MAX_PATH_BYTES} bytes"
        ));
    }
    if has_unsafe_char(path) {
        return Err(format!(
            "`{label}` must not contain control or hidden Unicode characters"
        ));
    }
    if reject_comma && path.contains(',') {
        return Err(format!("`{label}` must not contain commas"));
    }
    let bytes = path.as_bytes();
    let has_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if path.contains('\\') || path.starts_with('/') || path.ends_with('/') || has_drive {
        return Err(format!(
            "`{label}` must be a clean relative POSIX path (no leading/trailing `/`, `\\`, or drive prefix)"
        ));
    }
    if path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!(
            "`{label}` must not contain empty, `.`, or `..` path segments"
        ));
    }
    Ok(())
}

fn call_repo_intelligence(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(args, &["repo_id", "paths"])?;
    let raw_id = required_arg(args, "repo_id")?;
    if has_unsafe_char(raw_id) || raw_id.chars().any(char::is_whitespace) {
        return Err("`repo_id` is not a valid identifier".to_owned());
    }
    let id = encode_segment(raw_id, "repo_id")?;
    let paths_csv = match args.get("paths") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            if items.len() > MAX_INTELLIGENCE_PATHS {
                return Err(format!(
                    "`paths` accepts at most {MAX_INTELLIGENCE_PATHS} entries"
                ));
            }
            let mut validated = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "every entry in `paths` must be a string".to_owned())?;
                validate_clean_rel_path(s, "paths", true)?;
                validated.push(s);
            }
            (!validated.is_empty()).then(|| validated.join(","))
        }
        Some(_) => return Err("`paths` must be an array of strings".to_owned()),
    };
    let q = build_query(&[("paths", paths_csv)]);
    api_call(
        cloud,
        "GET",
        &format!("/v1/cloud/agents/audit/codebases/{id}/intelligence{q}"),
        None,
    )
}

fn optional_text_field(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

fn add_content_budget(len: usize, label: &str, total_bytes: &mut usize) -> Result<(), String> {
    if len > MAX_CHANGESET_FIELD_BYTES {
        return Err(format!(
            "`{label}` exceeds maximum size of {MAX_CHANGESET_FIELD_BYTES} bytes (256 KiB)"
        ));
    }
    *total_bytes = total_bytes.saturating_add(len);
    if *total_bytes > MAX_CHANGESET_TOTAL_BYTES {
        return Err(format!(
            "cumulative changeset content exceeds maximum of {MAX_CHANGESET_TOTAL_BYTES} bytes (768 KiB)"
        ));
    }
    Ok(())
}

fn validate_changeset_files(args: &Args, total_bytes: &mut usize) -> Result<Vec<Value>, String> {
    const ALLOWED_FILE_KEYS: &[&str] = &[
        "path",
        "status",
        "previous_path",
        "blob_sha",
        "base_content",
        "target_content",
        "head_content",
    ];
    let Some(Value::Array(items)) = args.get("files") else {
        return Err("`files` is required and must be a non-empty array of file objects".to_owned());
    };
    if items.is_empty() || items.len() > MAX_CHANGESET_FILES {
        return Err(format!(
            "`files` must contain between 1 and {MAX_CHANGESET_FILES} entries"
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("`files[{idx}]` must be a JSON object"));
        };
        check_keys(obj, ALLOWED_FILE_KEYS).map_err(|e| format!("`files[{idx}]`: {e}"))?;
        let path = required_arg(obj, "path").map_err(|e| format!("`files[{idx}]`: {e}"))?;
        validate_clean_rel_path(path, &format!("files[{idx}].path"), false)?;
        let mut entry = Map::new();
        entry.insert("path".to_owned(), Value::String(path.to_owned()));
        if let Some(status) =
            string_arg(obj, "status").map_err(|e| format!("`files[{idx}]`: {e}"))?
        {
            if !matches!(status, "added" | "modified" | "deleted" | "renamed") {
                return Err(format!(
                    "`files[{idx}].status` must be added, modified, deleted, or renamed, not `{status}`"
                ));
            }
            entry.insert("status".to_owned(), Value::String(status.to_owned()));
        }
        if let Some(prev) =
            string_arg(obj, "previous_path").map_err(|e| format!("`files[{idx}]`: {e}"))?
        {
            validate_clean_rel_path(prev, &format!("files[{idx}].previous_path"), false)?;
            entry.insert("previous_path".to_owned(), Value::String(prev.to_owned()));
        }
        if let Some(sha) =
            string_arg(obj, "blob_sha").map_err(|e| format!("`files[{idx}]`: {e}"))?
        {
            validate_token_id(sha, &format!("files[{idx}].blob_sha"), 128)?;
            entry.insert("blob_sha".to_owned(), Value::String(sha.to_owned()));
        }
        for key in ["base_content", "target_content", "head_content"] {
            if let Some(text) =
                optional_text_field(obj, key).map_err(|e| format!("`files[{idx}]`: {e}"))?
            {
                add_content_budget(text.len(), &format!("files[{idx}].{key}"), total_bytes)?;
                entry.insert(key.to_owned(), Value::String(text));
            }
        }
        out.push(Value::Object(entry));
    }
    Ok(out)
}

fn validate_spec_diff(args: &Args, total_bytes: &mut usize) -> Result<Option<Value>, String> {
    let Some(obj) = object_opt(args, "spec_diff")? else {
        return Ok(None);
    };
    check_keys(obj, &["format", "from", "to"]).map_err(|e| format!("`spec_diff`: {e}"))?;
    let format = required_arg(obj, "format").map_err(|e| format!("`spec_diff`: {e}"))?;
    if !matches!(format, "openapi" | "graphql") {
        return Err(format!(
            "`spec_diff.format` must be openapi or graphql, not `{format}`"
        ));
    }
    let from = required_arg(obj, "from").map_err(|e| format!("`spec_diff`: {e}"))?;
    let to = required_arg(obj, "to").map_err(|e| format!("`spec_diff`: {e}"))?;
    add_content_budget(from.len(), "spec_diff.from", total_bytes)?;
    add_content_budget(to.len(), "spec_diff.to", total_bytes)?;
    Ok(Some(json!({
        "format": format,
        "from": from,
        "to": to,
    })))
}

fn parse_changeset_gate_reply(reply: &CloudReply) -> Result<Value, String> {
    if !(200..300).contains(&reply.status) {
        return parse_reply(reply, "/v1/cloud/agents/audit/changeset");
    }
    let parsed: Value = serde_json::from_str(&reply.body)
        .map_err(|_| "changeset gate returned a non-JSON response (failing closed)".to_owned())?;
    let Value::Object(mut obj) = parsed else {
        return Err(
            "changeset gate returned a non-object JSON response (failing closed)".to_owned(),
        );
    };
    let blocked_opt = match obj.get("blocked") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(
                "changeset gate response has non-boolean `blocked` field (failing closed)"
                    .to_owned(),
            );
        }
    };
    let verdict_opt = match obj.get("verdict") {
        None => None,
        Some(Value::String(s)) if matches!(s.as_str(), "pass" | "warn" | "block") => {
            Some(s.clone())
        }
        Some(_) => {
            return Err(
                "changeset gate response has unrecognized `verdict` (expected pass, warn, or block; failing closed)"
                    .to_owned(),
            );
        }
    };
    if blocked_opt.is_none() && verdict_opt.is_none() {
        return Err(
            "changeset gate response missing required `blocked` boolean or `verdict` field (failing closed)"
                .to_owned(),
        );
    }
    if (blocked_opt == Some(false) && verdict_opt.as_deref() == Some("block"))
        || (blocked_opt == Some(true) && verdict_opt.as_deref() == Some("pass"))
    {
        return Err(
            "changeset gate response has contradictory `blocked` and `verdict` fields (failing closed)"
                .to_owned(),
        );
    }
    let blocked = blocked_opt.unwrap_or_else(|| verdict_opt.as_deref() == Some("block"));
    obj.insert("blocked".to_owned(), Value::Bool(blocked));
    obj.insert(
        "gate".to_owned(),
        Value::String(if blocked { "fail" } else { "pass" }.to_owned()),
    );
    Ok(Value::Object(obj))
}

fn call_changeset_gate(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "repo_id",
            "vcs_kind",
            "changeset_id",
            "base_ref",
            "head_ref",
            "files",
            "spec_diff",
            "dry_run",
        ],
    )?;
    let changeset_id = required_arg(args, "changeset_id")?;
    validate_token_id(changeset_id, "changeset_id", 128)?;
    let vcs_kind = string_arg(args, "vcs_kind")?.unwrap_or("git");
    if !matches!(vcs_kind, "git" | "jj" | "scion" | "perforce" | "custom") {
        return Err(format!(
            "`vcs_kind` must be git, jj, scion, perforce, or custom, not `{vcs_kind}`"
        ));
    }
    let dry_run = bool_opt(args, "dry_run")?.unwrap_or(true);
    let mut body = Map::new();
    if let Some(repo_id) = string_arg(args, "repo_id")? {
        validate_token_id(repo_id, "repo_id", 128)?;
        let _ = encode_segment(repo_id, "repo_id")?;
        body.insert("repo_id".to_owned(), Value::String(repo_id.to_owned()));
    }
    body.insert("vcs_kind".to_owned(), Value::String(vcs_kind.to_owned()));
    body.insert(
        "changeset_id".to_owned(),
        Value::String(changeset_id.to_owned()),
    );
    for key in ["base_ref", "head_ref"] {
        if let Some(r) = string_arg(args, key)? {
            validate_token_id(r, key, 255)?;
            body.insert(key.to_owned(), Value::String(r.to_owned()));
        }
    }
    let mut total_bytes = 0usize;
    let files = validate_changeset_files(args, &mut total_bytes)?;
    body.insert("files".to_owned(), Value::Array(files));
    if let Some(spec_diff) = validate_spec_diff(args, &mut total_bytes)? {
        body.insert("spec_diff".to_owned(), spec_diff);
    }
    body.insert("dry_run".to_owned(), Value::Bool(dry_run));

    let reply = cloud.request(
        "POST",
        "/v1/cloud/agents/audit/changeset",
        Some(&Value::Object(body)),
        false,
    )?;
    parse_changeset_gate_reply(&reply)
}

#[allow(clippy::too_many_lines, reason = "one arm per teams action")]
fn call_teams_and_requests(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "team_id",
            "member_id",
            "area_id",
            "request_id",
            "link_id",
            "status",
            "payload",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list_teams");
    let body_val = || -> Result<Value, String> {
        let obj = object_opt(args, "payload")?
            .ok_or_else(|| format!("`payload` object is required for action=\"{action}\""))?;
        Ok(Value::Object(obj.clone()))
    };
    match action {
        "list_teams" => api_call(cloud, "GET", "/v1/cloud/agents/teams", None),
        "create_team" => api_call(cloud, "POST", "/v1/cloud/agents/teams", Some(&body_val()?)),
        "update_team" => {
            let id = encode_segment(required_arg(args, "team_id")?, "team_id")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/agents/teams/{id}"),
                Some(&body_val()?),
            )
        }
        "delete_team" => {
            let id = encode_segment(required_arg(args, "team_id")?, "team_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/teams/{id}"),
                None,
            )
        }
        "add_team_member" => {
            let id = encode_segment(required_arg(args, "team_id")?, "team_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/teams/{id}/members"),
                Some(&body_val()?),
            )
        }
        "remove_team_member" => {
            let tid = encode_segment(required_arg(args, "team_id")?, "team_id")?;
            let mid = encode_segment(required_arg(args, "member_id")?, "member_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/teams/{tid}/members/{mid}"),
                None,
            )
        }
        "list_areas" => {
            let q = build_query(&[(
                "team_id",
                string_arg(args, "team_id")?.map(ToOwned::to_owned),
            )]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/areas{q}"), None)
        }
        "create_area" => api_call(cloud, "POST", "/v1/cloud/agents/areas", Some(&body_val()?)),
        "update_area" => {
            let id = encode_segment(required_arg(args, "area_id")?, "area_id")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/agents/areas/{id}"),
                Some(&body_val()?),
            )
        }
        "delete_area" => {
            let id = encode_segment(required_arg(args, "area_id")?, "area_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/areas/{id}"),
                None,
            )
        }
        "list_requests" => {
            let q = build_query(&[
                (
                    "team_id",
                    string_arg(args, "team_id")?.map(ToOwned::to_owned),
                ),
                (
                    "area_id",
                    string_arg(args, "area_id")?.map(ToOwned::to_owned),
                ),
                ("status", string_arg(args, "status")?.map(ToOwned::to_owned)),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/agents/requests{q}"), None)
        }
        "create_request" => api_call(
            cloud,
            "POST",
            "/v1/cloud/agents/requests",
            Some(&body_val()?),
        ),
        "update_request" => {
            let id = encode_segment(required_arg(args, "request_id")?, "request_id")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/agents/requests/{id}"),
                Some(&body_val()?),
            )
        }
        "delete_request" => {
            let id = encode_segment(required_arg(args, "request_id")?, "request_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/requests/{id}"),
                None,
            )
        }
        "link_request" => {
            let id = encode_segment(required_arg(args, "request_id")?, "request_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/agents/requests/{id}/links"),
                Some(&body_val()?),
            )
        }
        "unlink_request" => {
            let rid = encode_segment(required_arg(args, "request_id")?, "request_id")?;
            let lid = encode_segment(required_arg(args, "link_id")?, "link_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/agents/requests/{rid}/links/{lid}"),
                None,
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches all tracker, dependency-link, and vendor-upgrade PR actions"
)]
fn call_trackers(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &[
            "action",
            "tracker_id",
            "relation_id",
            "upgrade_pr_id",
            "repo_id",
            "detection_id",
            "repo",
            "repos",
            "q",
            "vendor",
            "ecosystem",
            "status",
            "linked_only",
            "limit",
            "offset",
            "package_names",
            "openapi_paths",
            "graphql_paths",
            "changelog_paths",
            "interval_secs",
            "enabled",
            "auto_open_pr",
            "auto_pr_enabled",
            "pr_mode",
            "conditions",
            "apply",
            "verdict",
        ],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("overview");
    match action {
        "overview" => api_call(cloud, "GET", "/v1/cloud/trackers/overview", None),
        "list" => {
            let q = build_query(&[
                ("q", string_arg(args, "q")?.map(ToOwned::to_owned)),
                ("vendor", string_arg(args, "vendor")?.map(ToOwned::to_owned)),
                (
                    "ecosystem",
                    string_arg(args, "ecosystem")?.map(ToOwned::to_owned),
                ),
                ("status", string_arg(args, "status")?.map(ToOwned::to_owned)),
                (
                    "linked_only",
                    bool_opt(args, "linked_only")?.map(|b| b.to_string()),
                ),
                ("limit", u64_opt(args, "limit")?.map(|n| n.to_string())),
                ("offset", u64_opt(args, "offset")?.map(|n| n.to_string())),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/trackers{q}"), None)
        }
        "get" => {
            let id = encode_segment(required_arg(args, "tracker_id")?, "tracker_id")?;
            api_call(cloud, "GET", &format!("/v1/cloud/trackers/{id}"), None)
        }
        "add" => {
            let repo = required_arg(args, "repo")?;
            let mut body = Map::new();
            body.insert("repo".to_owned(), Value::String(repo.to_owned()));
            for key in ["vendor", "ecosystem"] {
                if let Some(v) = string_arg(args, key)? {
                    body.insert(key.to_owned(), Value::String(v.to_owned()));
                }
            }
            for key in [
                "package_names",
                "openapi_paths",
                "graphql_paths",
                "changelog_paths",
            ] {
                if let Some(arr) = string_array_opt(args, key)? {
                    body.insert(key.to_owned(), json!(arr));
                }
            }
            if let Some(secs) = u64_opt(args, "interval_secs")? {
                body.insert("interval_secs".to_owned(), json!(secs));
            }
            if let Some(auto_pr) = bool_opt(args, "auto_open_pr")? {
                body.insert("auto_open_pr".to_owned(), Value::Bool(auto_pr));
            }
            if let Some(mode) = string_arg(args, "pr_mode")? {
                if !matches!(mode, "auto" | "draft" | "alert_only") {
                    return Err(format!(
                        "`pr_mode` for add must be auto, draft, or alert_only, not `{mode}`"
                    ));
                }
                body.insert("pr_mode".to_owned(), Value::String(mode.to_owned()));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/trackers",
                Some(&Value::Object(body)),
            )
        }
        "bulk_add" => {
            let repos = string_array_opt(args, "repos")?
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    "`repos` must be a non-empty array of repository strings".to_owned()
                })?;
            let mut body = Map::new();
            body.insert("repos".to_owned(), json!(repos));
            if let Some(v) = string_arg(args, "vendor")? {
                body.insert("vendor".to_owned(), Value::String(v.to_owned()));
            }
            if let Some(auto_pr) = bool_opt(args, "auto_open_pr")? {
                body.insert("auto_open_pr".to_owned(), Value::Bool(auto_pr));
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/trackers/bulk",
                Some(&Value::Object(body)),
            )
        }
        "delete" => {
            let id = encode_segment(required_arg(args, "tracker_id")?, "tracker_id")?;
            api_call(cloud, "DELETE", &format!("/v1/cloud/trackers/{id}"), None)
        }
        "update_conditions" => {
            let id = encode_segment(required_arg(args, "tracker_id")?, "tracker_id")?;
            let mut body = Map::new();
            if let Some(enabled) = bool_opt(args, "enabled")? {
                body.insert("enabled".to_owned(), Value::Bool(enabled));
            }
            if let Some(auto_pr) = bool_opt(args, "auto_open_pr")? {
                body.insert("auto_open_pr".to_owned(), Value::Bool(auto_pr));
            }
            if let Some(mode) = string_arg(args, "pr_mode")? {
                if !matches!(mode, "auto" | "draft" | "alert_only") {
                    return Err(format!(
                        "`pr_mode` for update_conditions must be auto, draft, or alert_only, not `{mode}`"
                    ));
                }
                body.insert("pr_mode".to_owned(), Value::String(mode.to_owned()));
            }
            if let Some(cond) = object_opt(args, "conditions")? {
                body.insert("conditions".to_owned(), Value::Object(cond.clone()));
            }
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/trackers/{id}/conditions"),
                Some(&Value::Object(body)),
            )
        }
        "evaluate" => {
            let id = encode_segment(required_arg(args, "tracker_id")?, "tracker_id")?;
            let apply = bool_arg(args, "apply")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/trackers/{id}/evaluate"),
                Some(&json!({"apply": apply})),
            )
        }
        "ping" => {
            let id = encode_segment(required_arg(args, "tracker_id")?, "tracker_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/trackers/{id}/ping"),
                Some(&json!({})),
            )
        }
        "sync" => api_call(cloud, "POST", "/v1/cloud/trackers/sync", Some(&json!({}))),
        "list_relations" => {
            let q = build_query(&[
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("vendor", string_arg(args, "vendor")?.map(ToOwned::to_owned)),
                (
                    "tracker_id",
                    string_arg(args, "tracker_id")?.map(ToOwned::to_owned),
                ),
            ]);
            api_call(
                cloud,
                "GET",
                &format!("/v1/cloud/trackers/relations{q}"),
                None,
            )
        }
        "update_relation" => {
            let id = encode_segment(required_arg(args, "relation_id")?, "relation_id")?;
            let mut body = Map::new();
            if let Some(enabled) = bool_opt(args, "auto_pr_enabled")? {
                body.insert("auto_pr_enabled".to_owned(), Value::Bool(enabled));
            }
            if let Some(mode) = string_arg(args, "pr_mode")? {
                match mode {
                    "follow" => {
                        body.insert("pr_mode".to_owned(), Value::Null);
                    }
                    "auto" | "draft" | "alert_only" => {
                        body.insert("pr_mode".to_owned(), Value::String(mode.to_owned()));
                    }
                    other => {
                        return Err(format!(
                            "`pr_mode` for update_relation must be auto, draft, alert_only, or follow, not `{other}`"
                        ));
                    }
                }
            }
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/trackers/relations/{id}"),
                Some(&Value::Object(body)),
            )
        }
        "list_upgrade_prs" => {
            let q = build_query(&[
                ("status", string_arg(args, "status")?.map(ToOwned::to_owned)),
                ("vendor", string_arg(args, "vendor")?.map(ToOwned::to_owned)),
                (
                    "repo_id",
                    string_arg(args, "repo_id")?.map(ToOwned::to_owned),
                ),
                ("limit", u64_opt(args, "limit")?.map(|n| n.to_string())),
            ]);
            api_call(cloud, "GET", &format!("/v1/cloud/upgrade-prs{q}"), None)
        }
        "trigger_upgrade_pr" => {
            let repo_id = required_arg(args, "repo_id")?;
            let mut body = Map::new();
            body.insert("repo_id".to_owned(), Value::String(repo_id.to_owned()));
            for key in ["tracker_id", "detection_id", "vendor"] {
                if let Some(v) = string_arg(args, key)? {
                    body.insert(key.to_owned(), Value::String(v.to_owned()));
                }
            }
            api_call(
                cloud,
                "POST",
                "/v1/cloud/upgrade-prs/trigger",
                Some(&Value::Object(body)),
            )
        }
        "upgrade_pr_feedback" => {
            let id = encode_segment(required_arg(args, "upgrade_pr_id")?, "upgrade_pr_id")?;
            let verdict = required_arg(args, "verdict")?;
            if !matches!(verdict, "breaking" | "not_breaking") {
                return Err(format!(
                    "`verdict` must be breaking or not_breaking, not `{verdict}`"
                ));
            }
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/upgrade-prs/{id}/feedback"),
                Some(&json!({"verdict": verdict})),
            )
        }
        other => Err(format!("unknown action `{other}`")),
    }
}

fn call_alerts(args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    check_keys(
        args,
        &["action", "channel_id", "rule_id", "vendor", "payload"],
    )?;
    let action = string_arg(args, "action")?.unwrap_or("list_channels");
    let body_val = || -> Result<Value, String> {
        let obj = object_opt(args, "payload")?
            .ok_or_else(|| format!("`payload` object is required for action=\"{action}\""))?;
        Ok(Value::Object(obj.clone()))
    };
    match action {
        "list_channels" => api_call(cloud, "GET", "/v1/cloud/alerts/channels", None),
        "create_channel" => api_call(
            cloud,
            "POST",
            "/v1/cloud/alerts/channels",
            Some(&body_val()?),
        ),
        "update_channel" => {
            let id = encode_segment(required_arg(args, "channel_id")?, "channel_id")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/alerts/channels/{id}"),
                Some(&body_val()?),
            )
        }
        "delete_channel" => {
            let id = encode_segment(required_arg(args, "channel_id")?, "channel_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/alerts/channels/{id}"),
                None,
            )
        }
        "test_channel" => {
            let id = encode_segment(required_arg(args, "channel_id")?, "channel_id")?;
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/alerts/channels/{id}/test"),
                Some(&json!({})),
            )
        }
        "list_rules" => api_call(cloud, "GET", "/v1/cloud/alerts/rules", None),
        "create_rule" => api_call(cloud, "POST", "/v1/cloud/alerts/rules", Some(&body_val()?)),
        "update_rule" => {
            let id = encode_segment(required_arg(args, "rule_id")?, "rule_id")?;
            api_call(
                cloud,
                "PATCH",
                &format!("/v1/cloud/alerts/rules/{id}"),
                Some(&body_val()?),
            )
        }
        "delete_rule" => {
            let id = encode_segment(required_arg(args, "rule_id")?, "rule_id")?;
            api_call(
                cloud,
                "DELETE",
                &format!("/v1/cloud/alerts/rules/{id}"),
                None,
            )
        }
        "list_vendors" => {
            api_call(cloud, "GET", "/v1/cloud/vendors", None).map(|v| shape_vendors(&v))
        }
        "list_vendor_alerts" | "follow_vendor" | "watch_vendor" | "mute_vendor"
        | "unwatch_vendor" | "reset_vendor" => call_vendor_action(action, args, cloud),
        other => Err(format!("unknown action `{other}`")),
    }
}

/// `gitgo_alerts`' vendor actions.
fn call_vendor_action(action: &str, args: &Args, cloud: &dyn CloudClient) -> Result<Value, String> {
    if action == "list_vendor_alerts" {
        // `next` from the previous page, for older alerts.
        let next = object_opt(args, "payload")?;
        let cursor = |key: &str| {
            next.and_then(|n| n.get(key))
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        let q = build_query(&[
            ("vendor", string_arg(args, "vendor")?.map(str::to_owned)),
            ("before", cursor("before")),
            ("before_id", cursor("before_id")),
        ]);
        return api_call(cloud, "GET", &format!("/v1/cloud/vendor-alerts{q}"), None)
            .map(|v| shape_vendor_alerts(&v));
    }
    let v = encode_segment(required_arg(args, "vendor")?, "vendor")?;
    match action {
        "follow_vendor" | "watch_vendor" => {
            let body = object_opt(args, "payload")?
                .cloned()
                .map_or_else(|| json!({}), Value::Object);
            api_call(
                cloud,
                "POST",
                &format!("/v1/cloud/vendors/{v}"),
                Some(&body),
            )
        }
        "reset_vendor" => api_call(
            cloud,
            "POST",
            &format!("/v1/cloud/vendors/{v}/reset"),
            Some(&json!({})),
        ),
        _ => api_call(cloud, "DELETE", &format!("/v1/cloud/vendors/{v}"), None),
    }
}

#[cfg(test)]
mod tests {

    /// Every spelling of an id the server's `Uuid` reads passes as an id;
    /// anything else is a name to look up (or refused).
    #[test]
    fn repo_ids_in_every_spelling_the_server_reads() {
        let id = "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d";
        for ok in [
            id.to_owned(),
            id.to_uppercase(),
            id.replace('-', ""),
            format!("{{{id}}}"),
            format!("urn:uuid:{id}"),
        ] {
            assert!(super::is_uuid(&ok), "{ok}");
        }
        for not in [
            "acme/api",
            "",
            "0193b0c4",
            &id[1..],
            "{0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d",
            "g193b0c41f2e7a8b9c0d1e2f3a4b5c6d",
        ] {
            assert!(!super::is_uuid(not), "{not}");
        }
    }

    #[test]
    fn vendor_alerts_read_as_words_for_agents() {
        use serde_json::json;
        let raw = json!({
            "alerts": [{
                "detection_id": "d1", "vendor": "stripe", "kind": "repo", "confidence": 0.95,
                "summary": "22.6.2 → 23.2.0: 34 breaking changes.",
                "subjects": ["Stripe.ErrorType"],
                "reasons": ["dep:acme/storefront:stripe", "repo:acme/storefront", "vendor:stripe", "follow", "weird:x", ""],
                "broadcast_at": "2026-12-08T13:37:20Z"
            }],
            "next": null
        });
        let shaped = super::shape_vendor_alerts(&raw);
        assert_eq!(
            shaped,
            json!({
                "alerts": [{
                    "id": "d1", "vendor": "stripe",
                    "summary": "22.6.2 → 23.2.0: 34 breaking changes.",
                    "changes": ["Stripe.ErrorType"],
                    "why_you_got_it": ["acme/storefront depends on stripe", "You follow stripe"],
                    "at": "2026-12-08T13:37:20Z"
                }],
                "next": null
            })
        );
        let vendors = super::shape_vendors(&json!({"vendors": [{
            "vendor": "openai", "followed": false, "muted": false, "alerts": true,
            "watched": ["repo:acme/storefront", "dep:acme/storefront:openai"]
        }]}));
        assert_eq!(
            vendors["vendors"][0]["used_by"],
            // The repository is named once.
            json!(["acme/storefront depends on openai"])
        );
    }

    use super::parse_reply;
    use crate::cloud::CloudReply;

    #[test]
    fn parse_reply_explains_session_only_and_optional_404_routes() {
        let session_req = parse_reply(
            &CloudReply {
                status: 403,
                body: r#"{"error":"session_required","detail":"sign in"}"#.to_owned(),
            },
            "/v1/cloud/agents/settings",
        )
        .unwrap_err();
        assert!(
            session_req.contains("signed-in dashboard member session"),
            "{session_req}"
        );

        let member_req = parse_reply(
            &CloudReply {
                status: 403,
                body: r#"{"code":"member_required"}"#.to_owned(),
            },
            "/v1/cloud/data-preferences",
        )
        .unwrap_err();
        assert!(
            member_req.contains("signed-in dashboard member session"),
            "{member_req}"
        );

        let forges_404 = parse_reply(
            &CloudReply {
                status: 404,
                body: String::new(),
            },
            "/v1/cloud/forges",
        )
        .unwrap_err();
        assert!(
            forges_404.contains("Custom git host routes are not enabled"),
            "{forges_404}"
        );

        let flow_404 = parse_reply(
            &CloudReply {
                status: 404,
                body: String::new(),
            },
            "/v1/cloud/flow/prs",
        )
        .unwrap_err();
        assert!(
            flow_404.contains("Hosted PR merge-queue routes are not enabled"),
            "{flow_404}"
        );
        assert!(flow_404.contains("gitgo_trackers"), "{flow_404}");

        let changeset_404 = parse_reply(
            &CloudReply {
                status: 404,
                body: String::new(),
            },
            "/v1/cloud/agents/audit/changeset",
        )
        .unwrap_err();
        assert!(
            changeset_404.contains("gitgo_check") && changeset_404.contains("changeset_file"),
            "{changeset_404}"
        );

        let intel_404 = parse_reply(
            &CloudReply {
                status: 404,
                body: String::new(),
            },
            "/v1/cloud/agents/audit/codebases/r1/intelligence",
        )
        .unwrap_err();
        assert!(intel_404.contains("gitgo_codebase_audit"), "{intel_404}");

        let trackers_404 = parse_reply(
            &CloudReply {
                status: 404,
                body: String::new(),
            },
            "/v1/cloud/trackers/overview",
        )
        .unwrap_err();
        assert!(
            trackers_404.contains("Upstream tracker and vendor-upgrade PR routes"),
            "{trackers_404}"
        );
    }

    #[test]
    fn normalizes_github_remotes_and_filters_discovered_repos() {
        use super::{filter_discovered_repos, normalize_github_repo};
        use serde_json::json;

        assert_eq!(
            normalize_github_repo("git@github.com:octocat/hello-world.git").as_deref(),
            Some("octocat/hello-world")
        );
        assert_eq!(
            normalize_github_repo("https://github.com/stripe/stripe-node.git").as_deref(),
            Some("stripe/stripe-node")
        );
        assert_eq!(
            normalize_github_repo("ssh://git@github.com/acme/api").as_deref(),
            Some("acme/api")
        );
        assert_eq!(
            normalize_github_repo("acme/api").as_deref(),
            Some("acme/api")
        );
        assert_eq!(
            normalize_github_repo("https://gitlab.com/acme/api.git"),
            None
        );
        assert_eq!(normalize_github_repo("not-a-repo"), None);

        let payload = json!({
            "repos": [
                {"full_name": "acme/api", "private": true, "language": "Rust"},
                {"full_name": "acme/web", "private": false, "language": "TypeScript"},
                {"full_name": "octocat/demo", "private": false, "language": "Python"}
            ]
        });
        let filtered = filter_discovered_repos(payload, Some("acme"), Some("public"));
        let arr = filtered["repos"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["full_name"], "acme/web");
    }

    #[test]
    fn strip_url_userinfo_handles_scp_passwords_backslashes_and_queries() {
        use super::{normalize_github_repo, strip_url_userinfo};

        assert_eq!(
            strip_url_userinfo("git:SECRET@github.com:octocat/hello-world.git"),
            "git@github.com:octocat/hello-world.git"
        );
        assert_eq!(
            strip_url_userinfo("git:SECRET@github.com:octocat/hello-world.git?token=SECRET#frag"),
            "git@github.com:octocat/hello-world.git"
        );
        assert_eq!(
            strip_url_userinfo(":SECRET@github.com:octocat/hello-world.git"),
            "github.com:octocat/hello-world.git"
        );
        assert_eq!(
            strip_url_userinfo("git@github.com:octocat/hello-world.git"),
            "git@github.com:octocat/hello-world.git"
        );
        assert_eq!(
            strip_url_userinfo("https://user:SECRET@github.com\\owner\\repo.git?token=SECRET#frag"),
            "https://github.com\\owner\\repo.git"
        );
        assert_eq!(
            strip_url_userinfo("https://github.com/owner/repo.git?access_token=SECRET#frag"),
            "https://github.com/owner/repo.git"
        );
        assert_eq!(
            normalize_github_repo("git:SECRET@github.com:octocat/hello-world.git?tok=SECRET")
                .as_deref(),
            Some("octocat/hello-world")
        );
    }

    struct ReposStubCloud;

    impl crate::cloud::CloudClient for ReposStubCloud {
        fn auth_info(&self) -> Result<Option<(String, String, crate::cloud::CredSource)>, String> {
            Ok(Some((
                "https://gitgo.dev".into(),
                "gg_live_***".into(),
                crate::cloud::CredSource::Env,
            )))
        }

        fn request(
            &self,
            method: &str,
            path: &str,
            _body: Option<&serde_json::Value>,
            _accept_sse: bool,
        ) -> Result<crate::cloud::CloudReply, String> {
            use crate::cloud::CloudReply;
            const ID: &str = "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d";
            match (method, path) {
                ("GET", "/v1/cloud/repos") => Ok(CloudReply {
                    status: 200,
                    body: serde_json::json!({"repos": [{"id": ID, "full_name": "acme/api"}]})
                        .to_string(),
                }),
                ("GET", p) if p == format!("/v1/cloud/repos/{ID}/insight") => Ok(CloudReply {
                    status: 200,
                    body: r#"{"health":"ok"}"#.to_owned(),
                }),
                ("POST", p) if p == format!("/v1/cloud/repos/{ID}/scan") => Ok(CloudReply {
                    status: 200,
                    body: r#"{"queued":true}"#.to_owned(),
                }),
                ("DELETE", p) if p == format!("/v1/cloud/repos/{ID}") => Ok(CloudReply {
                    status: 204,
                    body: String::new(),
                }),
                other => Err(format!("unexpected request: {other:?}")),
            }
        }
    }

    #[test]
    fn gitgo_repos_disconnect_insight_and_scan_resolve_owner_name_and_return_structured_disconnect()
    {
        use super::{call_repos, repos_tool};
        use serde_json::json;

        let schema = repos_tool();
        let repo_desc = schema["inputSchema"]["properties"]["repo"]["description"]
            .as_str()
            .unwrap();
        assert!(
            repo_desc.contains("disconnect")
                && repo_desc.contains("insight")
                && repo_desc.contains("scan"),
            "{repo_desc}"
        );

        let cloud = ReposStubCloud;
        let run = |v: serde_json::Value| call_repos(v.as_object().unwrap(), &cloud);

        assert_eq!(
            run(json!({"action": "insight", "repo": "Acme/API"})).unwrap()["health"],
            "ok"
        );
        assert_eq!(
            run(json!({"action": "scan", "repo": "https://github.com/acme/api.git"})).unwrap()["queued"],
            true
        );

        let disc = run(json!({"action": "disconnect", "repo": "acme/api"})).unwrap();
        assert_eq!(disc["disconnected"], true);
        assert_eq!(disc["repo_id"], "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d");
        assert_eq!(disc["repo"], "acme/api");

        let disc_id = run(json!({
            "action": "disconnect",
            "repo_id": "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d"
        }))
        .unwrap();
        assert_eq!(disc_id["disconnected"], true);
        assert_eq!(disc_id["repo_id"], "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d");
        assert!(disc_id.get("repo").is_none(), "{disc_id}");

        let err = run(json!({"action": "disconnect"})).unwrap_err();
        assert!(err.contains("repo_id") && err.contains("repo"), "{err}");

        // Passing both `repo_id` and `repo` simultaneously is rejected so conflicting targets
        // or unverified `repo` hints can never be echoed on disconnect.
        let both_err = run(json!({
            "action": "disconnect",
            "repo_id": "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d",
            "repo": "other/repo"
        }))
        .unwrap_err();
        assert!(both_err.contains("not both"), "{both_err}");

        // Non-UUID repo_id and non-UUID repo are rejected consistently with the UUID contract.
        let bad_id = run(json!({"action": "insight", "repo_id": "not-a-uuid"})).unwrap_err();
        assert!(bad_id.contains("UUID"), "{bad_id}");
        let bad_repo = run(json!({"action": "insight", "repo": "not-a-uuid"})).unwrap_err();
        assert!(bad_repo.contains("UUID"), "{bad_repo}");
        assert!(repo_desc.contains("UUID"), "{repo_desc}");

        // Non-GitHub URL credentials must be redacted before any error or response field.
        let secret_url =
            "https://user:TOP_SECRET_TOKEN@gitlab.example.com/acme/api?token=QUERY_SECRET";
        let url_err = run(json!({"action": "disconnect", "repo": secret_url})).unwrap_err();
        assert!(
            !url_err.contains("TOP_SECRET_TOKEN") && !url_err.contains("QUERY_SECRET"),
            "credentials leaked in error: {url_err}"
        );
        assert!(
            url_err.contains("https://gitlab.example.com/acme/api"),
            "{url_err}"
        );

        let url_id_err = run(json!({"action": "insight", "repo_id": secret_url})).unwrap_err();
        assert!(
            !url_id_err.contains("TOP_SECRET_TOKEN") && !url_id_err.contains("QUERY_SECRET"),
            "credentials leaked in error: {url_id_err}"
        );
    }

    struct DuplicateReposStubCloud;

    impl crate::cloud::CloudClient for DuplicateReposStubCloud {
        fn auth_info(&self) -> Result<Option<(String, String, crate::cloud::CredSource)>, String> {
            Ok(Some((
                "https://gitgo.dev".into(),
                "gg_live_***".into(),
                crate::cloud::CredSource::Env,
            )))
        }

        fn request(
            &self,
            method: &str,
            path: &str,
            _body: Option<&serde_json::Value>,
            _accept_sse: bool,
        ) -> Result<crate::cloud::CloudReply, String> {
            use crate::cloud::CloudReply;
            match (method, path) {
                ("GET", "/v1/cloud/repos") => Ok(CloudReply {
                    status: 200,
                    body: serde_json::json!({
                        "repos": [
                            {"id": "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6d", "full_name": "acme/api"},
                            {"id": "0193b0c4-1f2e-7a8b-9c0d-1e2f3a4b5c6e", "full_name": "acme/api"}
                        ]
                    })
                    .to_string(),
                }),
                ("POST", "/v1/cloud/repos") => Ok(CloudReply {
                    status: 400,
                    body: r#"{"error":"invalid_repo"}"#.to_owned(),
                }),
                other => Err(format!("unexpected request: {other:?}")),
            }
        }
    }

    #[test]
    fn duplicate_exact_full_name_is_ambiguous_and_connect_batch_redacts_url_credentials() {
        use super::call_repos;
        use serde_json::json;

        let cloud = DuplicateReposStubCloud;
        let run = |v: serde_json::Value| call_repos(v.as_object().unwrap(), &cloud);

        // Two connected repos (e.g. GitHub + custom forge) sharing exact `acme/api` must
        // refuse to guess and ask for `repo_id`.
        let dup_err = run(json!({"action": "disconnect", "repo": "acme/api"})).unwrap_err();
        assert!(
            dup_err.contains("more than one connected repository") && dup_err.contains("repo_id"),
            "{dup_err}"
        );

        // Batch `connect` failure entries must strip embedded URL userinfo before returning.
        let batch = run(json!({
            "action": "connect",
            "repos": ["https://alice:BATCH_SECRET@gitlab.example.com/acme/api?k=QSEC"]
        }))
        .unwrap();
        let batch_str = batch.to_string();
        assert!(
            !batch_str.contains("BATCH_SECRET") && !batch_str.contains("QSEC"),
            "credentials leaked in connect batch response: {batch_str}"
        );
        assert_eq!(
            batch["failed"][0]["repo"],
            "https://gitlab.example.com/acme/api"
        );
    }
}
