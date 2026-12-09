//! Pure JSON schema definition for the `gitgo_prs` MCP tool.
//!
//! Separated from `account_tools.rs` so a static scanner can verify that this schema-only file sends no HTTP requests
//! while listing GitGo's own MCP action names (including `"merges"` for
//! `GET /v1/cloud/flow/merges`).

use serde_json::{Value, json};

pub(crate) fn prs_tool() -> Value {
    json!({
        "name": "gitgo_prs",
        "title": "Check, review, gate, merge, and revert pull requests in GitGo",
        "description": "Full programmatic control over GitGo's PR checking, reviewing, gating, \
    and auto-merge engine: list and inspect PRs, run PR deprecation/safety gates \
    on diffs or PR numbers, dry-run evaluate merge gates (`evaluate`), execute gated merges \
    (`merge`), revert merged PRs (`revert`), inspect merge history, maintenance windows, `.gitgo.toml` \
    policy configs, shadow replay, batch plans, and hash-chained audit logs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list",
                        "get",
                        "evaluate",
                        "merge",
                        "revert",
                        "gate",
                        "gate_runs",
                        "merges",
                        "config",
                        "validate_config",
                        "window",
                        "pause_status",
                        "caps",
                        "link_repo",
                        "shadow_run",
                        "plan_batches",
                        "audit",
                        "verify_audit",
                        "policy_changes"
                    ],
                    "default": "list",
                    "description": "PR review, gating, merge, or audit operation."
                },
                "pr_id": {"type": "string", "description": "GitGo PR ID (for get, evaluate, merge, revert)."},
                "repo_id": {"type": "string", "description": "Connected repository ID (for gate, gate_runs, config, validate_config, window, link_repo, shadow_run, merges, caps, policy_changes)."},
                "reason": {"type": "string", "description": "Optional reason when reverting a merged PR."},
                "diff": {"type": "string", "description": "Unified diff text to check with the PR gate (for gate)."},
                "pr_number": {"type": "integer", "description": "GitHub PR number (for gate)."},
                "head_sha": {"type": "string", "description": "Commit SHA to evaluate (for gate)."},
                "post_check": {"type": "boolean", "description": "Post a GitHub Check Run from the gate result (for gate)."},
                "toml": {"type": "string", "description": "`.gitgo.toml` policy text to validate (for validate_config)."},
                "at": {"type": "string", "description": "Optional RFC 3339 timestamp for window or plan_batches."},
                "fixes": {"type": "array", "items": {"type": "object"}, "description": "Pending fixes array for plan_batches."},
                "before": {"type": "integer", "description": "Audit log sequence cursor (for audit)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Result page size."},
                "expect_seq": {"type": "integer", "description": "Expected head sequence number (for verify_audit)."},
                "expect_hash": {"type": "string", "description": "Expected head hash (for verify_audit)."}
            },
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": true
        },
    })
}
