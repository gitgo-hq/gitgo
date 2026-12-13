# Using GitGo from coding agents

**Self-maintaining APIs. Verified upgrade PRs before prod breaks.**

GitGo gives agents the same check it runs in CI: compare two versions of an API description and list each call site the change breaks. Call sites are matched for the Stripe and Shopify SDKs and, for any other API, for `fetch` and `axios` calls in TypeScript and JavaScript. Supabase calls made through `@supabase/supabase-js`, `@supabase/ssr` and `@supabase/auth-helpers-*` are listed in TypeScript and JavaScript; they carry no `operation`. Other Supabase SDKs (supabase-py, Dart, Swift, Kotlin) are not matched. Code in every other language (Go, Ruby, Java, C#, PHP and the rest) is scanned too when you pass `model` (`--model` on the CLI) with your own key. Generated clients, Python HTTP calls and request helpers imported from another file are not matched. When a scan finds no calls (no entry in its `usages` list has an `operation`; client set-ups and version pins have none), no code was checked, which does not mean nothing breaks; use `gitgo_diff` and find the callers by hand.

Agents reach it in three ways:

- **MCP server.** `gitgo mcp` serves **28 tools**, **4 live `gitgo://` resources**, and **6 guided workflow prompts** over stdio:
  - **13 local checking, reviewing, merging & API tools**: `gitgo_scan`, `gitgo_diff`, `gitgo_usages`, `gitgo_branch_map`, `gitgo_check` (working tree, `staged`, `base..HEAD`, `full: true` directory tree, repeatable `allowlist`, or offline VCS-agnostic `changeset_file`), `gitgo_snapshot` (take or list), `gitgo_bump`, `gitgo_merge_train` (`dry_run: true` by default; optional `hydrate_partial: true` for partial clones), `gitgo_merge_ship` (`no_push: true` by default), `gitgo_merge_resolve`, `gitgo_merge_hold`, `gitgo_doctor`, and `gitgo_deps`.
  - **15 programmatic GitGo account tools** (every dashboard screen without opening the browser): `gitgo_account_auth`, `gitgo_account_overview`, `gitgo_inbox`, `gitgo_repos`, `gitgo_findings`, `gitgo_prs` (list, get, gate, dry-run evaluate, merge, revert, window, audit), `gitgo_commits`, `gitgo_runs`, `gitgo_chat`, `gitgo_codebase_audit`, `gitgo_repo_intelligence` (pre-edit area ownership, churn hotspots, co-change partners, sensitive surfaces, and active patterns), `gitgo_changeset_gate` (VCS-agnostic pre-flight gate for Git, colocated `jj`, Perforce, or custom changesets), `gitgo_trackers` (24/7 upstream public-repo trackers, cross-repo dependency graph, and hosted vendor-upgrade PRs), `gitgo_teams_and_requests`, and `gitgo_alerts`.
  - Authenticate once with `gitgo auth login` (saved in the macOS login keychain or mode-`0600` `~/.config/gitgo/account.json`), or pass `GITGO_API_KEY` (and optional `GITGO_API_URL`) in your MCP client config. Local tools work completely offline with zero credentials.
  - `gitgo auth status` names where the shell's credentials come from. When the shell has none but an agent MCP config (Claude Code, Cursor, Gemini CLI, Antigravity, Codex) holds its own key, it lists those configs with masked keys and exits 1; it never uses those keys. `gitgo doctor` also warns when a repo-committed `.mcp.json` or `.cursor/mcp.json` holds a literal key.
- **CLI with JSON output.** `gitgo check --json` (including `--full`, `--allowlist`, and offline VCS-agnostic `gitgo check --changeset <file|-> --json`), `gitgo scan --json`, `gitgo diff --json`, `gitgo merge --json map`, `gitgo merge --json check`, `gitgo merge --json ship`, and `gitgo doctor --json` print one JSON document (all also accept `--format json`). Exit 0 means pass, 1 means a finding reached `--fail-on` or a blocking check fired, and 2 means an error, explained in one line on stderr.
- **Instructions.** A Claude Code skill and an `AGENTS.md` snippet tell the agent when to run GitGo.

Install the CLI first. Every release ships prebuilt `gitgo` and `gitgo-mcp` binaries for Linux, macOS and Windows, with SHA-256 checksums and build provenance attestations. Install with Homebrew, or build from source in this repository:

```bash
brew install gitgo-hq/tap/gitgo
```

## Claude Code

Install the plugin. It registers the MCP server and adds a skill that tells Claude to scan before and after an SDK or API version upgrade.

```text
/plugin marketplace add gitgo-hq/gitgo
/plugin install gitgo@gitgo
```

To add only the MCP server:

```bash
claude mcp add --scope user gitgo -- gitgo mcp
```

## Codex

```bash
codex mcp add gitgo -- gitgo mcp
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.gitgo]
command = "gitgo"
args = ["mcp"]
```

Codex reads `AGENTS.md`. Paste [the GitGo snippet](../integrations/AGENTS.snippet.md) into the repository's `AGENTS.md` so Codex runs GitGo without being asked.

## Cursor, Windsurf and other MCP clients

Most clients read an `mcpServers` map, in `.cursor/mcp.json` for Cursor and in the client's own settings file elsewhere:

```json
{
  "mcpServers": {
    "gitgo": { "command": "gitgo", "args": ["mcp"] }
  }
}
```

`gitgo-mcp` is the same server as a separate binary, for clients that want a command with no arguments. It runs the `gitgo` on `PATH`, or the one `GITGO_BIN` names.

## What the tools return

Each tool runs the CLI with `--format json` in the server's working directory, which is normally the project root. The result has:

- `structuredContent`: the CLI's JSON report plus `"gate": "pass"` or `"fail"`. In a scan, each entry in `findings` has a one-based `location` (`file:line:column`), `severity`, `rule_id` and a message. `gitgo_usages` lists each call under `calls` with a one-based `location`, `vendor`, `sdk_path` and `operation`. File paths are relative to `path`. Spans elsewhere in the report are zero-based;
- a text copy of the same report as one line of JSON, after a `gate:` line and any scanner warnings.

Reports over 200 KB are cut and come back as text only, with no `structuredContent` and a note to narrow `path` or run the CLI directly. A run is stopped after 300 seconds; set `GITGO_MCP_TIMEOUT_SECS` to change that. `gitgo mcp` runs its own binary; `GITGO_BIN` applies only to `gitgo-mcp`.

Wrong or missing arguments come back as tool errors that name the argument, so the agent can correct the call. Local inspection tools (`gitgo_scan`, `gitgo_diff`, `gitgo_usages`, `gitgo_branch_map`, `gitgo_bump`, `gitgo_check`, `gitgo_doctor`, `gitgo_deps`) only read files and never modify the repository; local merge-train and account management tools only make changes when explicitly called. Merge and conflict-resolution commits created by `gitgo_merge_train`, `gitgo_merge_ship`, and `gitgo_merge_resolve` include `Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>` by default; set `[git] co_author = false` in `.gitgo/config.toml` to disable it repository-wide.

## Pre-flight intelligence and VCS-agnostic changesets

Coding agents can evaluate edits before committing or pushing — across standard Git, colocated Jujutsu (`jj`), Perforce, or custom changeset workflows — using the `preflight_agent_changeset` prompt or these tools directly:

- **`gitgo_repo_intelligence`** (Cloud, read-only): pass `repo_id` and up to 50 optional relative POSIX `paths` to fetch server-side area ownership, churn hotspots, co-change partners, sensitive surfaces, recent checkpoint status, and active blocking defect patterns without cloning or grepping large trees.
- **`gitgo_changeset_gate`** (Cloud, pre-flight read-only evaluation): pass `changeset_id`, `vcs_kind` (`git`, `jj`, `scion`, `perforce`, or `custom`), 1–100 proposed `files` (optionally with `base_content`, `target_content`, and `head_content`), and an optional OpenAPI or GraphQL `spec_diff` (Cloud limits: <= 256 KiB per content/spec field, <= 768 KiB cumulative content, <= 1 MiB request body). Returns structured `findings`, `dropped_edits`, `api_changes`, `owners`, and `derived_hints` (`dry_run: true` by default).
- **Offline changeset gate (`gitgo check --changeset <path|->`)**: accepts the same JSON changeset schema from a file or `-` (stdin) and runs 100% offline with zero Git requirement (offline limits: up to 200 files, <= 4 MiB JSON payload). Also reachable from MCP via `gitgo_check` with `changeset_file`. Emits text, `--format json`, or `--format sarif` and checks redacted secrets, security rules, conflict markers, protected CI/action/hook/VCS paths (`.github/workflows/`, `.github/actions/`, `.gitlab-ci.yml`, `action.yml`, `.husky/`, `.githooks/`, `.pre-commit-config.yaml`, `.git/`, `.jj/`), overwritten target edits, lockfiles/manifests, and optional OpenAPI/GraphQL `spec_diff`.
- **Partial-clone merge hydration**: `gitgo_merge_train` keeps `hydrate_partial: false` by default so blobless or partial clones never fetch unexpectedly; pass `hydrate_partial: true` only when intentionally opting in to hydrate missing blobs before merging.

## In CI

Run the [GitHub Action](github-action.md), then give its report to an agent when the gate fails. With Claude Code:

```yaml
name: api-upgrade
on: pull_request
permissions:
  contents: write
  pull-requests: write
jobs:
  gitgo:
    runs-on: ubuntu-latest
    # Pull requests from forks and Dependabot get a read-only token and no secrets.
    if: github.event.pull_request.head.repo.full_name == github.repository && github.actor != 'dependabot[bot]'
    steps:
      # The branch itself, so the agent can push to it; full history so GitGo
      # compares with the commit the branch started from.
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.head_ref }}
          fetch-depth: 0
      - id: gitgo
        uses: gitgo-hq/gitgo@v1
        continue-on-error: true
        with:
          spec: vendor/stripe/openapi.json
      - if: steps.gitgo.outputs.gate == 'fail'
        uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          github_token: ${{ secrets.GITHUB_TOKEN }}
          prompt: |
            GitGo found code that the API description change in this pull request breaks.
            The SARIF report is at ${{ steps.gitgo.outputs.report }}. Fix each result at its
            file and line, run the tests, and push the fix to this branch.
```

With Codex, swap the last step for `openai/codex-action@v1` with `openai-api-key` and the same `prompt`.

Agents in CI run with the permissions the workflow grants. The job's `if` skips pull requests from forks and from Dependabot: GitHub gives those a read-only token and no repository secrets, so the agent step could not run or push.
