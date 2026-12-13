# Changelog

Self-maintaining APIs. Verified upgrade PRs before prod breaks.

All notable changes to GitGo are documented here.

## Unreleased

### Repository Lifecycle & Account Sync
- Removing or disconnecting a repository now immediately clears its findings, scans, security patterns, commits, code areas, active approvals, and inbox activity across the entire workspace, assistant, and MCP tools.
- Reconnecting a previously removed repository starts cleanly with fresh inventory, dependency links, and vulnerability scans without stale results or duplicate findings.
- Renamed repositories automatically update across security findings, commits, code areas, and workspace filters.
- Dashboard views (Security, Scans, Commits, Vendors, and Assistant) now refresh cleanly and clear stale repository filters as soon as a repository or integration is removed.

### CLI & MCP
- `gitgo merge map` (and `gitgo merge status`) now inspects linked worktrees, surfaces uncommitted changes on each branch, highlights detached worktrees with orphaned commits not on any branch, and prioritizes live cross-worktree file and hunk overlaps.
- `gitgo merge train` and `gitgo merge ship` now protect uncommitted edits in linked worktrees by deferring dirty branches by default (with `--allow-dirty-branches` to opt in), surface detached worktrees with unmerged work, and report accurately when `--dry-run` would park instead of moving the target branch.
- `gitgo check` now supports `--api --specs`, reports unreadable lockfiles, version jumps, and lockfile line numbers, and supports scoped `[[security.allow]]` exceptions in `.gitgo/config.toml`.
- `gitgo bump` now supports `--require-checked` (exiting non-zero when API impact could not be verified), caches spec lookups, summarizes multi-file API version pin changes cleanly, flags unpinned `apiVersion: null` overrides with advisory guidance, and clearly indicates when older base versions require `--specs`.
- `gitgo ship --json` now returns a structured JSON refusal summary (including the updated target revision) when pulled repository configuration changes check commands.
- `gitgo merge --dry-run` now clearly reports any configured repository checks skipped during a dry run in both text and `--json` output.
- `gitgo doctor` now reports linked worktree health (uncommitted worktrees, orphaned detached commits, and active overlaps), validates configured check commands, checks local pre-commit hook configuration, detects Windsurf MCP setups, flags repo-committed or placeholder keys and mismatched server URLs, and verifies installed `gitgo-mcp` binary versions.
- `gitgo auth status` now preserves server mismatch and placeholder key guidance even when disconnected and displays per-client server URLs accurately.
- The `gitgo_repos` MCP tool now accepts `owner/name` repository identifiers (with ambiguity protection) across `disconnect`, `insight`, and `scan`, and `gitgo_merge_train` / `gitgo_merge_ship` support `allow_dirty_branches`.

### Security & Reliability
- Added pull-request dependency bump and security advisory summaries, multi-language hosted scanning for vendor upgrades, and improved five-severity open-findings and vendor usage views in the dashboard.
- Hardened SQL migration checks with opt-in custom migration directory and row-level security helper settings in `.gitgo/config.toml`.
- Strengthened pull-request, secret, linked-worktree, and dependency scanning across the CLI, GitHub Action, and cloud checks.
- Improved background scan, upgrade PR, and notification reliability under high concurrency, retries, and graceful restarts.

## v1.1.1 — 2026-12-09

### Attribution & Co-Authoring
- Enabled default GitGo co-author attribution (`Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>`) on GitGo-aided merge train, conflict resolution, ship, and hosted upgrade PR commits so teams can see GitGo-aided commits directly in Git history (configurable via `[git] co_author = true` in `.gitgo/config.toml` or `--no-co-author`).
- Added idempotent PR attribution footers and minimal GitGo-aided badges in the Dashboard commit and contributor views.

### CLI Ergonomics & Architecture
- Unified exit-code handling, `NO_COLOR`-aware terminal styling, JSON serialization, pluralization, and hardened Git execution in a shared CLI core (`cli_common`).
- Added positional `[PATH]` support to `gitgo doctor`, `gitgo init`, and `gitgo hooks`, and `--json` shorthand across `check`, `doctor`, `init`, `scan`, `diff`, `usages`, `bump`, `auth status`, and `replay` (plus `--format json` on `merge`).
- Improved `gitgo check` summaries for repositories with manifests but no lockfile, added actionable `hint:` next-step lines on blocking runs, and added `full` and `allowlist` parity to the MCP `gitgo_check` tool.

### Security & Action Precision
- Replaced Dockerfile `curl | sh` substring matching with a quote-aware `RUN` pipeline parser (eliminating false positives on `sha256sum`-verified installs while keeping real pipe-to-shell, exec-form, process-substitution, and `eval` catches strict).
- Added fail-closed static constant-interpolation verification for Python `.exec(f"...")` and JS/TS SQL template literals, plus single-line quoted PEM stub filtering and camelCase secret assignment detection.
- Fixed GitHub Action cross-platform shell edge cases on Windows (`RUNNER_TEMP` backslash handling in `awk`) and Linux (`stat -c` vs BSD `stat -f`).

## v1.1.0 — 2026-12-07

### Vendor upgrades
- Watches the APIs and SDKs your repositories depend on, including Shopify, Stripe, OpenAI, Anthropic, Google and GitHub.
- Links each repository to what it depends on, from its lockfiles and manifests.
- Alerts you in Slack, email, or webhook when a new release breaks a repository you connected.
- Opens an upgrade pull request when GitGo can patch the change. Choose draft, open or alert only for each tracker or dependency.
- Mark whether a flagged release broke your code.
- See what each check of a tracker found, and which of your settings decided whether you got an alert.

### Dashboard & CLI
- Vendor upgrades page with trackers, dependencies, upgrade pull requests and detections.
- Vendor upgrades summary and active upgrade pull requests on Home.
- Verified local merge train and deterministic checks natively on macOS alongside Linux.

## v1.0.0 — 2026-12-06

### Assistant & Agents
- Built-in EU-hosted Inkling 2 Mini assistant with adjustable thinking depth — works out of the box with no model setup required.
- Live agent activity timeline, usage overview, and per-chat execution guardrails.
- One-click MCP setup for Claude, Codex, Cursor, Windsurf, and Gemini, with full GitGo account support.

### Dashboard & Security
- Unified workspace navigation, organisation switching, and organisation policies in Settings.
- End-to-end encrypted provider key storage, local runner pairing, and automated pull-request review rules.
- Team and codebase area ownership views with recurring defect-pattern gates.
- Built-in security checks for pull requests and chat file attachments.

### CLI & Scanning
- Homebrew installation for macOS and Linux.
- Local multi-agent merge train, conflict resolution, and work snapshots.
- Local runner pairing for Claude Code, Codex, and Gemini CLI.
- OpenAPI and GraphQL breaking-change detection, SDK call-site tracing, and GitHub Action with pull-request annotations and SARIF output.

### Accounts
- Passwordless email-code, Google, and GitHub sign-in with per-organisation plans and Zero Data Retention on Enterprise.
