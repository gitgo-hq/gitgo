# Changelog

Self-maintaining APIs. Verified upgrade PRs before prod breaks.

All notable changes to GitGo are documented here.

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
