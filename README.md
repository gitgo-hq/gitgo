# GitGo

**Self-maintaining APIs. Verified upgrade PRs before prod breaks.**

`gitgo` finds the exact call sites an API or SDK upgrade breaks, runs deterministic security, secret and dependency checks, and merges parallel agent branches into one target without silently dropping lines. `gitgo mcp` exposes the same checks — plus optional GitGo Cloud account tools — to coding agents over MCP.

This repository is the full source of the `gitgo` and `gitgo-mcp` binaries, under the Apache License 2.0. Everything the CLI does on your machine lives in `crates/`. The hosted GitGo service at [gitgo.dev](https://gitgo.dev) (which watches upstream vendor APIs 24/7 and opens verified upgrade pull requests automatically) is separate and is not in this repository.

## Install

Homebrew (macOS and Linux):

```sh
brew install gitgo-hq/tap/gitgo
```

Prebuilt binaries for macOS, Linux and Windows are attached to each [release](https://github.com/gitgo-hq/gitgo/releases), with a SHA-256 file per archive.

From source (Rust 1.90 or newer):

```sh
cargo install --locked --git https://github.com/gitgo-hq/gitgo gitgo-cli gitgo-mcp
```

## Verify a download

Release archives are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) from the tagged source, and GitHub signs a build provenance attestation for each one:

```sh
gh attestation verify gitgo-aarch64-apple-darwin.tar.gz --repo gitgo-hq/gitgo
shasum -a 256 -c gitgo-aarch64-apple-darwin.tar.gz.sha256
```

## Use

```sh
# Initialize .gitgo/config.toml and check local environment health (accepts optional positional PATH)
gitgo init [PATH]
gitgo doctor [PATH] --json

# Security, secret, dependency and API checks on the working tree (or entire tree offline with allowlists)
gitgo check --security --deps --api
gitgo check --full --offline --allowlist '*.example' --json

# The same on the changes since main, offline, failing on blocking findings
gitgo check --security --deps --api --offline --base origin/main --fail-on block

# Which lines of this repository a change between two API descriptions breaks
gitgo scan --from old.json --to new.json .

# Compare two OpenAPI or GraphQL descriptions
gitgo diff old.json new.json --json

# Vendor SDK and pinned API version changes since a commit
gitgo bump --base origin/main --list-specs
gitgo bump --base origin/main --specs specs

# Map overlapping agent branches and run a merge train without a checkout
gitgo merge map
gitgo merge --json train --only agent/s1/retry-limit --check 'cargo test --workspace'

# Snapshot dirty worktrees without touching HEAD or the index
gitgo merge snapshot --all-worktrees
```

`gitgo --help` and `gitgo <command> --help` list every option. Commands that emit JSON (`check`, `scan`, `diff`, `usages`, `bump`, `doctor`, `init`, `replay`, `auth status`, `watch`, and `merge`) accept `--json` directly alongside `--format json`. Exit code `0` means pass, `1` means a finding reached `--fail-on` or a gate refused, and `2` means a usage, I/O, or incomplete-scan error (`gitgo merge ship` also uses `3` for retryable races/pins and `4` for rolled-back unpinned landings).

## Commit attribution

By default, local merge and conflict-resolution commits created by `gitgo merge train`, `gitgo merge ship`, and `gitgo merge resolve finish` append a standard Git trailer so teams can identify GitGo-aided commits in history:

```text
Co-authored-by: gitgo-hq[bot] <365745435+gitgo-hq[bot]@users.noreply.github.com>
```

You can turn this off (or customize the trailer) per repository in `.gitgo/config.toml`:

```toml
[git]
co_author = false
# Or override for a self-hosted bot identity:
# co_author_trailer = "Co-authored-by: acme-bot[bot] <42+acme-bot[bot]@users.noreply.github.com>"
```

Or opt out for a single command with `--no-co-author` on `gitgo merge train`, `gitgo merge ship`, or `gitgo merge resolve`. Read-only commands (`check`, `scan`, `diff`, `usages`, `bump`, `doctor`, `merge map`) never create commits or modify git state.

## Coding agents

```sh
claude mcp add --scope user gitgo -- gitgo mcp
```

`gitgo mcp` exposes **28 MCP tools** (**13 local offline CLI tools** — including `gitgo_check` with `staged`, `base`, `full`, `allowlist`, and offline `changeset_file` — plus **15 optional GitGo Cloud account tools**), **4 live `gitgo://` resources**, and **6 guided prompts** over stdio. Local tools work offline with no account.

[docs/agents.md](docs/agents.md) covers Codex, Cursor, Windsurf, Gemini CLI and the Claude Code plugin.

## CI

```yaml
- uses: gitgo-hq/gitgo@v1
  with:
    from: specs/old.json
    to: specs/new.json
```

[docs/github-action.md](docs/github-action.md) lists all inputs (including `mode: check`) and outputs.

## What leaves your machine

Most commands never use the network. These do, and only when you run them:

| Command | Sends to | What |
| --- | --- | --- |
| `gitgo check` with dependency checks on (plain `gitgo check`, or `--deps`), without `--offline` | `api.osv.dev` | Package names and versions from your lockfiles, private packages included |
| `gitgo scan --model ...` | Anthropic, OpenAI, or the OpenAI-compatible URL you set | Files that mention the API, in parts, with secrets masked; key, certificate and `.env` files are never sent |
| `gitgo auth`, `gitgo runner`, account tools in `gitgo mcp` | `gitgo.dev`, or `GITGO_API_URL` | Requests for your GitGo account, after you sign in |
| `gitgo bump --list-specs` | Nothing | Prints URLs for you to download |

Model calls use your own API key. The code for each of these is in `crates/gitgo-cli/src/check.rs`, `crates/gitgo-cli/src/model.rs`, `crates/gitgo-llmscan/src/redact.rs`, `crates/gitgo-cli/src/auth.rs` and `crates/gitgo-mcp/src/cloud.rs`.

## Layout

| Path | What it is |
| --- | --- |
| `crates/gitgo-cli` | The `gitgo` command |
| `crates/gitgo-mcp` | The MCP server (`gitgo mcp`, `gitgo-mcp`) |
| `crates/gitgo-merge` | Branch map, merge train, conflict jobs, snapshots, merge gates |
| `crates/gitgo-sec` | Security rules and secret catalog |
| `crates/gitgo-inventory` | Lockfile and manifest parsing, vendor detection, `.gitgo/config.toml` |
| `crates/gitgo-spec`, `crates/gitgo-graphql` | OpenAPI and GraphQL parsing and diffing |
| `crates/gitgo-ast` | Call-site scanning for TypeScript, JavaScript and Python |
| `crates/gitgo-llmscan` | Model-assisted scanning for other languages, with redaction |
| `crates/gitgo-bump` | SDK and API version change detection |
| `crates/gitgo-core` | Shared types and commit attribution helpers |
| `action.yml`, `action/` | The GitHub Action |
| `integrations/` | Claude Code plugin, `AGENTS.md` snippet, Homebrew formula |
| `security/vault.ts` | Browser-side encryption the GitGo dashboard uses before a provider key leaves the browser |

## Build and test

```sh
cargo build --release -p gitgo-cli -p gitgo-mcp
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Security & Changelog

See [SECURITY.md](SECURITY.md) to report a vulnerability and [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

Apache License 2.0. See [LICENSE](LICENSE).
