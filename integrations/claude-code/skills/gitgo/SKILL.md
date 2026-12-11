---
name: gitgo
description: Self-maintaining APIs and pre-commit safety checks. Use before and after upgrading a vendor SDK or pinned API version, when a pull request changes an OpenAPI or GraphQL schema, or before committing to run deterministic security, conflict, and branch-overlap checks.
---

# GitGo

**Self-maintaining APIs. Verified upgrade PRs before prod breaks.**

GitGo compares two versions of an API description (OpenAPI 3.0 or 3.1 in JSON or YAML, or a GraphQL schema) to find the exact call sites breaking changes hit, and runs zero-token deterministic security, secret, dependency, and parallel-branch safety checks locally over MCP (`gitgo mcp`) or the CLI (`gitgo`).

## When to use it

- Before bumping a vendor SDK or the API version a client pins (for example `apiVersion: '2025-03-31.basil'`).
- When a pull request edits an OpenAPI or GraphQL file this service publishes: check that it does not break its own clients.
- Before editing shared files across parallel branches or committing: call `gitgo_branch_map` and `gitgo_check` (supports working tree, `staged`, `base`, `full: true`, repeatable `allowlist`, and offline `changeset_file`).
- After fixing the reported call sites, to confirm nothing is left.

## How

1. Get both API descriptions as local files: the version the code uses now (`from`) and the one you are moving to (`to`). Many vendors publish their OpenAPI files in a public repository; download the two versions you need. For a spec tracked in this repository, `git show <base>:path/to/openapi.yaml > /tmp/old.yaml` gives the old one.
2. Call the `gitgo_scan` tool with `from`, `to` and, if the code lives in a subdirectory, `path`. Without the MCP server, run `gitgo scan --from OLD --to NEW --json .` instead.
3. Read the result. The calls GitGo found are the entries in `usages` that have an `operation`; client set-ups and version pins have none. If there are no calls and `name_only` is empty, GitGo found no calls to this API and checked no code; go to `gitgo_diff` instead (see Limits). If there are no calls but `name_only` has entries, GitGo found SDK calls it could not tie to an operation, for example because the client is created outside `path`: scan from the repository root, or pass `include_heuristic`. `gate` is `fail` when something reached `fail_on` (default `breaking`). Each entry in `findings` gives `location` (`file:line:column`, one-based), `severity`, `rule_id` and a message naming the operation and the field that changed. File paths are relative to `path`. Cite those locations; the spans under `impacts` are zero-based.
4. Fix each breaking impact at the reported line. Treat `risky` impacts (for example a new enum value a `switch` does not handle) as review items.
5. Run `gitgo_scan` again until `gate` is `pass`, run `gitgo_check` to verify zero secrets, conflict markers, or security regressions, then run the project's tests.

`gitgo_diff` compares two descriptions without reading code. `gitgo_usages` lists the vendor API calls GitGo found, which helps when a scan reports nothing and you expected it to. `gitgo_bump` detects vendor SDK and API version bumps since a base ref.

## Limits

- GitGo parses TypeScript, JavaScript and Python itself. For code in any other language (Go, Ruby, Java, C#, PHP, Kotlin, Rust and the rest), pass `model` (`anthropic` or `openai`) to `gitgo_scan`: those files are scanned with a model on the user's own key (`ANTHROPIC_API_KEY`, or `OPENAI_API_KEY` with `model_id`). Only files that mention the API are sent, never keys, certificates or `.env` files, and secrets in them are masked. Ask the user before turning it on. Without `model`, code in other languages is not scanned.
- In TypeScript, JavaScript and Python, `gitgo_scan` matches calls made through the Stripe and Shopify SDKs (and raw `fetch` to `api.stripe.com`). For any other API it matches `fetch` and `axios` calls in TypeScript and JavaScript, also through a request helper in the same file. Generated clients, Python HTTP calls and helpers imported from another file are not matched. A scan with no `usages` entry that has an `operation`, and an empty `name_only` list, checked no code: it does not mean nothing breaks. For those APIs, run `gitgo_diff` and find the callers of each changed operation yourself.
- Impacts matched by field name only are left out unless you pass `include_heuristic`; check those by hand.
- Exit code 2 (a tool error) means a file could not be read or parsed. The message says which.
