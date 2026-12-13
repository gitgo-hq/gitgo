# GitGo GitHub Action

**Self-maintaining APIs. Verified upgrade PRs before prod breaks.**

The action runs the `gitgo` CLI in a workflow. It annotates each affected line on the pull request, writes a summary to the run page, and fails the step when a finding reaches `fail-on`.

Pin it to a release tag: a tag downloads a prebuilt binary and checks its SHA-256. Any other ref builds the CLI from source, which needs Rust on the runner and takes a few minutes.

GitGo finds call sites made through the Stripe and Shopify SDKs, and raw `fetch` calls to `api.stripe.com`, in TypeScript, JavaScript and Python. With `model: anthropic` or `model: openai` it also scans code in every other language (Go, Ruby, Java, C#, PHP, Kotlin, Rust and the rest) with a model, on your own key; see [Code in other languages](#code-in-other-languages). For any other API, it finds `fetch` and `axios` calls in TypeScript and JavaScript whose URL it can read, also through a request helper defined in the same file. It does not match generated clients (openapi-generator, orval, openapi-fetch), Python HTTP calls, or a request helper imported from another file. For code that calls an API those ways, compare the description itself with `scan: 'false'` (see [Check your own API](#check-your-own-api-before-you-publish-it)). When a scan finds no calls to the API at all, the step says so with a warning instead of passing quietly.

## Check a vendor API upgrade

Your code calls a vendor API, and you keep the vendor's OpenAPI file in the repository. When a pull request updates that file, GitGo reports the code the update breaks.

```yaml
name: api-upgrade
on: pull_request
permissions:
  contents: read
jobs:
  gitgo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gitgo-hq/gitgo@v1
        with:
          spec: vendor/stripe/openapi.json
```

With `spec`, GitGo reads the file at the pull request's base commit (fetching it if the checkout is shallow) and compares it with the checked-out version. If the file is new, there is nothing to compare and the step passes; if it was renamed, it is compared with the old name. The file must be committed: a spec generated in an earlier step has no base version in git, so the step stops with an error. Compare generated files with `from` and `to`.

To compare two files you already have, use `from` and `to` instead:

```yaml
      - uses: gitgo-hq/gitgo@v1
        with:
          from: specs/stripe-2022-08-01.json
          to: specs/stripe-2022-11-15.json
          path: services/payments
```

## Check a dependency bot's SDK upgrade

When Renovate, Dependabot or a person moves the Stripe or Shopify SDK to a version that sends a newer API version, or changes the API version pinned in code, GitGo reports the code the new version breaks. Leave `spec`, `from` and `to` empty:

```yaml
name: sdk-upgrade
on: pull_request
permissions:
  contents: read
jobs:
  gitgo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gitgo-hq/gitgo@v1
```

GitGo reads the version changes in `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `poetry.lock` and `uv.lock`, and API versions pinned in code (`apiVersion: '2024-06-20'`, `stripe.api_version`, Shopify `ApiVersion.October24`). It maps each SDK release to the API version it sends, downloads Stripe's API descriptions for both versions from the [stripe/openapi](https://github.com/stripe/openapi) repository, and scans the checked-out code for what changed between them. A pull request that changes no version passes without a check.

When the code pins an API version (`apiVersion: '2025-02-24.acacia'`), an SDK upgrade on its own keeps sending that version, so the check passes and the summary says the version is unchanged. A new SDK major usually expects a newer pin: the check compares the two API versions as soon as the pull request moves the pin too.

Shopify versions are reported but not compared yet. Stripe SDKs before stripe-node 12 and stripe-python 6 send the account's default API version, which GitGo cannot see; pin the version in code to have those upgrades compared.

The report for this check is JSON, not SARIF, so the [code scanning](#code-scanning) upload does not apply to it.

Run the same check locally with the CLI. `--list-specs` prints one line per API description it needs (vendor, version, download URL, file name); download each, then run the check:

```sh
gitgo bump --base origin/main --list-specs | while read -r vendor api url file; do
  [ "$url" = - ] || curl -fsSL --create-dirs -o "specs/$file" "$url"
done
gitgo bump --base origin/main --specs specs
```

A changed call to a Stripe API version whose description is not in `--specs` or the default cache (`~/.cache/gitgo/specs`) is not checked. The check reports one notice per API version without downloading anything. `gitgo check --api --specs DIR` takes the same directory. `gitgo bump --require-checked` exits 3 instead when a moved or used version was not checked, and its first output line names the descriptions to get.

## Check your own API before you publish it

If the repository publishes an OpenAPI file, compare it without scanning code:

```yaml
      - uses: gitgo-hq/gitgo@v1
        with:
          spec: openapi.yaml
          scan: 'false'
```

Each breaking or risky change is annotated on the spec file at the operation it changes, and listed in the run summary with its method and path. A removed operation has no line left in the file, so its annotation is on the file.

If the repository also calls this API with `fetch` or `axios` in TypeScript or JavaScript, add a second job that leaves `scan` at `true` to get the lines each change breaks, such as a read of a removed field. With a generated client, a Python client, or a request helper imported from another file, GitGo finds no calls: the step warns that no code was checked and passes, so keep the `scan: 'false'` step to fail on the change itself.

## Code in other languages

Set `model` and pass your key from a secret. Only files that mention the API are sent to the provider, never keys, certificates or `.env` files, and secrets in the sent text are masked.

```yaml
      - uses: gitgo-hq/gitgo@v1
        with:
          spec: vendor/stripe/openapi.json
          model: anthropic
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

For an OpenAI-compatible API, use `model: openai`, set `OPENAI_API_KEY`, and give the model with `model-id` (and `OPENAI_BASE_URL` for a provider other than OpenAI). A `.gitgo/scanner.toml` in the repository picks languages, paths and limits.

## Code scanning

When scanning with `spec`, or `from` and `to`, the `report` output is a SARIF 2.1.0 file. Upload it to see findings in the Security tab and as pull request annotations that persist across runs:

```yaml
    permissions:
      contents: read
      actions: read # private repositories only
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - id: gitgo
        uses: gitgo-hq/gitgo@v1
        continue-on-error: true
        with:
          spec: vendor/stripe/openapi.json
      - if: steps.gitgo.outputs.report != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.gitgo.outputs.report }}
      - if: steps.gitgo.outputs.gate != 'pass'
        run: exit 1
```

The upload step is skipped when there is no report: when the spec is new in the pull request, or when GitGo could not run. The last step checks for anything but `pass`, so a run where GitGo could not run (`gate` is `error`) or could not be installed (`gate` is empty) also fails the job.

Code scanning on private repositories needs GitHub Advanced Security. The step's own annotations work without it.

## Summary footer and pull request comments

Every run writes a plain-text verdict to `outputs.summary-line` (for example, `Checked by gitgo — 2 breaking API changes blocked` or `Checked by gitgo — no breaking changes`) and appends a one-line `Checked by [GitGo](https://gitgo.dev) — <verdict>` footer to the job summary. Set `badge: 'false'` to omit the footer.

By default, GitGo never posts pull request comments (`pr-comment: 'false'`), so `contents: read` workflows keep working with no extra permissions. To post or update a single sticky comment on pull requests only when breaking, blocking, or risky findings are caught (with zero noise on clean pull requests), set `pr-comment: on-findings` and grant `pull-requests: write`:

```yaml
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: gitgo-hq/gitgo@v1
        with:
          spec: vendor/stripe/openapi.json
          pr-comment: on-findings
```

Set `pr-comment: always` to keep the sticky summary comment updated on clean pull requests as well. On fork pull requests or workflows without `pull-requests: write`, commenting degrades to a notice without failing the check.

## Run deterministic security, secret and dependency checks

Set `mode: check` to run `gitgo check --security --deps --api` on pull requests (comparing against the base commit when present, or the full tree otherwise) and emit a SARIF 2.1.0 report with inline annotations:

```yaml
      - uses: gitgo-hq/gitgo@v1
        with:
          mode: check
          fail-on: block
```

## Inputs

| Input | Default | What it does |
| --- | --- | --- |
| `mode` | `auto` | `auto` runs API spec diff/scan when `spec` or `from`+`to` are set, else SDK bump checks. `check` runs unified deterministic security, secret, dependency and external API checks with SARIF 2.1.0 output. |
| `spec` | | API description tracked in the repository; compared at the base commit and at the head. Leave `spec`, `from` and `to` empty to check SDK and API version changes. |
| `from`, `to` | | Two API descriptions to compare, instead of `spec`. |
| `scan` | `true` | `false` only compares the descriptions. |
| `path` | `.` | Directory or file to scan, with `spec`, `from` and `to`, or `mode: check`. The SDK and API version check always scans the whole repository. |
| `fail-on` | `breaking` | `breaking`, `risky` or `never` in `mode: auto`; `block`, `warn` or `never` in `mode: check` (`breaking` maps to `block`, `risky` maps to `warn`). |
| `include-tests` | `false` | Scan test files too. |
| `include-heuristic` | `false` | Also report matches by field name only. |
| `model` | | `anthropic` or `openai`: also scan code in every other language with a model, on your own key (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY` in `env`). |
| `model-id` | `claude-opus-5-5` for Anthropic | The model to use with `model`. Required for `openai` unless `OPENAI_MODEL` is set. |
| `base` | pull request base, merge queue base, or the commit before a push | Commit, branch or tag to read `spec` from, or to compare SDK and API versions with. A branch such as `main` is fetched from `origin` when the checkout doesn't have it. Give a commit as its full 40-character SHA: a short one can't be fetched. |
| `annotations` | `true` | Annotate affected lines. GitHub shows at most 10 error and 10 warning annotations per step; the summary says how many more there are. |
| `badge` | `true` | Append the one-line `Checked by [GitGo](https://gitgo.dev) — <verdict>` footer to the job summary and any pull request comment. |
| `pr-comment` | `false` | Post or update a single sticky pull request comment: `false` (disabled), `on-findings` (only when breaking, blocking, or risky findings are caught), or `always`. Needs `pull-requests: write`; degrades to a notice if unavailable. |
| `version` | the action's tag | gitgo release to download: `v1.1.1`, `1.1.1`, a major tag such as `v1`, or `latest`. The step fails when that release has no binary for the runner. Without it, `uses: ./` or a branch builds the CLI from source. |

## Outputs

| Output | Value |
| --- | --- |
| `gate` | `pass` or `fail`, by `fail-on`; `error` when GitGo could not run; empty when gitgo could not be installed. |
| `breaking` | Number of breaking findings (or blocking findings in `mode: check`). |
| `report` | Path of the SARIF 2.1.0 (scan or `mode: check`) or JSON (compare only, or SDK and API versions) report. |
| `summary-line` | Plain-text one-line verdict (for example, `Checked by gitgo — 2 breaking API changes blocked` or `Checked by gitgo — no breaking changes`). |

The step exits 0 on pass, 1 when a finding reaches `fail-on`, and 2 when GitGo could not run (a missing file, an unparseable spec). Exit 2 is never a pass.

## What the job needs

- A checkout of the repository in the workspace: `actions/checkout` before GitGo, without its `path` input. The default shallow checkout of a pull request (its merge commit) is enough; GitGo fetches the base commit itself. If you check out the pull request's own head (`ref: ${{ github.head_ref }}`), add `fetch-depth: 0` so GitGo can compare with the commit the branch started from; otherwise changes made on the base branch since then show as removed.
- An event GitGo can compare: `pull_request`, `merge_group`, `push` or `workflow_dispatch`. Under `pull_request_target`, `actions/checkout` checks out the base branch, so there is nothing to compare and the step stops with an error; use `pull_request`.
- `git` and `jq` on the runner, and `curl` for the SDK and API version check, which downloads Stripe's API descriptions from `raw.githubusercontent.com`. GitHub-hosted runners have all three. In a job `container:`, install them in a step before `actions/checkout`: without git, `actions/checkout` downloads the files with no history, and GitGo stops with an error.
- Linux with glibc, macOS or Windows. The Linux release binaries don't run on Alpine or other musl images.

A run with no base commit to compare with (a push that creates a branch, or `workflow_dispatch`) passes with a notice. Set `base`, for example `base: main`, to check those runs against a branch.

## Hand the findings to a coding agent

The report is plain JSON, so an agent step can fix what GitGo found. See [agents.md](agents.md#in-ci).
