# Scanning code in every language

**Self-maintaining APIs. Verified upgrade PRs before prod breaks.**

`gitgo scan` parses TypeScript, JavaScript and Python itself. With `--model`, it also scans code in every other language (Go, Ruby, Java, C#, PHP, Kotlin, Rust, Elixir, Swift and the rest, plus templates, CI files and files whose language has no name) with a model, on your own key.

```sh
export ANTHROPIC_API_KEY=...
gitgo scan --from old.json --to new.json --model anthropic .
```

For an OpenAI-compatible API:

```sh
export OPENAI_API_KEY=...
export OPENAI_BASE_URL=https://api.openai.com/v1   # or another compatible provider
gitgo scan --from old.json --to new.json --model openai --model-id <model> .
```

Without `--model`, nothing leaves your machine. When files in other languages mention the API, `gitgo scan` says how many on stderr.

## What is sent

- Only files that mention the vendor, a changed endpoint, operation or webhook, or a word you add in `terms`.
- Never keys, certificates, credential stores or `.env` files, whatever the config says.
- Secrets in the text that is sent are masked first: vendor keys, tokens, JWTs, private keys, passwords in URLs, and values given to names such as `password`, `secret`, `token` or `api_key`.

Each line the model reports is checked against the file before it becomes a finding: it must name words of the change it is reported for. A line the model cannot tie to the operation is left out unless you pass `--include-heuristic`.

## `.gitgo/scanner.toml`

Optional. Put it at the repository root, or pass another file with `--scanner-config`.

```toml
[model]
# Languages to read, by id, name or alias. "*" reads every language.
languages = ["*"]
exclude_languages = ["php"]
# programming, markup, config, data, prose. Default: programming, markup, config.
kinds = ["programming", "markup", "config"]
# Read files whose language has no name; the model says what it is.
unknown_files = true
# Also read TypeScript, JavaScript and Python with the model.
parsed_languages = false
include = ["services/**"]
exclude = ["legacy/**"]
include_tests = false
# Extra words that make a file worth reading: wrapper or client names.
terms = ["BillingClient"]
# Limits. The repository's own file can lower them but not raise them;
# a file passed with --scanner-config can.
max_files = 300
max_file_bytes = 1048576
max_calls = 150
chunk_lines = 400
concurrency = 4
max_changes = 300
info_changes = false

# Extra extensions and file names.
[model.extensions]
inc = "php"
[model.filenames]
"Billfile" = "ruby"

# A note the model reads with each file in a language.
[model.hints]
go = "Our Stripe calls go through internal/pay, which wraps stripe-go."

# A language of your own.
[[model.language]]
id = "zimbu"
extensions = ["zu"]
hint = "Zimbu calls HTTP APIs with http.get(url)."
```

`enabled = false` turns model scanning off for the repository.

## In CI and coding agents

- GitHub Action: set `model: anthropic` or `model: openai` and pass the key in `env`. See [the Action guide](github-action.md#code-in-other-languages).
- MCP: pass `model` to `gitgo_scan`. The key comes from the environment the MCP server runs in.
