## API upgrades & safety checks (GitGo)

Before changing an SDK version, an API client, or the vendor API version this code pins, run GitGo and fix what it reports:

    gitgo scan --from <old-openapi-file> --to <new-openapi-file> --json .

For code in other languages (Go, Ruby, Java, C#, PHP and the rest), add `--model anthropic` (with `ANTHROPIC_API_KEY` set) or `--model openai`; it sends the files that mention the API to that provider, so ask first.

Count the calls first: they are the entries in `usages` that have an `operation` (client set-ups and version pins have none). Exit 0 with one or more calls: none of the calls GitGo found break. Exit 0 with no calls and an empty `name_only` list: GitGo found no calls to this API (it matches Stripe and Shopify SDK calls, and `fetch` and `axios` calls in TypeScript and JavaScript, not generated clients), so check the callers of each change from `gitgo diff <old> <new> --json` by hand. Exit 0 with no calls but entries in `name_only`: GitGo found SDK calls it could not tie to an operation (for example, the client is created outside the scanned path); scan the repository root or add `--include-heuristic`. Exit 1: `findings` in the JSON lists each affected `file:line:column` (one-based) with its `rule_id`; fix those and run it again. Exit 2: read the error on stderr.

Before committing, run `gitgo check --offline --json` (or `gitgo_check` over MCP) to catch secrets, conflict markers, hidden Unicode, and deterministic security issues, and `gitgo merge map --json` (or `gitgo_branch_map`) to check for overlapping worktrees. When this repository changes its own OpenAPI or GraphQL schema, run `gitgo diff <old> <new>` and do not merge a breaking change without a version bump.
