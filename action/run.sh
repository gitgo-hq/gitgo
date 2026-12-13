#!/usr/bin/env bash
# Runs gitgo for action.yml: picks the two API descriptions, runs the scan or
# the diff, then writes outputs, annotations and the job summary. With no
# spec, from or to, checks the vendor SDK and API version changes since the
# base commit instead (`gitgo bump`).
#
# Exit status follows the CLI: 0 pass, 1 a finding reached fail-on, 2 error.
set -euo pipefail
# The step's stdout, also inside $(...): see show_stderr.
exec 3>&1

# One directory per step, so two GitGo steps in a job keep their own reports.
mkdir -p "${RUNNER_TEMP:-/tmp}"
out_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/gitgo.XXXXXX")"
trap 'rm -f "$out_dir/curl-auth.cfg"' EXIT
put() { echo "$1=$2" >> "$GITHUB_OUTPUT"; }
# Workflow command data and properties, escaped as the runner expects.
esc() { local s="${1//%/%25}"; s="${s//$'\r'/%0D}"; echo "${s//$'\n'/%0A}"; }
prop() { local s; s="$(esc "$1")"; s="${s//:/%3A}"; echo "${s//,/%2C}"; }
fail() {
  echo "::error title=GitGo::$(esc "$1")"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then printf '### GitGo: error\n\n%s\n' "$1" >> "$GITHUB_STEP_SUMMARY"; fi
  put gate error
  exit 2
}
# "1 finding", "2 findings"; irregular forms via `plural N one many`.
count() { if [ "$1" = 1 ]; then echo "1 $2"; else echo "$1 $2s"; fi; }
plural() { if [ "$1" = 1 ]; then echo "1 $2"; else echo "$1 $3"; fi; }

# Understated one-line summary footer, skipped when `badge: false`.
badge_footer() {
  [ "${INPUT_BADGE:-true}" = true ] || return 0
  printf '\nChecked by [GitGo](https://gitgo.dev) — %s\n' "$1"
}

# Crisp one-line verdict for API bump/scan/diff runs.
api_verdict() {
  local b="${1:-0}" r="${2:-0}" g="${3:-pass}" clean="${4:-no breaking changes}"
  if [ "$b" -gt 0 ]; then
    local b_text
    b_text="$(plural "$b" "breaking API change" "breaking API changes")"
    if [ "$g" = fail ]; then
      if [ "$r" -gt 0 ]; then
        echo "${b_text} blocked, $(plural "$r" "risky change" "risky changes")"
      else
        echo "${b_text} blocked"
      fi
    else
      if [ "$r" -gt 0 ]; then
        echo "${b_text}, $(plural "$r" "risky change" "risky changes") found"
      else
        echo "${b_text} found"
      fi
    fi
  elif [ "$r" -gt 0 ]; then
    local r_text
    r_text="$(plural "$r" "risky API change" "risky API changes")"
    if [ "$g" = fail ]; then
      echo "${r_text} blocked"
    else
      echo "${r_text}"
    fi
  else
    echo "$clean"
  fi
}

# Crisp one-line verdict for `mode: check` runs.
check_verdict() {
  local b="${1:-0}" w="${2:-0}"
  if [ "$b" -gt 0 ] && [ "$w" -gt 0 ]; then
    echo "$(plural "$b" "blocking finding" "blocking findings"), $(plural "$w" "warning" "warnings")"
  elif [ "$b" -gt 0 ]; then
    plural "$b" "blocking finding" "blocking findings"
  elif [ "$w" -gt 0 ]; then
    plural "$w" "warning" "warnings"
  else
    echo "all checks passed"
  fi
}

pass_without_check() {
  local verdict="nothing to compare"
  echo "::notice title=GitGo::$(esc "$1")"
  put gate pass
  put breaking 0
  put summary-line "Checked by gitgo — ${verdict}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ "${INPUT_BADGE:-true}" = true ]; then
    printf 'Checked by [GitGo](https://gitgo.dev) — %s\n' "$verdict" >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 0
}

fail_on="${INPUT_FAIL_ON:-breaking}"
case "${INPUT_MODE:-auto}" in
  check)
    case "$fail_on" in breaking | block | risky | warn | never) ;; *) fail "fail-on must be block, warn, breaking, risky or never, not '$fail_on'" ;; esac
    ;;
  *)
    case "$fail_on" in breaking | risky | never) ;; *) fail "fail-on must be breaking, risky or never, not '$fail_on'" ;; esac
    ;;
esac
for flag in INPUT_SCAN INPUT_INCLUDE_TESTS INPUT_INCLUDE_HEURISTIC INPUT_ANNOTATIONS INPUT_BADGE; do
  case "${!flag:-}" in
    true | false | '') ;;
    *) fail "$(echo "${flag#INPUT_}" | tr 'A-Z_' 'a-z-') must be true or false, not '${!flag}'" ;;
  esac
done
case "${INPUT_PR_COMMENT:-false}" in
  false | on-findings | always) ;;
  *) fail "pr-comment must be false, on-findings or always, not '${INPUT_PR_COMMENT}'" ;;
esac
case "${INPUT_MODEL:-}" in '' | anthropic | openai) ;; *) fail "model must be anthropic, openai or empty, not '${INPUT_MODEL}'" ;; esac
model_note=""
model_note_md=""
if [ -z "${INPUT_MODEL:-}" ]; then
  model_note=" Set model: anthropic or model: openai to scan code in every language with your own key."
  model_note_md=" Set \`model: anthropic\` or \`model: openai\` to scan code in every language with your own key."
fi
command -v jq >/dev/null 2>&1 ||
  fail "this job has no jq, which GitGo needs. In a job container, install it in a step before GitGo (apt-get install -y jq), or run the job on ubuntu-latest."
# jq on Windows ends its lines with CRLF, and the CR would end up in outputs,
# annotations and the summary.
if [ "${RUNNER_OS:-}" = Windows ]; then jq() { command jq "$@" | tr -d '\r'; }; fi

# esc and prop escape workflow command data and properties. urldecode turns a
# SARIF uri (percent-encoded UTF-8) back into the path.
# shellcheck disable=SC2016 # a jq program: its $ names are jq's, not the shell's
esc_jq='def esc: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
  def prop: esc | gsub(":"; "%3A") | gsub(","; "%2C");
  def utf8: reduce .[] as $b ({cps: [], cp: 0, need: 0};
      if .need > 0 then .cp = .cp * 64 + ($b % 64) | .need -= 1 | if .need == 0 then .cps += [.cp] else . end
      elif $b < 128 then .cps += [$b]
      elif $b >= 240 then .cp = $b % 8 | .need = 3
      elif $b >= 224 then .cp = $b % 16 | .need = 2
      elif $b >= 192 then .cp = $b % 32 | .need = 1
      else .cps += [65533] end) | .cps | implode;
  def urldecode: [scan("(?:%[0-9A-Fa-f]{2})+|[^%]+|%")]
    | map(if test("^%[0-9A-Fa-f]{2}") then [scan("%([0-9A-Fa-f]{2})") | .[0] | ascii_downcase | explode
        | map(if . >= 97 then . - 87 else . - 48 end) | .[0] * 16 + .[1]] | utf8 else . end)
    | join("");'

# A path in the workspace, relative to it and normalised (no `.`, `..` or
# doubled slashes, which GitHub would not match to a file): `spec` and `path`
# can be given as ${{ github.workspace }}/... Fails for a path outside it.
rel() {
  local p="$1" ws="$PWD" part out=() parts=()
  # On Windows, ${{ github.workspace }} is D:\a\repo\repo and $PWD is /d/a/repo/repo.
  if [ "${RUNNER_OS:-}" = Windows ] && command -v cygpath >/dev/null 2>&1; then
    case "$p" in [A-Za-z]:[\\/]*) p="$(cygpath -u "$p")" ;; esac
  fi
  case "$p" in
    "$ws") p=. ;;
    "$ws"/*) p="${p#"$ws"/}" ;;
    /*) return 1 ;;
  esac
  IFS=/ read -r -a parts <<< "$p"
  if [ "${#parts[@]}" -gt 0 ]; then
    for part in "${parts[@]}"; do
      case "$part" in
        '' | .) ;;
        ..) if [ "${#out[@]}" -eq 0 ]; then return 1; fi; unset "out[$((${#out[@]} - 1))]" ;;
        *) out+=("$part") ;;
      esac
    done
  fi
  if [ "${#out[@]}" -eq 0 ]; then echo .; return 0; fi
  local IFS=/
  echo "${out[*]}"
}

# Markdown table cell and inline-code escaping for untrusted spec/code text.
# shellcheck disable=SC2016
md_jq='def md:
    tostring
    | gsub("[\u0000-\u001f\u007f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"; " ")
    | gsub("\\\\"; "\\\\")
    | gsub("\\|"; "\\|")
    | gsub("<"; "&lt;")
    | gsub(">"; "&gt;")
    | gsub("\\["; "\\[")
    | gsub("\\]"; "\\]")
    | gsub("`"; "&#96;")
    | gsub("@"; "&#64;");
  def code:
    tostring
    | gsub("[\u0000-\u001f\u007f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]"; " ")
    | gsub("(?<bs>\\\\*)\\|"; "\(.bs)\(.bs)\\|")
    | (([scan("`+") | length] | max) // 0) as $max
    | ("`" * ($max + 1)) as $f
    | if $max > 0 or (test("^ | $") and test("[^ ]")) then
        "\($f) \(.) \($f)"
      else
        "\($f)\(.)\($f)"
      end;'

# Whether `pr-comment` should post/update for this run's finding count.
should_comment() {
  local mode="${INPUT_PR_COMMENT:-false}" count="${1:-0}"
  case "$mode" in
    always) return 0 ;;
    on-findings) [ "$count" -gt 0 ] ;;
    *) return 1 ;;
  esac
}

# Upsert a single sticky pull request summary comment marked with
# `<!-- gitgo-pr-summary -->`. Never fails the check: missing permissions,
# fork PRs, or API errors degrade to a `::notice::`.
upsert_pr_comment() {
  local findings_count="$1" verdict="$2" body_file="$3"
  should_comment "$findings_count" || return 0
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || return 0

  local pr_number="${PR_NUMBER:-}"
  if [ -z "$pr_number" ] && [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "$GITHUB_EVENT_PATH" ]; then
    pr_number="$(jq -r '.pull_request.number // empty' "$GITHUB_EVENT_PATH" 2>/dev/null || true)"
  fi
  [[ "$pr_number" =~ ^[0-9]+$ ]] || return 0

  local head_repo="${PR_HEAD_REPO:-}" base_repo="${PR_BASE_REPO:-}"
  if [ -z "$head_repo$base_repo" ] && [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "$GITHUB_EVENT_PATH" ]; then
    head_repo="$(jq -r '.pull_request.head.repo.full_name // empty' "$GITHUB_EVENT_PATH" 2>/dev/null || true)"
    base_repo="$(jq -r '.pull_request.base.repo.full_name // empty' "$GITHUB_EVENT_PATH" 2>/dev/null || true)"
  fi
  if [ "${PR_IS_FORK:-false}" = true ] || { [ -n "$base_repo" ] && [ "$head_repo" != "$base_repo" ]; }; then
    echo "::notice title=GitGo::$(esc "pr-comment skipped on fork pull request")"
    return 0
  fi

  local repo="${GITHUB_REPOSITORY:-}"
  if ! [[ "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
    echo "::notice title=GitGo::$(esc "pr-comment skipped: GITHUB_REPOSITORY is not set")"
    return 0
  fi

  local gh_token="${GITHUB_TOKEN:-${ACTION_GITHUB_TOKEN:-}}"
  if [ -z "$gh_token" ]; then
    echo "::notice title=GitGo::$(esc "pr-comment skipped: GITHUB_TOKEN is not set")"
    return 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "::notice title=GitGo::$(esc "pr-comment skipped: curl is not installed")"
    return 0
  fi

  local full_body="$out_dir/pr-comment-full.md"
  local payload="$out_dir/pr-comment-payload.json"
  local resp="$out_dir/pr-comment-resp.json"
  local cfg="$out_dir/curl-auth.cfg"
  local marker='<!-- gitgo-pr-summary -->'
  {
    printf '%s\n' "$marker"
    cat "$body_file"
    badge_footer "$verdict"
  } > "$full_body"

  # Cap body cleanly below GitHub's 65,536-character comment limit using jq
  # character slicing so multi-byte UTF-8 characters (e.g. `—`, `→`) are never
  # split mid-codepoint.
  local trunc_tail="$out_dir/pr-comment-trunc-tail.md"
  {
    printf '\n\n_(Truncated. See the workflow run summary for the full list.)_\n'
    badge_footer "$verdict"
  } > "$trunc_tail"
  jq -n --rawfile body "$full_body" --rawfile tail "$trunc_tail" '
    {body: (if ($body | length) > 60000 then $body[:59800] + $tail else $body end)}
  ' > "$payload"

  # Write bearer header to a 0600 curl config file so the token never appears in argv.
  (
    umask 077
    : > "$cfg"
    chmod 600 "$cfg"
    local safe_tok="${gh_token//$'\r'/}"
    safe_tok="${safe_tok//$'\n'/}"
    safe_tok="${safe_tok//\\/\\\\}"
    safe_tok="${safe_tok//\"/\\\"}"
    {
      printf 'header = "Authorization: Bearer %s"\n' "$safe_tok"
      printf 'header = "Accept: application/vnd.github+json"\n'
      printf 'header = "X-GitHub-Api-Version: 2022-11-28"\n'
      printf 'header = "User-Agent: gitgo-action"\n'
    } > "$cfg"
  )

  local api_url="${GITHUB_API_URL:-https://api.github.com}"
  api_url="${api_url%/}"

  local existing_id='' fallback_bot_id='' page=1 http_code='' page_count=0
  while [ "$page" -le 5 ]; do
    http_code="$(curl -sS --max-time 30 -K "$cfg" \
      -w '%{http_code}' -o "$resp" \
      "${api_url}/repos/${repo}/issues/${pr_number}/comments?per_page=100&page=${page}" 2>/dev/null || echo "000")"
    if [ "$http_code" != 200 ]; then
      echo "::notice title=GitGo::$(esc "pr-comment skipped: GitHub API returned HTTP ${http_code} while listing comments (ensure permissions: pull-requests: write)")"
      rm -f "$cfg"
      return 0
    fi
    existing_id="$(jq -r --arg m "$marker" '[.[] | select((.user.login == "github-actions[bot]") and ((.body // "") | startswith($m)))][0].id // empty' "$resp" 2>/dev/null || true)"
    if [[ "$existing_id" =~ ^[0-9]+$ ]]; then
      break
    fi
    existing_id=''
    if [ -z "$fallback_bot_id" ]; then
      fallback_bot_id="$(jq -r --arg m "$marker" '[.[] | select((.user.type == "Bot") and ((.body // "") | startswith($m)))][0].id // empty' "$resp" 2>/dev/null || true)"
      if ! [[ "$fallback_bot_id" =~ ^[0-9]+$ ]]; then
        fallback_bot_id=''
      fi
    fi
    page_count="$(jq 'length' "$resp" 2>/dev/null || echo 0)"
    if [ "${page_count:-0}" -lt 100 ]; then
      break
    fi
    page=$((page + 1))
  done
  if [ -z "$existing_id" ]; then
    existing_id="$fallback_bot_id"
  fi

  local comments_url="${api_url}/repos/${repo}/issues/${pr_number}/comments"
  if [ -n "$existing_id" ]; then
    http_code="$(curl -sS --max-time 30 -K "$cfg" \
      -X PATCH \
      -H "Content-Type: application/json" \
      --data-binary "@$payload" \
      -w '%{http_code}' -o "$resp" \
      "${api_url}/repos/${repo}/issues/comments/${existing_id}" 2>/dev/null || echo "000")"
    if [ "$http_code" = 403 ] || [ "$http_code" = 404 ]; then
      http_code="$(curl -sS --max-time 30 -K "$cfg" \
        -X POST \
        -H "Content-Type: application/json" \
        --data-binary "@$payload" \
        -w '%{http_code}' -o "$resp" \
        "$comments_url" 2>/dev/null || echo "000")"
    fi
  else
    http_code="$(curl -sS --max-time 30 -K "$cfg" \
      -X POST \
      -H "Content-Type: application/json" \
      --data-binary "@$payload" \
      -w '%{http_code}' -o "$resp" \
      "$comments_url" 2>/dev/null || echo "000")"
  fi
  rm -f "$cfg"
  case "$http_code" in
    200 | 201) ;;
    *)
      echo "::notice title=GitGo::$(esc "pr-comment could not be saved: GitHub API returned HTTP ${http_code} (ensure permissions: pull-requests: write)")"
      ;;
  esac
  return 0
}

# GitHub keeps at most 10 error, 10 warning and 10 notice annotations per step
# and drops the rest without saying so. Passes 10 of each kind and counts the
# others for annotation_note.
cap_annotations() {
  GITGO_ANNOTATIONS_LEFT="$out_dir/annotations-left" awk '
    match($0, /^::[a-z]+/) { k = substr($0, 3, RLENGTH - 2); if (++n[k] > 10) { over++; next } }
    { print }
    END { print over + 0 > ENVIRON["GITGO_ANNOTATIONS_LEFT"] }
  '
}
annotation_note() {
  local over=0
  if [ -f "$out_dir/annotations-left" ]; then over="$(cat "$out_dir/annotations-left")"; fi
  if [ "${over:-0}" -gt 0 ]; then
    echo
    echo "GitHub shows at most 10 error and 10 warning annotations per step. Findings not annotated on the pull request: ${over}. The \`report\` output lists every one."
  fi
}

# The workspace must be a git checkout of the repository: comparing with the
# base commit reads it from git.
need_checkout() {
  command -v git >/dev/null 2>&1 ||
    fail "this job has no git, which GitGo needs to read the base commit. In a job container, install git in a step before actions/checkout: without git, actions/checkout downloads the files with no history."
  local err
  if ! err="$(git rev-parse --git-dir 2>&1 >/dev/null)"; then
    if [[ "$err" == *"dubious ownership"* ]]; then
      # A job container runs as root on a workspace the runner's user owns,
      # and git refuses to read it. Trust the workspace for this step only.
      local n="${GIT_CONFIG_COUNT:-0}"
      export "GIT_CONFIG_KEY_${n}=safe.directory" "GIT_CONFIG_VALUE_${n}=${PWD}" "GIT_CONFIG_COUNT=$((n + 1))"
    else
      fail "no git checkout in ${PWD}. Run actions/checkout before GitGo, without its path input. In a job container, install git first: without git, actions/checkout downloads the files with no history."
    fi
  fi
}

# Sets base_sha to the commit $1 names (a commit, a branch or a tag). A shallow
# checkout has only the head commit, and a branch such as `main` exists there
# only on origin, so anything not found locally is fetched from origin.
resolve_base() {
  local ref="$1" err
  base_sha="$(git rev-parse --verify --quiet "${ref}^{commit}")" && return 0
  base_sha="$(git rev-parse --verify --quiet "refs/remotes/origin/${ref#origin/}^{commit}")" && return 0
  # Fetched by name only. A `:` or a leading `+` makes the base a refspec
  # with a destination, and git fetch would write that branch or tag here.
  case "${ref#origin/}" in
    *:* | +*)
      fail "the base, ${ref}, is a refspec: it has a \`:\` or starts with \`+\`, so fetching it would write a branch in this checkout. Set base to a commit SHA, a branch or a tag." ;;
  esac
  # `--end-of-options` (git 2.24+): a base that starts with `-` is a
  # refspec, never an option such as `--upload-pack=<command>`. rev-parse
  # above runs nothing.
  local version major minor
  version="$(git --version)"
  version="${version#git version }"
  IFS=. read -r major minor _ <<< "$version"
  if [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] && (( major < 2 || (major == 2 && minor < 24) )); then
    fail "cannot fetch the base, ${ref}: this job's git is ${version%% *}, and GitGo needs git 2.24 or newer to fetch it. Install a newer git, or check out with fetch-depth: 0."
  fi
  if GIT_TERMINAL_PROMPT=0 git fetch --no-tags --depth=1 --end-of-options origin "${ref#origin/}" > "$out_dir/fetch.log" 2>&1; then
    base_sha="$(git rev-parse --verify --quiet 'FETCH_HEAD^{commit}')" && return 0
  fi
  # actions/checkout with persist-credentials: false leaves git no token.
  if grep -q -E 'could not read Username|Authentication failed|terminal prompts disabled' "$out_dir/fetch.log"; then
    fail "cannot fetch the base, ${ref}: git has no credentials for origin. Remove persist-credentials: false from actions/checkout, or check out with fetch-depth: 0."
  fi
  # A short SHA can't be fetched by name; only a full one can.
  if [[ "$ref" =~ ^[0-9a-fA-F]{4,39}$ ]]; then
    fail "cannot find the base, ${ref}, in this checkout, and git cannot fetch a short commit SHA from origin. Give the full 40-character SHA, or check out with fetch-depth: 0."
  fi
  # git's first fatal or error line says why; the lines after it are advice.
  err="$({ grep -m 1 -E '^(fatal|error): ' "$out_dir/fetch.log" || grep -v '^[[:space:]]*$' "$out_dir/fetch.log" | tail -n 1 || true; } | sed -E 's/^(fatal|error): //')"
  fail "cannot fetch the base, ${ref}, from origin: ${err:-git gave no reason}. Check out with fetch-depth: 0, or set base to a commit, branch or tag on origin."
}

# After resolve_base: a base that is the checked-out commit leaves nothing to
# compare. On a pull request that is a checkout mistake, not a pass.
not_head() {
  [ "$base_sha" = "$(git rev-parse HEAD)" ] || return 0
  case "${GITHUB_EVENT_NAME:-}" in
    pull_request_target)
      fail "the checked-out commit is the pull request's base, ${1}, so there is nothing to compare: under pull_request_target, actions/checkout checks out the base branch. Run GitGo on pull_request instead." ;;
    pull_request | merge_group)
      fail "the checked-out commit is the base, ${1}, so there is nothing to compare. Check out the pull request (actions/checkout with no ref)." ;;
  esac
  pass_without_check "the base, ${1}, is the checked-out commit; nothing to compare"
}

# On a pull request, the spec is compared with the base branch as it was where
# the pull request branched off. The default checkout (the merge commit) has
# the base as a parent. A checkout of the pull request's own head does not: use
# the merge base when the history has it, or say what the result includes.
merge_base_for_pr() {
  case "${GITHUB_EVENT_NAME:-}" in pull_request | pull_request_target) ;; *) return 0 ;; esac
  # Parent lines, read from the commit itself: a shallow checkout hides them from rev-parse.
  local parents mb
  parents="$(git cat-file -p HEAD | sed -n 's/^parent //p')"
  grep -q -x -F "$base_sha" <<< "$parents" && return 0
  git merge-base --is-ancestor "$base_sha" HEAD 2>/dev/null && return 0
  if mb="$(git merge-base "$base_sha" HEAD 2>/dev/null)" && [ -n "$mb" ]; then
    echo "::notice title=GitGo::$(esc "comparing with ${mb}, where this pull request branched off ${1}, not the latest commit of ${1}")"
    base_sha="$mb"
    return 0
  fi
  echo "::warning title=GitGo::$(esc "the checked-out commit is not the pull request's merge commit, and this checkout has no history to find where it branched off ${1}. Changes made on ${1} since then show as removed. Use actions/checkout with no ref, or with fetch-depth: 0.")"
}

# gitgo's stderr in the log, never read as workflow commands: its messages
# quote the API descriptions. Written to stdout, where the annotations go: the
# runner reads the two streams apart, and a stop-commands span open on one
# would swallow an annotation on the other.
show_stderr() {
  [ -s "$out_dir/stderr" ] || return 0
  local token
  token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  {
    echo "::stop-commands::${token}"
    cat "$out_dir/stderr"
    if [ -n "$(tail -c 1 "$out_dir/stderr")" ]; then echo; fi
    echo "::${token}::"
  } >&3
}

# gitgo's last error line, for the annotation.
cli_error() {
  show_stderr
  grep -v '^[[:space:]]*$' "$out_dir/stderr" | tail -n 1 | sed 's/^gitgo: //'
}

# The pull request's SDK and API version changes: download the vendor's API
# descriptions for both versions, then check the code against them.
check_versions() {
  local base="${INPUT_BASE:-${DEFAULT_BASE:-}}"
  if [ -z "$base" ] || [[ "$base" =~ ^0+$ ]]; then
    pass_without_check "no base commit to compare with (new branch or manual run); set base to check against a ref"
  fi
  # `gitgo bump` reports paths relative to the directory it is given, so it
  # always runs on the repository root to keep annotations on the right files.
  # A notice, not a warning: findings use up the 10 warnings GitHub shows.
  if [ -n "${INPUT_PATH:-}" ] && [ "${INPUT_PATH%/}" != . ]; then
    echo "::notice title=GitGo::$(esc "path '${INPUT_PATH}' is ignored when checking SDK and API version changes; the whole repository is scanned. path applies with spec, or from and to.")"
  fi
  command -v curl >/dev/null 2>&1 ||
    fail "this job has no curl, which GitGo needs to download the vendor's API descriptions. In a job container, install it in a step before GitGo (apt-get install -y curl), or run the job on ubuntu-latest."
  resolve_base "$base"
  not_head "$base"
  local specs="$out_dir/specs" list="$out_dir/specs.txt"
  gitgo bump --base="$base_sha" --list-specs -- . > "$list" 2> "$out_dir/stderr" ||
    fail "gitgo could not read the version changes: $(cli_error)"
  local vendor api url file
  while read -r vendor api url file; do
    [ -n "$file" ] && [ "$url" != - ] || continue
    mkdir -p "$(dirname "$specs/$file")"
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --max-time 300 -o "$specs/$file" "$url" ||
      fail "cannot download the $vendor API description for $api from $url. The runner needs access to that host."
  done < "$list"

  local report="$out_dir/gitgo-bump.json"
  local args=(bump --format=json "--fail-on=$fail_on" "--base=$base_sha" "--specs=$specs")
  if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ] && [ -n "${GITHUB_SHA:-}" ]; then
    args+=("--link-base=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/blob/${GITHUB_SHA}/")
  fi
  if [ "${INPUT_INCLUDE_TESTS:-false}" = true ]; then args+=(--include-tests); fi
  if [ "${INPUT_INCLUDE_HEURISTIC:-false}" = true ]; then args+=(--include-heuristic); fi
  args+=(-- .)
  set +e
  gitgo "${args[@]}" > "$report" 2> "$out_dir/stderr"
  local code=$?
  set -e
  if [ "$code" -ge 2 ]; then
    fail "gitgo could not run: $(cli_error)"
  fi
  put report "$report"
  show_stderr
  local gate=pass
  if [ "$code" -eq 1 ]; then gate=fail; fi
  put gate "$gate"
  if [ "${INPUT_ANNOTATIONS:-true}" = true ]; then
    jq -r "$esc_jq"'
      (.findings // [])[] | select(.severity != "info")
      | (if .severity == "breaking" then "error" else "warning" end) as $cmd
      | "::\($cmd) file=\(.file | prop),line=\(.line),col=\(.column),title=\((if .severity == "breaking" then "GitGo: breaking API change" else "GitGo: risky API change" end) | prop)::\(.message | esc)"
    ' "$report" | cap_annotations
  fi
  local breaking risky findings_count conclusion clean_msg verdict
  breaking="$(jq '[(.findings // [])[] | select(.severity == "breaking")] | length' "$report")"
  risky="$(jq '[(.findings // [])[] | select(.severity == "risky")] | length' "$report")"
  findings_count=$((breaking + risky))
  conclusion="$(jq -r '.conclusion // "success"' "$report")"
  clean_msg="no breaking changes"
  if [ "$conclusion" = neutral ]; then clean_msg="API version change not checked"; fi
  verdict="$(api_verdict "$breaking" "$risky" "$gate" "$clean_msg")"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      jq -r '"### GitGo: \(.title)\n\n\(.markdown)"' "$report"
      annotation_note
      badge_footer "$verdict"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  if should_comment "$findings_count"; then
    local comment_body="$out_dir/pr-comment.md"
    {
      jq -r "$md_jq"' "### GitGo: \(.title // "API check" | md)"' "$report"
      if [ "$findings_count" -gt 0 ]; then
        echo
        echo "| Where | Severity | Change | Rule |"
        echo "| --- | --- | --- | --- |"
        jq -r "$md_jq"'
          [(.findings // [])[] | select(.severity == "breaking" or .severity == "risky")]
          | sort_by({"breaking": 0, "risky": 1}[.severity] // 2) | .[:20][]
          | "| \("\(.file):\(.line)" | code) | \(.severity | md) | \(.message | md) | \(.rule_id | code) |"
        ' "$report"
        if [ "$findings_count" -gt 20 ]; then
          echo
          echo "First 20 of ${findings_count} findings. See the job summary for the full list."
        fi
      elif [ "$conclusion" = neutral ]; then
        echo
        echo "Not all of the API version change was checked. The job summary says why."
      else
        echo
        echo "No breaking or risky API changes found."
      fi
    } > "$comment_body"
    upsert_pr_comment "$findings_count" "$verdict" "$comment_body"
  fi
  put breaking "$breaking"
  put summary-line "Checked by gitgo — ${verdict}"
  exit "$code"
}

case "${INPUT_MODE:-auto}" in
  auto) ;;
  check)
    need_checkout
    scan_root="$(rel "${INPUT_PATH:-.}")" ||
      fail "path '${INPUT_PATH}' is outside the checked-out repository (${PWD}). Give a path in the repository."
    [ -e "$scan_root" ] || fail "path '${INPUT_PATH}' does not exist in the checked-out tree"
    check_fail=block
    case "$fail_on" in
      risky | warn) check_fail=warn ;;
      never) check_fail=never ;;
      *) check_fail=block ;;
    esac
    report="$out_dir/gitgo-check.sarif"
    check_args=(check --security --deps --api --format=sarif "--fail-on=$check_fail")
    check_base="${INPUT_BASE:-${DEFAULT_BASE:-}}"
    if [ -n "$check_base" ] && ! [[ "$check_base" =~ ^0+$ ]]; then
      resolve_base "$check_base"
      check_args+=("--base=$base_sha")
    else
      check_args+=(--full)
    fi
    check_args+=(-- "$scan_root")
    set +e
    gitgo "${check_args[@]}" > "$report" 2> "$out_dir/stderr"
    code=$?
    set -e
    if [ "$code" -ge 2 ]; then
      fail "gitgo check could not run: $(cli_error)"
    fi
    if [ -d "$scan_root" ] && [ "$scan_root" != . ]; then
      # gitgo check reports every path relative to the path it was given.
      prefix="${scan_root%/}/"
      jq --arg prefix "$prefix" '
        ($prefix | split("/") | map(@uri) | join("/")) as $p
        | (.. | objects | select(.uriBaseId == "%SRCROOT%" and (.uri | type) == "string")) |= (.uri = $p + .uri)
      ' "$report" > "$out_dir/prefixed.sarif"
      mv "$out_dir/prefixed.sarif" "$report"
    fi
    put report "$report"
    show_stderr
    gate=pass
    if [ "$code" -eq 1 ]; then gate=fail; fi
    put gate "$gate"
    err_count="$(jq '[.runs[0].results[] | select(.level == "error")] | length' "$report")"
    warn_count="$(jq '[.runs[0].results[] | select(.level == "warning")] | length' "$report")"
    findings_count=$((err_count + warn_count))
    verdict="$(check_verdict "$err_count" "$warn_count")"
    put breaking "$err_count"
    put summary-line "Checked by gitgo — ${verdict}"
    if [ "${INPUT_ANNOTATIONS:-true}" = true ]; then
      jq -r "$esc_jq"'
        .runs[0].results[] |
        (if .level == "error" then "error" else "warning" end) as $cmd |
        (.locations[0].physicalLocation.artifactLocation.uri // "" | urldecode | prop) as $file |
        (.locations[0].physicalLocation.region.startLine // 1) as $line |
        (.ruleId // "gitgo" | prop) as $title |
        (.message.text // "" | esc) as $msg |
        "::\($cmd) file=\($file),line=\($line),title=\($title)::\($msg)"
      ' "$report" | cap_annotations
    fi
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      {
        printf '### GitGo check: %s (%s blocking, %s warnings)\n' "$gate" "$err_count" "$warn_count"
        annotation_note
        badge_footer "$verdict"
      } >> "$GITHUB_STEP_SUMMARY"
    fi
    if should_comment "$findings_count"; then
      comment_body="$out_dir/pr-comment.md"
      {
        printf '### GitGo check: %s (%s blocking, %s warnings)\n' "$gate" "$err_count" "$warn_count"
        if [ "$findings_count" -gt 0 ]; then
          echo
          echo "| Where | Severity | Rule | Detail |"
          echo "| --- | --- | --- | --- |"
          jq -r "$esc_jq $md_jq"'
            [(.runs[0].results // [])[] | select(.level == "error" or .level == "warning")]
            | sort_by(if .level == "error" then 0 else 1 end) | .[:20][]
            | (.locations[0].physicalLocation // {}) as $loc
            | "\($loc.artifactLocation.uri // "?" | urldecode):\($loc.region.startLine // 1)" as $where
            | "| \($where | code) | \(if .level == "error" then "blocking" else "warning" end) | \(.ruleId // "gitgo" | code) | \(.message.text // "" | md) |"
          ' "$report"
          if [ "$findings_count" -gt 20 ]; then
            echo
            echo "First 20 of ${findings_count} findings. See the job summary for the full list."
          fi
        fi
      } > "$comment_body"
      upsert_pr_comment "$findings_count" "$verdict" "$comment_body"
    fi
    exit "$code"
    ;;
  *) fail "mode must be auto or check, not '${INPUT_MODE}'" ;;
esac

from="${INPUT_FROM:-}"
to="${INPUT_TO:-}"
if [ -z "${INPUT_SPEC:-}${from}${to}" ]; then
  need_checkout
  check_versions
fi
spec=''
if [ -n "${INPUT_SPEC:-}" ]; then
  [ -z "$from$to" ] || fail "set either spec, or from and to, not both"
  need_checkout
  spec="$(rel "$INPUT_SPEC")" || fail "spec '$INPUT_SPEC' is outside the checked-out repository (${PWD}). Give its path in the repository."
  [ -f "$spec" ] || fail "spec '$INPUT_SPEC' does not exist in the checked-out tree"
  base="${INPUT_BASE:-${DEFAULT_BASE:-}}"
  if [ -z "$base" ] || [[ "$base" =~ ^0+$ ]]; then
    pass_without_check "no base commit to compare ${spec} with (new branch or manual run); set base to check against a ref"
  fi
  # The base version comes from git, so the spec must be in the checked-out
  # commit: not generated in an earlier step, not reached through a symlink,
  # and spelled with git's letter case (macOS and Windows runners ignore case).
  git cat-file -e "HEAD:./${spec}" 2>/dev/null ||
    fail "spec '${INPUT_SPEC}' is not a file in the checked-out commit (git has no ${spec} at HEAD): it is untracked or generated in an earlier step, reached through a symlink, or spelled with a different letter case. GitGo reads the base version from git. Give the path as git has it, or compare two files with from and to."
  resolve_base "$base"
  not_head "$base"
  merge_base_for_pr "$base"
  # The base copy keeps the spec's file name: gitgo reads the format from it.
  mkdir -p "$out_dir/base"
  from="$out_dir/base/$(basename "$spec")"
  base_path="$spec"
  if ! git cat-file -e "${base_sha}:./${spec}" 2>/dev/null; then
    # Renamed in this change: compare with the old name.
    # The old path is relative to the repository root, as `<commit>:<path>` reads it.
    base_path="$({ git diff --name-status -M "$base_sha" HEAD -- 2>/dev/null || true; } |
      awk -F '\t' -v s="$(git rev-parse --show-prefix)${spec}" '$1 ~ /^R/ && $3 == s { print $2; exit }')"
    if [ -z "$base_path" ]; then
      pass_without_check "${spec} is new since ${base}; nothing to compare"
    fi
    echo "::notice title=GitGo::$(esc "${spec} was renamed from ${base_path} since ${base}; comparing with that file")"
  else
    base_path="./${spec}"
  fi
  if ! git show "${base_sha}:${base_path}" > "$from" 2> "$out_dir/show.log"; then
    fail "cannot read ${spec} at the base, ${base}: $(grep -v '^[[:space:]]*$' "$out_dir/show.log" | head -n 1 | sed -E 's/^(fatal|error): //' || true)"
  fi
  to="$spec"
elif [ -z "$from" ] || [ -z "$to" ]; then
  fail "set spec, or both from and to"
else
  [ -f "$from" ] || fail "from '$from' does not exist"
  [ -f "$to" ] || fail "to '$to' does not exist"
fi

scan_root=.
if [ "${INPUT_SCAN:-true}" = true ]; then
  scan_root="$(rel "${INPUT_PATH:-.}")" ||
    fail "path '${INPUT_PATH}' is outside the checked-out repository (${PWD}). Give a path in the repository."
  [ -e "$scan_root" ] || fail "path '${INPUT_PATH}' does not exist in the checked-out tree"
fi
if [ "${INPUT_SCAN:-true}" = true ]; then
  report="$out_dir/gitgo.sarif"
  args=(scan --format=sarif "--fail-on=$fail_on" "--from=$from" "--to=$to")
  if [ "${INPUT_INCLUDE_TESTS:-false}" = true ]; then args+=(--include-tests); fi
  if [ "${INPUT_INCLUDE_HEURISTIC:-false}" = true ]; then args+=(--include-heuristic); fi
  if [ -n "${INPUT_MODEL:-}" ]; then
    args+=("--model=$INPUT_MODEL")
    if [ -n "${INPUT_MODEL_ID:-}" ]; then args+=("--model-id=$INPUT_MODEL_ID"); fi
  fi
  args+=(-- "$scan_root")
else
  report="$out_dir/gitgo.json"
  args=(diff --format=json "--fail-on=$fail_on" -- "$from" "$to")
fi

set +e
gitgo "${args[@]}" > "$report" 2> "$out_dir/stderr"
code=$?
set -e
if [ "$code" -ge 2 ]; then
  err="$(cli_error)"
  # The base copy's temporary path means nothing to the user.
  if [ -n "$spec" ]; then err="${err//"$from"/"${spec} at ${base}"}"; fi
  fail "gitgo could not run: ${err}"
fi
# Only a finished run has a report: an empty one would fail an upload step.
put report "$report"
show_stderr
gate=pass
if [ "$code" -eq 1 ]; then gate=fail; fi
put gate "$gate"

# gitgo writes SARIF URIs relative to the scan root. Code scanning and the
# annotations read them relative to the repository, so prefix them.
prefix=''
if [ -d "$scan_root" ] && [ "$scan_root" != . ]; then prefix="${scan_root%/}/"; fi
if [ -f "$scan_root" ]; then
  dir="$(dirname "$scan_root")"
  if [ "$dir" != . ]; then prefix="$dir/"; fi
fi
if [ "${INPUT_SCAN:-true}" = true ] && [ -n "$prefix" ]; then
  jq --arg prefix "$prefix" '
    ($prefix | split("/") | map(@uri) | join("/")) as $p
    | (.. | objects | select(.uriBaseId == "%SRCROOT%" and (.uri | type) == "string")) |= (.uri = $p + .uri)
  ' "$report" > "$out_dir/prefixed.sarif"
  mv "$out_dir/prefixed.sarif" "$report"
fi

# The spec file to annotate spec-level changes on: `spec`, or `to` when it is
# a file in the workspace.
spec_file="$spec"
if [ -z "$spec_file" ] && [ -f "$to" ]; then spec_file="$(rel "$to")" || spec_file=''; fi

# Line of an operation (method under path) in an OpenAPI file, YAML or
# pretty-printed JSON; the path's line when the method isn't found, nothing
# when the path isn't there (a removed operation).
spec_line() {
  [ -n "$spec_file" ] && [ -n "$2" ] || return 0
  awk -v p="$2" -v m="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" '
    function lead(s) { match(s, /^[ \t]*/); return RLENGTH }
    {
      sub(/\r$/, "")
      t = substr($0, lead($0) + 1)
      if (!pl) {
        if (index(t, p ":") == 1 || index(t, "\"" p "\":") == 1 || index(t, "'"'"'" p "'"'"':") == 1) { pl = NR; pi = lead($0) }
        next
      }
      if (t != "" && lead($0) <= pi) exit
      if (m != "" && (index(t, m ":") == 1 || index(t, "\"" m "\":") == 1)) { ml = NR; exit }
    }
    END { if (ml) print ml; else if (pl) print pl }
  ' "$spec_file" 2>/dev/null || true
}

# Spec-level changes from a `gitgo diff --format=json` report: annotations on
# the spec file, at the operation's line where it still exists. Only the 10
# breaking and 10 risky changes GitHub will show are looked up and printed;
# the rest are counted for annotation_note. Records are lines of \x1f-separated
# fields, so method and path lose their control characters.
annotate_changes() {
  [ -n "$spec_file" ] || return 0
  local cmd method path file title msg line
  jq '[(.changes // [])[] | select(.severity == "breaking")] as $b | [(.changes // [])[] | select(.severity == "risky")] as $r
    | ([($b | length) - 10, 0] | max) + ([($r | length) - 10, 0] | max)' "$1" > "$out_dir/annotations-left"
  while IFS=$'\x1f' read -r cmd method path file title msg; do
    line="$(spec_line "$method" "$path")"
    echo "::${cmd} file=${file}${line:+,line=$line},title=${title}::${msg}"
  done < <(jq -r --arg file "$spec_file" "$esc_jq"'
    ([(.changes // [])[] | select(.severity == "breaking")][:10] + [(.changes // [])[] | select(.severity == "risky")][:10])[]
    | (.location.surface // {}) as $s
    | [ (if .severity == "breaking" then "error" else "warning" end),
        (if $s.kind == "operation" then ($s.method // "") else "" end | gsub("[[:cntrl:]]"; "")),
        (if $s.kind == "operation" then ($s.path // "") else "" end | gsub("[[:cntrl:]]"; "")),
        ($file | prop),
        ((if .severity == "breaking" then "GitGo: breaking API change" else "GitGo: risky API change" end) | prop),
        (((if $s.kind == "operation" then "\($s.method) \($s.path): "
           elif $s.kind == "webhook" then "webhook \($s.name): " else "" end) + .message) | esc) ]
    | join("\u001f")
  ' "$1")
}

# Markdown table of a diff report's changes, breaking first, the operation in
# its own column. Optional second argument `no-info` leaves out info changes;
# optional third argument caps row count (default 100).
changes_table() {
  local info=true cap="${3:-100}" n
  if [ "${2:-}" = no-info ]; then info=false; fi
  echo "| Severity | Operation | Change | Rule |"
  echo "| --- | --- | --- | --- |"
  jq -r --argjson info "$info" --argjson cap "$cap" "$md_jq"'
    [(.changes // [])[] | select($info or .severity != "info")]
    | sort_by({"breaking": 0, "risky": 1}[.severity] // 2) | .[:$cap][]
    | (.location.surface // {}) as $s
    | "| \(.severity | md) | \(if $s.kind == "operation" then "\($s.method) \($s.path)" | code elif $s.kind == "webhook" then "webhook \($s.name | code)" else "" end) | \(.message | md) | \(.rule_id | code) |"
  ' "$1"
  n="$(jq --argjson info "$info" '[(.changes // [])[] | select($info or .severity != "info")] | length' "$1")"
  if [ "$n" -gt "$cap" ]; then echo; echo "First ${cap} of ${n}."; fi
}

if [ "${INPUT_SCAN:-true}" = true ]; then
  breaking="$(jq '[(.runs[0].results // [])[] | select(.level == "error")] | length' "$report")"
  risky="$(jq '[(.runs[0].results // [])[] | select(.level == "warning")] | length' "$report")"
  total="$(jq '(.runs[0].results // []) | length' "$report")"
  findings_count=$((breaking + risky))
  if [ "${INPUT_ANNOTATIONS:-true}" = true ]; then
    jq -r "$esc_jq"'
      (.runs[0].results // [])[] | select(.level == "error" or .level == "warning")
      | (.locations[0].physicalLocation // {}) as $loc
      | "::\(.level) file=\($loc.artifactLocation.uri // "" | urldecode | prop),line=\($loc.region.startLine // 1),col=\($loc.region.startColumn // 1),title=\((if .level == "error" then "GitGo: breaking API change" else "GitGo: risky API change" end) | prop)::\(.message.text // "" | esc)"
    ' "$report" | cap_annotations
  fi

  # Nothing in the code matched. Say whether the descriptions changed at all
  # and whether GitGo found any calls to the API: a scan that recognises no
  # call to this API is not a pass, and must not look like one.
  spec_changes=0
  usages=''
  untraced=0
  if [ "$total" -eq 0 ]; then
    spec_report="$out_dir/gitgo-spec.json"
    if gitgo diff --format=json --fail-on=never -- "$from" "$to" > "$spec_report" 2>/dev/null; then
      spec_breaking="$(jq '[(.changes // [])[] | select(.severity == "breaking")] | length' "$spec_report")"
      spec_risky="$(jq '[(.changes // [])[] | select(.severity == "risky")] | length' "$spec_report")"
      spec_changes=$((spec_breaking + spec_risky))
    fi
    if [ "$spec_changes" -gt 0 ]; then
      usage_args=(scan --format=json --fail-on=never "--from=$from" "--to=$to")
      if [ "${INPUT_INCLUDE_TESTS:-false}" = true ]; then usage_args+=(--include-tests); fi
      usage_args+=(-- "$scan_root")
      # Calls to this API are the usages with an operation in it: calls to
      # another vendor's API, such as Stripe calls next to your own API, have
      # none. name_only calls use a client GitGo could not trace to the SDK.
      if gitgo "${usage_args[@]}" > "$out_dir/usages.json" 2>/dev/null; then
        usages="$(jq '[(.usages // [])[] | select(.operation != null)] | length' "$out_dir/usages.json")"
        untraced="$(jq '(.name_only // []) | length' "$out_dir/usages.json")"
      fi
    fi
  fi
  spec_label="${spec:-The API description}"
  where='this repository'
  if [ "$scan_root" != . ]; then where="$scan_root"; fi
  untraced_note=''
  if [ "${untraced:-0}" -gt 0 ]; then
    untraced_note=" $(count "$untraced" call) in ${where} use a client GitGo could not trace to the SDK"
    if [ "$scan_root" != . ]; then untraced_note+=", which may be created outside ${where}; scan the whole repository with path: '.'"; fi
    untraced_note+=". include-heuristic: 'true' matches those calls by field name."
  fi
  changed="${spec_breaking:-0} breaking and ${spec_risky:-0} risky changes"
  no_calls=false
  if [ "$spec_changes" -gt 0 ] && [ "${usages:-}" = 0 ]; then
    no_calls=true
    msg="${spec_label} has ${changed}, and GitGo found no calls to this API in ${where}, so no code was checked.${untraced_note} GitGo matches Stripe and Shopify SDK calls, and fetch and axios calls in TypeScript and JavaScript. It does not match generated clients, Python HTTP calls, or a request helper imported from another file.${model_note} To fail on breaking changes to the description itself, set scan: 'false'."
    echo "::warning ${spec_file:+file=$(prop "$spec_file"),}title=GitGo%3A no calls to this API found::$(esc "$msg")"
  fi

  clean_msg="no breaking changes"
  if [ "$no_calls" = true ]; then clean_msg="code not checked (no API calls found)"; fi
  verdict="$(api_verdict "$breaking" "$risky" "$gate" "$clean_msg")"

  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      if [ "$total" -gt 0 ]; then
        echo "### GitGo: ${gate} ($(count "$total" finding) in the code, ${breaking} breaking)"
        echo
        echo "| Where | Severity | Change |"
        echo "| --- | --- | --- |"
        jq -r "$esc_jq $md_jq"'
          (.runs[0].results // [])[:100][]
          | (.locations[0].physicalLocation // {}) as $loc
          | ("\($loc.artifactLocation.uri // "?" | urldecode):\($loc.region.startLine // "?")" | code) as $where
          | "| \($where) | \(.level | md) | \(.message.text // "" | md) |"
        ' "$report"
        if [ "$total" -gt 100 ]; then echo; echo "First 100 of ${total}. The full SARIF report is the \`report\` output."; fi
        annotation_note
      elif [ "$no_calls" = true ]; then
        echo "### GitGo: code not checked (no calls to this API found)"
        echo
        echo "${spec_label} has ${changed}, but GitGo found no calls to this API in ${where}, so it could not tell which code they break.${untraced_note} GitGo matches Stripe and Shopify SDK calls, and \`fetch\` and \`axios\` calls in TypeScript and JavaScript. It does not match generated clients, Python HTTP calls, or a request helper imported from another file.${model_note_md} To fail on breaking changes to the description itself, set \`scan: 'false'\`."
        echo
        changes_table "$spec_report" no-info
      elif [ "$spec_changes" -gt 0 ]; then
        echo "### GitGo: pass (no code uses what changed)"
        echo
        echo "${spec_label} has ${changed}. None of them reach the $(count "${usages:-0}" "API call") GitGo found in ${where}.${untraced_note}"
      else
        echo "### GitGo: pass (no breaking or risky changes)"
      fi
      badge_footer "$verdict"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  if should_comment "$findings_count"; then
    comment_body="$out_dir/pr-comment.md"
    {
      if [ "$findings_count" -gt 0 ]; then
        echo "### GitGo: ${gate} ($(count "$total" finding) in the code, ${breaking} breaking)"
        echo
        echo "| Where | Severity | Change |"
        echo "| --- | --- | --- |"
        jq -r "$esc_jq $md_jq"'
          [(.runs[0].results // [])[] | select(.level == "error" or .level == "warning")]
          | sort_by(if .level == "error" then 0 else 1 end) | .[:20][]
          | (.locations[0].physicalLocation // {}) as $loc
          | ("\($loc.artifactLocation.uri // "?" | urldecode):\($loc.region.startLine // "?")" | code) as $where
          | "| \($where) | \(.level | md) | \(.message.text // "" | md) |"
        ' "$report"
        if [ "$findings_count" -gt 20 ]; then echo; echo "First 20 of ${findings_count} findings. See the job summary for the full list."; fi
      elif [ "$no_calls" = true ]; then
        echo "### GitGo: code not checked (no calls to this API found)"
      elif [ "$spec_changes" -gt 0 ]; then
        echo "### GitGo: pass (no code uses what changed)"
      else
        echo "### GitGo: pass (no breaking or risky changes)"
      fi
    } > "$comment_body"
    upsert_pr_comment "$findings_count" "$verdict" "$comment_body"
  fi
else
  breaking="$(jq '[(.changes // [])[] | select(.severity == "breaking")] | length' "$report")"
  risky="$(jq '[(.changes // [])[] | select(.severity == "risky")] | length' "$report")"
  total="$(jq '(.changes // []) | length' "$report")"
  findings_count=$((breaking + risky))
  verdict="$(api_verdict "$breaking" "$risky" "$gate")"
  if [ "${INPUT_ANNOTATIONS:-true}" = true ]; then annotate_changes "$report"; fi
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### GitGo: ${gate} (${breaking} breaking, ${total} changes)"
      echo
      if [ "$total" -gt 0 ]; then changes_table "$report"; fi
      annotation_note
      badge_footer "$verdict"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  if should_comment "$findings_count"; then
    comment_body="$out_dir/pr-comment.md"
    {
      echo "### GitGo: ${gate} (${breaking} breaking, ${total} changes)"
      if [ "$findings_count" -gt 0 ]; then
        echo
        changes_table "$report" no-info 20
      fi
    } > "$comment_body"
    upsert_pr_comment "$findings_count" "$verdict" "$comment_body"
  fi
fi
put breaking "$breaking"
put summary-line "Checked by gitgo — ${verdict}"
exit "$code"
