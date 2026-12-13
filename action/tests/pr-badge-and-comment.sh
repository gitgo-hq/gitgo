#!/usr/bin/env bash
# Verifies `summary-line`, `badge`, and sticky `pr-comment` behavior across all
# action modes (`diff`, `scan`, `check`, `bump`, and `pass_without_check`),
# including singular/plural grammar, Markdown escaping, token-free curl argv,
# 0600 curl config cleanup, fork PR skips, and graceful 403/404 handling.
# Usage: bash action/tests/pr-badge-and-comment.sh; needs git and jq.
set -euo pipefail

run_sh="$(cd "$(dirname "$0")/.." && pwd)/run.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test

mkdir -p "$tmp/bin" "$tmp/ws"
git init -q -b main "$tmp/ws"
echo '{}' > "$tmp/ws/old.json"
echo '{}' > "$tmp/ws/new.json"
git -C "$tmp/ws" add old.json new.json
git -C "$tmp/ws" commit -q -m init
base_sha="$(git -C "$tmp/ws" rev-parse HEAD)"
echo '{"v":2}' > "$tmp/ws/new.json"
git -C "$tmp/ws" commit -q -am update

# Stub gitgo binary: handles `--list-specs` cleanly and otherwise emits FAKE_STDOUT.
cat > "$tmp/bin/gitgo" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  if [ "$arg" = "--list-specs" ]; then
    if [ -n "${FAKE_SPECS_LIST:-}" ]; then
      printf '%s\n' "$FAKE_SPECS_LIST"
    fi
    exit 0
  fi
done
cat "$FAKE_STDOUT"
exit "${FAKE_CODE:-0}"
EOF
chmod +x "$tmp/bin/gitgo"

# Stub curl binary: records argv, checks that SECRET_TOKEN never appears in argv,
# verifies -K config file is 0600 and carries the Bearer header, records payloads,
# and returns configurable status/body for GET vs POST/PATCH.
cat > "$tmp/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
method="GET"
out_file=""
write_fmt=""
cfg_file=""
data_arg=""
url=""
printf '%s\n' "$*" >> "$CURL_ARGV_LOG"
for arg in "$@"; do
  if [ -n "${SECRET_TOKEN:-}" ] && [[ "$arg" == *"$SECRET_TOKEN"* ]]; then
    echo "LEAKED_TOKEN_IN_ARGV" >> "$CURL_ERROR_LOG"
  fi
done
while [ "$#" -gt 0 ]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    -o) out_file="$2"; shift 2 ;;
    -w) write_fmt="$2"; shift 2 ;;
    -K) cfg_file="$2"; shift 2 ;;
    --data-binary) data_arg="$2"; shift 2 ;;
    -H | --max-time | --retry | --proto | --proto-redir | --connect-timeout) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [ -n "$cfg_file" ]; then
  if [ ! -f "$cfg_file" ]; then
    echo "MISSING_CFG_FILE" >> "$CURL_ERROR_LOG"
  else
    mode="$(stat -c '%a' "$cfg_file" 2>/dev/null || stat -f '%Lp' "$cfg_file" 2>/dev/null || echo '')"
    if [ "$mode" != "600" ]; then
      echo "BAD_CFG_MODE:$mode" >> "$CURL_ERROR_LOG"
    fi
    if [ -n "${SECRET_TOKEN:-}" ] && ! grep -q -F "Authorization: Bearer $SECRET_TOKEN" "$cfg_file"; then
      echo "MISSING_AUTH_HEADER" >> "$CURL_ERROR_LOG"
    fi
  fi
fi
printf '%s %s\n' "$method" "$url" >> "$CURL_REQ_LOG"
if [ -n "$data_arg" ] && [[ "$data_arg" == @* ]]; then
  cp "${data_arg#@}" "$CURL_LAST_BODY"
fi
if [ "$method" = "GET" ]; then
  code="${CURL_GET_STATUS:-200}"
  body="${CURL_GET_BODY:-[]}"
elif [ "$method" = "PATCH" ]; then
  code="${CURL_PATCH_STATUS:-${CURL_WRITE_STATUS:-200}}"
  body='{"id":999}'
else
  code="${CURL_POST_STATUS:-${CURL_WRITE_STATUS:-201}}"
  body='{"id":999}'
fi
if [ -n "$out_file" ]; then
  printf '%s' "$body" > "$out_file"
fi
if [ "$write_fmt" = '%{http_code}' ]; then
  printf '%s' "$code"
fi
EOF
chmod +x "$tmp/bin/curl"

failed=0
fail_case() {
  echo "pr-badge-and-comment: FAIL: $1"
  failed=1
}

assert_contains() {
  local label="$1" file="$2" needle="$3"
  if ! grep -q -F -- "$needle" "$file"; then
    fail_case "$label: expected $(basename "$file") to contain '$needle'"
    sed 's/^/    /' "$file"
  fi
}

assert_not_contains() {
  local label="$1" file="$2" needle="$3"
  if grep -q -F -- "$needle" "$file"; then
    fail_case "$label: expected $(basename "$file") NOT to contain '$needle'"
    sed 's/^/    /' "$file"
  fi
}

run_action() {
  local name="$1" stdout_json="$2" fake_code="$3" want_code="$4"
  shift 4
  printf '%s' "$stdout_json" > "$tmp/$name.json"
  : > "$tmp/output"
  : > "$tmp/summary"
  : > "$tmp/curl.argv"
  : > "$tmp/curl.req"
  : > "$tmp/curl.err"
  rm -f "$tmp/curl.body"
  local got_code=0
  (
    cd "$tmp/ws"
    env \
      PATH="$tmp/bin:$PATH" \
      RUNNER_TEMP="$tmp/temp-$name" \
      GITHUB_OUTPUT="$tmp/output" \
      GITHUB_STEP_SUMMARY="$tmp/summary" \
      FAKE_STDOUT="$tmp/$name.json" \
      FAKE_CODE="$fake_code" \
      CURL_ARGV_LOG="$tmp/curl.argv" \
      CURL_REQ_LOG="$tmp/curl.req" \
      CURL_ERROR_LOG="$tmp/curl.err" \
      CURL_LAST_BODY="$tmp/curl.body" \
      "$@" \
      bash "$run_sh"
  ) > "$tmp/$name.log" 2>&1 || got_code=$?
  if [ "$got_code" != "$want_code" ]; then
    fail_case "$name: expected exit $want_code, got $got_code"
    sed 's/^/    /' "$tmp/$name.log"
  fi
  if [ -s "$tmp/curl.err" ]; then
    fail_case "$name: curl security check failed: $(cat "$tmp/curl.err")"
  fi
  if find "$tmp/temp-$name" -name 'curl-auth.cfg' 2>/dev/null | grep -q .; then
    fail_case "$name: curl-auth.cfg was not cleaned up"
  fi
}

# 1. Input validation
run_action bad-badge '{}' 0 2 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_BADGE=maybe
assert_contains bad-badge "$tmp/bad-badge.log" "badge must be true or false, not 'maybe'"

run_action bad-pr-comment '{}' 0 2 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=sometimes
assert_contains bad-pr-comment "$tmp/bad-pr-comment.log" "pr-comment must be false, on-findings or always, not 'sometimes'"

# 2. diff mode: clean, singular, plural, badge=false
run_action diff-clean '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false
assert_contains diff-clean "$tmp/output" "summary-line=Checked by gitgo — no breaking changes"
assert_contains diff-clean "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — no breaking changes"

run_action diff-one '{"changes":[{"severity":"breaking","message":"removed field","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false
assert_contains diff-one "$tmp/output" "summary-line=Checked by gitgo — 1 breaking API change blocked"
assert_contains diff-one "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"

run_action diff-two '{"changes":[
  {"severity":"breaking","message":"m1","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}},
  {"severity":"breaking","message":"m2","rule_id":"r2","location":{"surface":{"kind":"operation","method":"POST","path":"/b"}}}
]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false
assert_contains diff-two "$tmp/output" "summary-line=Checked by gitgo — 2 breaking API changes blocked"
assert_contains diff-two "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — 2 breaking API changes blocked"

run_action diff-no-badge '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_BADGE=false
assert_contains diff-no-badge "$tmp/output" "summary-line=Checked by gitgo — no breaking changes"
assert_not_contains diff-no-badge "$tmp/summary" "Checked by [GitGo]"

# 3. scan mode: findings + clean
run_action scan-findings '{"runs":[{"results":[
  {"level":"error","message":{"text":"e1"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.ts"},"region":{"startLine":4}}}]},
  {"level":"error","message":{"text":"e2"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/b.ts"},"region":{"startLine":9}}}]},
  {"level":"warning","message":{"text":"w1"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/c.ts"},"region":{"startLine":2}}}]}
]}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=true
assert_contains scan-findings "$tmp/output" "summary-line=Checked by gitgo — 2 breaking API changes blocked, 1 risky change"
assert_contains scan-findings "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — 2 breaking API changes blocked, 1 risky change"

# 4. check mode: 1 blocking, 2 blocking + 1 warning, 1 warning, all clean
run_action check-one '{"runs":[{"results":[
  {"level":"error","ruleId":"sec:secret","message":{"text":"hardcoded key"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/cfg.ts"},"region":{"startLine":3}}}]}
]}]}' 1 1 \
  INPUT_MODE=check
assert_contains check-one "$tmp/output" "summary-line=Checked by gitgo — 1 blocking finding"
assert_contains check-one "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — 1 blocking finding"

run_action check-mixed '{"runs":[{"results":[
  {"level":"error","ruleId":"sec:a","message":{"text":"a"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.ts"},"region":{"startLine":1}}}]},
  {"level":"error","ruleId":"sec:b","message":{"text":"b"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.ts"},"region":{"startLine":2}}}]},
  {"level":"warning","ruleId":"sec:w","message":{"text":"w"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"c.ts"},"region":{"startLine":3}}}]}
]}]}' 1 1 \
  INPUT_MODE=check
assert_contains check-mixed "$tmp/output" "summary-line=Checked by gitgo — 2 blocking findings, 1 warning"

run_action check-warn '{"runs":[{"results":[
  {"level":"warning","ruleId":"sec:w","message":{"text":"w"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"c.ts"},"region":{"startLine":3}}}]}
]}]}' 0 0 \
  INPUT_MODE=check
assert_contains check-warn "$tmp/output" "summary-line=Checked by gitgo — 1 warning"

run_action check-clean '{"runs":[{"results":[]}]}' 0 0 \
  INPUT_MODE=check
assert_contains check-clean "$tmp/output" "summary-line=Checked by gitgo — all checks passed"
assert_contains check-clean "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — all checks passed"

# 5. bump mode (no spec/from/to) and pass_without_check
run_action bump-one '{"conclusion":"failure","title":"1 breaking API change","markdown":"Details here.","findings":[
  {"file":"src/pay.ts","line":7,"column":1,"severity":"breaking","rule_id":"response-property-removed","message":"PaymentIntent.charges was removed"}
]}' 1 1 \
  INPUT_BASE="$base_sha"
assert_contains bump-one "$tmp/output" "summary-line=Checked by gitgo — 1 breaking API change blocked"
assert_contains bump-one "$tmp/summary" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"

run_action pass-no-base '{}' 0 0 \
  INPUT_SPEC=new.json
assert_contains pass-no-base "$tmp/output" "summary-line=Checked by gitgo — nothing to compare"

# 6. pr-comment: false (default) makes zero curl calls even on findings
run_action comment-default-off '{"changes":[{"severity":"breaking","message":"m1","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
if [ -s "$tmp/curl.req" ]; then
  fail_case "comment-default-off: expected zero curl requests, got $(cat "$tmp/curl.req")"
fi

# 7. pr-comment: on-findings on clean PR makes zero curl calls (zero noise!)
run_action comment-on-findings-clean '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
if [ -s "$tmp/curl.req" ]; then
  fail_case "comment-on-findings-clean: expected zero curl requests on clean PR"
fi

# 8. pr-comment: on-findings with findings creates comment via POST, escapes untrusted text, hides token
# shellcheck disable=SC2016 # the backticks are literal input
run_action comment-post '{"changes":[{"severity":"breaking","message":"<script>alert(1)</script> @admin | `x`","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
assert_contains comment-post "$tmp/curl.req" "GET https://api.example.test/repos/acme/app/issues/42/comments?per_page=100&page=1"
assert_contains comment-post "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-post.md"
assert_contains comment-post "$tmp/comment-post.md" "<!-- gitgo-pr-summary -->"
assert_contains comment-post "$tmp/comment-post.md" "&lt;script&gt;alert(1)&lt;/script&gt; &#64;admin \| &#96;x&#96;"
assert_contains comment-post "$tmp/comment-post.md" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"

# 9. pr-comment: existing Bot sticky comment starting with marker is updated in place via PATCH;
#    User comments or mid-body quotes of the marker are ignored so they cannot hijack the comment.
run_action comment-patch '{"changes":[{"severity":"breaking","message":"broken","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_BODY='[{"id":111,"user":{"type":"User"},"body":"<!-- gitgo-pr-summary -->\nhijack"},{"id":222,"user":{"type":"Bot"},"body":"quoted <!-- gitgo-pr-summary -->"},{"id":777,"user":{"type":"Bot"},"body":"<!-- gitgo-pr-summary -->\nold body"}]' \
  CURL_WRITE_STATUS=200
assert_contains comment-patch "$tmp/curl.req" "PATCH https://api.example.test/repos/acme/app/issues/comments/777"
assert_not_contains comment-patch "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"

# 9b. pr-comment: if only a User comment has the marker, create a fresh comment via POST (never PATCH user comment).
run_action comment-user-spoof '{"changes":[{"severity":"breaking","message":"broken","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_BODY='[{"id":111,"user":{"type":"User"},"body":"<!-- gitgo-pr-summary -->\nhijack"}]' \
  CURL_WRITE_STATUS=201
assert_contains comment-user-spoof "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"
assert_not_contains comment-user-spoof "$tmp/curl.req" "PATCH"

# 10. pr-comment: always on clean PR with badge=false posts comment without badge line
run_action comment-always-nobadge '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=always INPUT_BADGE=false \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
assert_contains comment-always-nobadge "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-always-nobadge.md"
assert_contains comment-always-nobadge "$tmp/comment-always-nobadge.md" "<!-- gitgo-pr-summary -->"
assert_not_contains comment-always-nobadge "$tmp/comment-always-nobadge.md" "Checked by [GitGo]"

# 11. Fork PR skips commenting cleanly with a notice and preserves exit code
run_action comment-fork '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=always \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=outsider/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
if [ -s "$tmp/curl.req" ]; then
  fail_case "comment-fork: expected zero curl requests on fork PR"
fi
assert_contains comment-fork "$tmp/comment-fork.log" "::notice title=GitGo::pr-comment skipped on fork pull request"

# 12. 403 on write and 404 on list degrade to ::notice:: without breaking the check
run_action comment-403 '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=always \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_STATUS=200 CURL_WRITE_STATUS=403
assert_contains comment-403 "$tmp/comment-403.log" "::notice title=GitGo::pr-comment could not be saved: GitHub API returned HTTP 403"

run_action comment-404 '{"changes":[]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=always \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_STATUS=404
assert_contains comment-404 "$tmp/comment-404.log" "::notice title=GitGo::pr-comment skipped: GitHub API returned HTTP 404"

# 13. pr-comment on check mode and capping > 20 findings cleanly
many_results="$(jq -cn '[range(1; 26) | {level:"error",ruleId:"sec:test",message:{text:"finding \(.)"},locations:[{physicalLocation:{artifactLocation:{uri:"src/f\(.).ts"},region:{startLine:.}}}]}] | {runs:[{results:.}]}')"
run_action comment-check-cap "$many_results" 1 1 \
  INPUT_MODE=check INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-check-cap.md"
assert_contains comment-check-cap "$tmp/comment-check-cap.md" "First 20 of 25 findings."
assert_contains comment-check-cap "$tmp/comment-check-cap.md" "Checked by [GitGo](https://gitgo.dev) — 25 blocking findings"

# 14. pr-comment on bump mode and scan mode
run_action comment-bump '{"conclusion":"failure","title":"1 breaking API change","markdown":"Details","findings":[
  {"file":"src/pay.ts","line":7,"column":1,"severity":"breaking","rule_id":"r1","message":"removed <tag>"}
]}' 1 1 \
  INPUT_BASE="$base_sha" INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-bump.md"
assert_contains comment-bump "$tmp/comment-bump.md" "removed &lt;tag&gt;"
assert_contains comment-bump "$tmp/comment-bump.md" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"

# A version change GitGo could not check (neutral) must not read as a clean pass.
run_action comment-bump-neutral '{"conclusion":"neutral","title":"API version change not checked","markdown":"No spec for 2020-08-27.","findings":[]}' 0 0 \
  INPUT_BASE="$base_sha" INPUT_PR_COMMENT=always \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-bump-neutral.md"
assert_contains comment-bump-neutral "$tmp/comment-bump-neutral.md" "### GitGo: API version change not checked"
assert_contains comment-bump-neutral "$tmp/comment-bump-neutral.md" "Not all of the API version change was checked. The job summary says why."
assert_not_contains comment-bump-neutral "$tmp/comment-bump-neutral.md" "No breaking or risky API changes found."
assert_contains comment-bump-neutral "$tmp/comment-bump-neutral.md" "Checked by [GitGo](https://gitgo.dev) — API version change not checked"
assert_contains comment-bump-neutral "$tmp/output" "gate=pass"

run_action comment-scan '{"runs":[{"results":[
  {"level":"error","message":{"text":"broken call"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.ts"},"region":{"startLine":4}}}]}
]}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=true INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-scan.md"
assert_contains comment-scan "$tmp/comment-scan.md" "<!-- gitgo-pr-summary -->"
assert_contains comment-scan "$tmp/comment-scan.md" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"

# 15. Scan PR comment with note-only SARIF results must NOT print an empty table header.
run_action comment-scan-note-only '{"runs":[{"results":[
  {"level":"note","message":{"text":"informational note"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.ts"},"region":{"startLine":4}}}]}
]}]}' 0 0 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=true INPUT_PR_COMMENT=always \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-scan-note-only.md"
assert_contains comment-scan-note-only "$tmp/comment-scan-note-only.md" "### GitGo: pass (no breaking or risky changes)"
assert_not_contains comment-scan-note-only "$tmp/comment-scan-note-only.md" "| Where | Severity | Change |"

# 16. md_jq `code` helper escapes backslash before pipe and uses multi-backtick fences (never literal &#96;).
# shellcheck disable=SC2016 # the backticks are literal input
run_action comment-code-escaping '{"changes":[
  {"severity":"breaking","message":"m1","rule_id":"r`1","location":{"surface":{"kind":"operation","method":"GET","path":"/a`b"}}},
  {"severity":"breaking","message":"m2","rule_id":"a\\|b","location":{"surface":{"kind":"webhook","name":"hook``name"}}}
]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-code-escaping.md"
# shellcheck disable=SC2016
assert_contains comment-code-escaping "$tmp/comment-code-escaping.md" '| `` GET /a`b `` | m1 | `` r`1 `` |'
# shellcheck disable=SC2016
assert_contains comment-code-escaping "$tmp/comment-code-escaping.md" '| webhook ``` hook``name ``` | m2 | `a\\\|b` |'
assert_not_contains comment-code-escaping "$tmp/comment-code-escaping.md" '&#96;'

# 17. Multi-byte UTF-8 PR comment truncation slices by character in jq (never splits multi-byte codepoints).
long_utf8="$(jq -cn --arg msg "$(jq -rn '"a—→" * 20500')" '{changes:[{severity:"breaking",message:$msg,rule_id:"r1",location:{surface:{kind:"operation",method:"GET",path:"/a"}}}]}')"
run_action comment-utf8-trunc "$long_utf8" 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-utf8-trunc.md"
assert_contains comment-utf8-trunc "$tmp/comment-utf8-trunc.md" "_(Truncated. See the workflow run summary for the full list.)_"
assert_contains comment-utf8-trunc "$tmp/comment-utf8-trunc.md" "Checked by [GitGo](https://gitgo.dev) — 1 breaking API change blocked"
if jq -e '.body | contains("\ufffd")' "$tmp/curl.body" >/dev/null; then
  fail_case "comment-utf8-trunc: truncated body contains U+FFFD replacement character (split UTF-8 codepoint)"
fi
body_chars="$(jq '.body | length' "$tmp/curl.body")"
if [ "$body_chars" -gt 60500 ] || [ "$body_chars" -lt 59800 ]; then
  fail_case "comment-utf8-trunc: expected truncated length ~59900 chars, got $body_chars"
fi

# 18. Prefer github-actions[bot] over another Bot, and fall back to POST if PATCH gets 403 or 404.
run_action comment-prefer-gha-bot '{"changes":[{"severity":"breaking","message":"broken","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_BODY='[{"id":555,"user":{"type":"Bot","login":"other-bot[bot]"},"body":"<!-- gitgo-pr-summary -->\nother"},{"id":888,"user":{"type":"Bot","login":"github-actions[bot]"},"body":"<!-- gitgo-pr-summary -->\nmine"}]' \
  CURL_PATCH_STATUS=200
assert_contains comment-prefer-gha-bot "$tmp/curl.req" "PATCH https://api.example.test/repos/acme/app/issues/comments/888"
assert_not_contains comment-prefer-gha-bot "$tmp/curl.req" "comments/555"

run_action comment-patch-403-fallback '{"changes":[{"severity":"breaking","message":"broken","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_BODY='[{"id":555,"user":{"type":"Bot","login":"other-bot[bot]"},"body":"<!-- gitgo-pr-summary -->\nother"}]' \
  CURL_PATCH_STATUS=403 CURL_POST_STATUS=201
assert_contains comment-patch-403-fallback "$tmp/curl.req" "PATCH https://api.example.test/repos/acme/app/issues/comments/555"
assert_contains comment-patch-403-fallback "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"
assert_not_contains comment-patch-403-fallback "$tmp/comment-patch-403-fallback.log" "pr-comment could not be saved"

run_action comment-patch-404-fallback '{"changes":[{"severity":"breaking","message":"broken","rule_id":"r1","location":{"surface":{"kind":"operation","method":"GET","path":"/a"}}}]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token \
  CURL_GET_BODY='[{"id":777,"user":{"type":"Bot","login":"github-actions[bot]"},"body":"<!-- gitgo-pr-summary -->\ndeleted"}]' \
  CURL_PATCH_STATUS=404 CURL_POST_STATUS=201
assert_contains comment-patch-404-fallback "$tmp/curl.req" "PATCH https://api.example.test/repos/acme/app/issues/comments/777"
assert_contains comment-patch-404-fallback "$tmp/curl.req" "POST https://api.example.test/repos/acme/app/issues/42/comments"
assert_not_contains comment-patch-404-fallback "$tmp/comment-patch-404-fallback.log" "pr-comment could not be saved"

# 19. md_jq `code` preserves non-pipe backslashes and pads leading/trailing spaces per CommonMark.
# shellcheck disable=SC2016 # backticks are literal input
run_action comment-code-backslash-and-spaces '{"changes":[
  {"severity":"breaking","message":"m1","rule_id":"a\\b","location":{"surface":{"kind":"webhook","name":" lead "}}},
  {"severity":"breaking","message":"m2","rule_id":"a\\b|c","location":{"surface":{"kind":"webhook","name":"`edge`"}}}
]}' 1 1 \
  INPUT_FROM=old.json INPUT_TO=new.json INPUT_SCAN=false INPUT_PR_COMMENT=on-findings \
  GITHUB_EVENT_NAME=pull_request PR_NUMBER=42 PR_HEAD_REPO=acme/app PR_BASE_REPO=acme/app \
  GITHUB_REPOSITORY=acme/app GITHUB_API_URL=https://api.example.test \
  GITHUB_TOKEN=ghs_secret_test_token SECRET_TOKEN=ghs_secret_test_token
jq -r '.body' "$tmp/curl.body" > "$tmp/comment-code-bs.md"
# shellcheck disable=SC2016
assert_contains comment-code-backslash-and-spaces "$tmp/comment-code-bs.md" '| webhook `  lead  ` | m1 | `a\b` |'
# shellcheck disable=SC2016
assert_contains comment-code-backslash-and-spaces "$tmp/comment-code-bs.md" '| webhook `` `edge` `` | m2 | `a\b\|c` |'

# 20. bump mode spec downloads enforce HTTPS-only curl (--proto =https --proto-redir =https).
run_action bump-spec-https '{"conclusion":"success","title":"No breaking changes","markdown":"Clean.","findings":[]}' 0 0 \
  INPUT_BASE="$base_sha" \
  FAKE_SPECS_LIST='stripe 2024-01-01 https://specs.example.test/stripe.json stripe.json'
assert_contains bump-spec-https "$tmp/curl.argv" "--proto =https --proto-redir =https"

if [ "$failed" = 0 ]; then echo "pr-badge-and-comment: ok"; fi
exit "$failed"
