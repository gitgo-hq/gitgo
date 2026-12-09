#!/usr/bin/env bash
# A base input reaches `git fetch` as a name to fetch, never as an option or
# a refspec with a destination: `--upload-pack=<command>` must not run, and
# `main:refs/heads/evil` must not write a branch. origin is a local path
# here, where git honours --upload-pack (over HTTPS it ignores it). A git
# older than 2.24, which has no `--end-of-options`, is refused before the
# fetch.
# Usage: bash action/tests/base-option.sh
set -euo pipefail

run_sh="${RUN_SH:-$(cd "$(dirname "$0")/.." && pwd)/run.sh}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
mkdir -p "$tmp/bin" "$tmp/oldgit"
printf '#!/bin/sh\necho "{\\"changes\\":[]}"\n' > "$tmp/bin/gitgo"
chmod +x "$tmp/bin/gitgo"
# A git that says it is 2.23.0 and is otherwise the real one.
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = --version ]; then echo "git version 2.23.0"; exit 0; fi\nexec %s "$@"\n' "$(command -v git)" > "$tmp/oldgit/git"
chmod +x "$tmp/oldgit/git"
git init -q -b main "$tmp/origin"
echo '{}' > "$tmp/origin/api.json"
git -C "$tmp/origin" add api.json
git -C "$tmp/origin" commit -q -m base
first="$(git -C "$tmp/origin" rev-parse HEAD)"
echo '{"a":1}' > "$tmp/origin/api.json"
git -C "$tmp/origin" commit -q -am head

failed=0
# check BASE PATH-PREFIX ERROR-PATTERN: runs run.sh in a fresh shallow clone
# with that base; it must exit 2 with that error, run no --upload-pack and
# write no branch or tag.
check() {
  local base="$1" prefix="$2" want="$3" code=0
  rm -rf "$tmp/ws" "$tmp/ran"
  git clone -q --depth=1 "file://$tmp/origin" "$tmp/ws"
  git -C "$tmp/ws" remote set-url origin "$tmp/origin"
  local refs
  refs="$(git -C "$tmp/ws" for-each-ref --format='%(refname)' refs/heads refs/tags)"
  : > "$tmp/output"
  (
    cd "$tmp/ws"
    PATH="$prefix$tmp/bin:$PATH" RUNNER_TEMP="$tmp" GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary" \
      INPUT_SPEC=api.json INPUT_BASE="$base" INPUT_SCAN=false INPUT_FAIL_ON=breaking \
      bash "$run_sh"
  ) > "$tmp/log" 2>&1 || code=$?
  if [ -e "$tmp/ran" ]; then
    echo "base-option: '$base' ran --upload-pack"
    failed=1
  elif [ "$(git -C "$tmp/ws" for-each-ref --format='%(refname)' refs/heads refs/tags)" != "$refs" ]; then
    echo "base-option: '$base' wrote a ref:"
    git -C "$tmp/ws" for-each-ref --format='    %(refname)' refs/heads refs/tags
    failed=1
  elif [ "$code" != 2 ] || ! grep -q -E "^::error title=GitGo::$want" "$tmp/log"; then
    echo "base-option: '$base' did not fail with '$want' (exit $code)"
    sed 's/^/    /' "$tmp/log"
    failed=1
  fi
}

for base in "--upload-pack=touch $tmp/ran;git-upload-pack" "origin/--upload-pack=touch $tmp/ran;git-upload-pack"; do
  check "$base" "" "cannot fetch the base"
done
for base in "main:refs/heads/evil" "+main:refs/heads/evil" "origin/main:refs/tags/evil" "+refs/heads/main:refs/heads/main"; do
  check "$base" "" "the base, .*, is a refspec"
done
check "$first" "$tmp/oldgit:" "cannot fetch the base, [0-9a-f]{40}: this job's git is 2\\.23\\.0"

if [ "$failed" = 0 ]; then echo "base-option: ok"; fi
exit "$failed"
