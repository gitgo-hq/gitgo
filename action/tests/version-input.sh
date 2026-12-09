#!/usr/bin/env bash
# The `version` input names a release and nothing else: a pre-release or build
# part with `/` or `..` must not turn the download URL into another
# repository's release (curl removes dot segments). Runs action/install.sh
# against releases in a local folder (GITGO_RELEASE_BASE); downloads nothing.
# Usage: bash action/tests/version-input.sh
set -euo pipefail

install_sh="$(cd "$(dirname "$0")/.." && pwd)/install.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
name=gitgo-x86_64-unknown-linux-gnu.tar.gz
mkdir -p "$tmp/bin" "$tmp/action"
# No git: a major tag must not be looked up on github.com here.
printf '#!/bin/sh\necho "git: not in this test" >&2\nexit 1\n' > "$tmp/bin/git"
chmod +x "$tmp/bin/git"
echo 'version = "1.2.3"' > "$tmp/action/Cargo.toml"

# release DIR TEXT: a release in DIR whose gitgo prints TEXT.
release() {
  mkdir -p "$tmp/pkg" "$1"
  printf '#!/bin/sh\necho "%s"\n' "$2" > "$tmp/pkg/gitgo"
  chmod +x "$tmp/pkg/gitgo"
  tar -czf "$1/$name" -C "$tmp/pkg" gitgo
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1/$name"; else shasum -a 256 "$1/$name"; fi > "$1/$name.sha256"
}
for v in v1.2.3 v1.2.3-rc.1 v1.2.3+build.5 v1.2.3-rc.1+build.5; do release "$tmp/rel/download/$v" "gitgo $v"; done
release "$tmp/rel/latest/download" "gitgo latest"
# Where `v1.0.0-/../../evil/releases/download/v9` leads once curl removes the dot segments.
release "$tmp/rel/evil/releases/download/v9" "evil"

failed=0
# run VERSION [ACTION_REF]: install.sh with that input; output in $tmp/log.
run() {
  local code=0
  rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
  PATH="$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
    GITHUB_ACTION_PATH="$tmp/action" GITGO_RELEASE_BASE="file://$tmp/rel/download" \
    GITGO_VERSION="$1" ACTION_REF="${2:-}" bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
  return "$code"
}

# accepted VERSION RELEASE [ACTION_REF]: installs the gitgo of RELEASE.
accepted() {
  if ! run "$1" "${3:-}" || ! grep -q -x "gitgo $2" "$tmp/log"; then
    echo "version-input: '$1' did not install $2"
    sed 's/^/    /' "$tmp/log"
    failed=1
  fi
}
# refused VERSION: stops with the input error and downloads nothing.
refused() {
  local code=0
  run "$1" || code=$?
  if [ "$code" != 1 ] || ! grep -q -F "::error title=GitGo::version '$1' is not a gitgo release." "$tmp/log" || grep -q '^Downloading' "$tmp/log"; then
    echo "version-input: '$1' was not refused (exit $code)"
    sed 's/^/    /' "$tmp/log"
    failed=1
  fi
}

accepted 1.2.3 v1.2.3
accepted v1.2.3 v1.2.3
accepted v1 v1.2.3 v1
accepted latest latest
accepted v1.2.3-rc.1 v1.2.3-rc.1
accepted 1.2.3+build.5 v1.2.3+build.5
accepted v1.2.3-rc.1+build.5 v1.2.3-rc.1+build.5

for v in \
  'v1.0.0-/../../../../../evil/repo/releases/download/v9' \
  'v1.0.0-/../../evil/releases/download/v9' \
  '1.0.0+/../../evil/releases/download/v9' \
  'v1.0.0-rc/x' 'v1.0.0-..' 'v1.0.0-rc..1' 'v1.0.0-.rc' 'v1.0.0-rc.' \
  'v1.0.0-' 'v1.0.0+' 'v1.0.0-rc+' 'v1.0.0+b+c' 'v1.0.0-rc_1' 'v1.0.0-rc 1' 'v1.0.0-rc%2F..'; do
  refused "$v"
done

if [ "$failed" = 0 ]; then echo "version-input: ok"; fi
exit "$failed"
