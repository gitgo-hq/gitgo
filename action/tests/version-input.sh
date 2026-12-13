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
    GITHUB_ACTION_PATH="$tmp/action" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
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
  'v1.0.0-' 'v1.0.0+' 'v1.0.0-rc+' 'v1.0.0+b+c' 'v1.0.0-rc_1' 'v1.0.0-rc 1' 'v1.0.0-rc%2F..' \
  'v1.0.0-rc?foo=1' 'v1.0.0-rc#frag'; do
  refused "$v"
done

# 1. Production runs (no GITGO_ALLOW_FILE_RELEASE_BASE=1) must reject file:// and non-HTTPS GITGO_RELEASE_BASE.
for extra_env in \
  "GITGO_RELEASE_BASE=file://$tmp/rel/download" \
  "GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE=http://evil.example/releases/download" \
  "GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE=https://evil.example/releases/download"; do
  code=0
  rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
  # shellcheck disable=SC2086 # intentional word splitting of KEY=VAL pairs
  env PATH="$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
    GITHUB_ACTION_PATH="$tmp/action" GITGO_VERSION=v1.2.3 $extra_env \
    bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
  if [ "$code" != 1 ] || ! grep -q -F "GITGO_RELEASE_BASE" "$tmp/log" || grep -q '^Downloading' "$tmp/log"; then
    echo "version-input: expected '$extra_env' to be rejected (exit $code)"
    sed 's/^/    /' "$tmp/log"
    failed=1
  fi
done

# 2. Malicious ACTION_REF (without GITGO_VERSION) must never reach download().
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/action" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  ACTION_REF='v1.0.0-/../../evil/releases/download/v9' bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if [ "$code" = 0 ] || grep -q '^Downloading' "$tmp/log" || grep -q -x 'evil' "$tmp/log"; then
  echo "version-input: malicious ACTION_REF was not blocked from downloading (exit $code)"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

# 3. Malicious version in Cargo.toml (resolved via major tag) must be rejected before download().
mkdir -p "$tmp/bad-cargo"
echo 'version = "1.0.0-/../../evil/releases/download/v9"' > "$tmp/bad-cargo/Cargo.toml"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/bad-cargo" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  ACTION_REF=v1 bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if [ "$code" != 1 ] || ! grep -q -F "Cargo.toml version" "$tmp/log" || grep -q '^Downloading' "$tmp/log"; then
  echo "version-input: malicious Cargo.toml version was not rejected (exit $code)"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

# 4. Malicious tag from git ls-remote must be ignored by strict semver filter (never downloaded).
mkdir -p "$tmp/gitbin" "$tmp/nocargo"
cat > "$tmp/gitbin/git" <<'EOF'
#!/bin/sh
printf '%s\trefs/tags/v1\n' "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
printf '%s\trefs/tags/v1.0.0-/../../evil/releases/download/v9\n' "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
printf '%s\trefs/tags/v1.2.3-rc.1?x=1\n' "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
EOF
chmod +x "$tmp/gitbin/git"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/gitbin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/nocargo" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  GITGO_VERSION=v1 bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if [ "$code" != 1 ] || ! grep -q -F "does not point at a v1.x.y release" "$tmp/log" || grep -q '^Downloading' "$tmp/log"; then
  echo "version-input: malicious git ls-remote tag was not filtered out (exit $code)"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

# 5. Default HTTPS download must pass --proto =https --proto-redir =https to curl.
mkdir -p "$tmp/curlbin"
cat > "$tmp/curlbin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$CURL_LOG"
exit 22
EOF
chmod +x "$tmp/curlbin/curl"
: > "$tmp/curl.log"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/curlbin:$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/action" GITGO_VERSION=v1.2.3 CURL_LOG="$tmp/curl.log" \
  bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if ! grep -q -F -- "--proto =https --proto-redir =https" "$tmp/curl.log"; then
  echo "version-input: HTTPS curl download did not enforce --proto =https --proto-redir =https"
  sed 's/^/    /' "$tmp/curl.log"
  failed=1
fi
if ! grep -q -F -- "--connect-timeout 30 --max-time 300" "$tmp/curl.log"; then
  echo "version-input: curl download did not set --connect-timeout 30 --max-time 300"
  sed 's/^/    /' "$tmp/curl.log"
  failed=1
fi

# 6. Malicious ACTION_REPO values must be rejected before any URL interpolation.
for bad_repo in \
  'evil/repo/../../x' \
  '../evil' \
  'evil/..' \
  './evil' \
  'evil/.' \
  'evil/repo?x=1' \
  'evil/repo#frag' \
  'not-a-repo' \
  'evil/repo space'; do
  code=0
  rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
  PATH="$tmp/bin:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
    GITHUB_ACTION_PATH="$tmp/action" ACTION_REPO="$bad_repo" GITGO_VERSION=v1.2.3 \
    bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
  if [ "$code" != 1 ] || ! grep -q -F "ACTION_REPO" "$tmp/log" || grep -q '^Downloading' "$tmp/log"; then
    echo "version-input: malicious ACTION_REPO '$bad_repo' was not rejected (exit $code)"
    sed 's/^/    /' "$tmp/log"
    failed=1
  fi
done

# 7. Major-tag resolution via git ls-remote prefers final (non-prerelease) tags over -rc/-beta prereleases.
mkdir -p "$tmp/git-pref" "$tmp/nocargo2"
cat > "$tmp/git-pref/git" <<'EOF'
#!/bin/sh
printf '%s\trefs/tags/v1\n' "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
printf '%s\trefs/tags/v1.2.3\n' "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
printf '%s\trefs/tags/v1.2.3-rc.1\n' "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
printf '%s\trefs/tags/v1.2.3-beta.2\n' "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
EOF
chmod +x "$tmp/git-pref/git"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/git-pref:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/nocargo2" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  GITGO_VERSION=v1 bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if [ "$code" != 0 ] || ! grep -q -x "gitgo v1.2.3" "$tmp/log"; then
  echo "version-input: major tag v1 did not prefer final v1.2.3 over prereleases (exit $code)"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

# 7b. When only prerelease tags point at the major tag commit, fall back to the highest prerelease.
mkdir -p "$tmp/git-pre-only"
cat > "$tmp/git-pre-only/git" <<'EOF'
#!/bin/sh
printf '%s\trefs/tags/v1\n' "cccccccccccccccccccccccccccccccccccccccc"
printf '%s\trefs/tags/v1.2.3-beta.1\n' "cccccccccccccccccccccccccccccccccccccccc"
printf '%s\trefs/tags/v1.2.3-rc.1\n' "cccccccccccccccccccccccccccccccccccccccc"
EOF
chmod +x "$tmp/git-pre-only/git"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
PATH="$tmp/git-pre-only:$PATH" RUNNER_OS=Linux RUNNER_ARCH=X64 RUNNER_TEMP="$tmp/runner" GITHUB_PATH="$tmp/runner/path" \
  GITHUB_ACTION_PATH="$tmp/nocargo2" GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  GITGO_VERSION=v1 bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
if [ "$code" != 0 ] || ! grep -q -x "gitgo v1.2.3-rc.1" "$tmp/log"; then
  echo "version-input: prerelease-only major tag did not resolve to v1.2.3-rc.1 (exit $code)"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

# 8. Unset RUNNER_TEMP uses mktemp -d instead of predictable /tmp/gitgo-bin.
mkdir -p "$tmp/custom-tmp"
code=0
rm -rf "$tmp/runner" && mkdir -p "$tmp/runner"
env -u RUNNER_TEMP PATH="$tmp/bin:$PATH" TMPDIR="$tmp/custom-tmp" RUNNER_OS=Linux RUNNER_ARCH=X64 \
  GITHUB_PATH="$tmp/runner/path" GITHUB_ACTION_PATH="$tmp/action" \
  GITGO_ALLOW_FILE_RELEASE_BASE=1 GITGO_RELEASE_BASE="file://$tmp/rel/download" \
  GITGO_VERSION=v1.2.3 bash "$install_sh" > "$tmp/log" 2>&1 || code=$?
added_dir="$(cat "$tmp/runner/path" 2>/dev/null || true)"
if [ "$code" != 0 ] || [ -z "$added_dir" ] || [ "$added_dir" = "/tmp/gitgo-bin" ] || [ "$added_dir" = "$tmp/custom-tmp/gitgo-bin" ] || [ ! -x "$added_dir/gitgo" ]; then
  echo "version-input: unset RUNNER_TEMP did not use unique mktemp -d directory (exit $code, dir='$added_dir')"
  sed 's/^/    /' "$tmp/log"
  failed=1
fi

if [ "$failed" = 0 ]; then echo "version-input: ok"; fi
exit "$failed"
