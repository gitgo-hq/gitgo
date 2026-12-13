#!/usr/bin/env bash
# Puts `gitgo` on PATH for action.yml.
#
# A release tag (v1.2.3) downloads that release's binary and checks its
# SHA-256. A major tag (v1) downloads the release that tag points at: the
# version in the action's own Cargo.toml when the action is checked out at
# that tag, else the vN.x.y tag on the same commit (git ls-remote). Anything
# else (a branch, a commit, `uses: ./` without `version`), or a tag whose
# binary can't be downloaded, builds the CLI from the action's own source with
# cargo. A local action (`uses: ./`) downloads `version` from gitgo-hq/gitgo.
# The `version` input (v1.1.0, 1.1.0, v1 or latest) is always downloaded: when
# that release has no binary for this runner, the step fails.
set -euo pipefail

if command -v gitgo >/dev/null 2>&1 && [ -z "${GITGO_VERSION:-}" ] && [ -z "${ACTION_REF:-}" ]; then
  if v="$(gitgo --version 2>&1)"; then
    echo "gitgo already on PATH: $v"
    exit 0
  fi
  echo "gitgo on PATH does not run ($v); installing another"
fi

version="${GITGO_VERSION:-${ACTION_REF:-}}"
action_repo="${ACTION_REPO:-gitgo-hq/gitgo}"
if ! [[ "$action_repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || [[ "$action_repo" == "."/* ]] || [[ "$action_repo" == ".."/* ]] || [[ "$action_repo" == *"/." ]] || [[ "$action_repo" == *"/.." ]]; then
  echo "::error title=GitGo::ACTION_REPO '${action_repo}' is not a valid GitHub repository (expected owner/repo)."
  exit 1
fi
# Pre-release and build parts take only what semver allows (dot-separated
# [0-9A-Za-z-] words): no `/`, `..`, `?`, `#`, or whitespace, which would lead
# the download URL to another repository or path.
word='[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*'
suffix="(-$word)?(\+$word)?"
semver_re="^[0-9]+\\.[0-9]+\\.[0-9]+${suffix}$"
release_tag_re="^v[0-9]+\\.[0-9]+\\.[0-9]+${suffix}$"
input_version_re="^v[0-9]+(\\.[0-9]+\\.[0-9]+${suffix})?$"
is_release_version() {
  [ "$1" = latest ] || [[ "$1" =~ $release_tag_re ]]
}

# `version` set by the user names a release, so it is never built from the
# action's own source instead: 1.1.0 means v1.1.0, `latest` is the newest
# release, and anything else that isn't a release tag stops here.
if [ -n "${GITGO_VERSION:-}" ]; then
  if [[ "$version" =~ $semver_re ]]; then version="v$version"; fi
  if [ "$version" != latest ] && ! [[ "$version" =~ $input_version_re ]]; then
    echo "::error title=GitGo::version '${GITGO_VERSION}' is not a gitgo release. Use a release tag such as v1.1.0, a major tag such as v1, or latest."
    exit 1
  fi
fi
if [[ "$version" =~ ^v[0-9]+$ ]]; then
  if { [ -z "${GITGO_VERSION:-}" ] || [ "$version" = "${ACTION_REF:-}" ]; } && [ -f "${GITHUB_ACTION_PATH}/Cargo.toml" ]; then
    # The action is checked out at the major tag with Rust source present, so
    # that commit's Cargo.toml names the exact release.
    own="$(sed -n 's/^version *= *"\([^"]*\)".*/\1/p' "${GITHUB_ACTION_PATH}/Cargo.toml" | head -n 1)"
    if [ -n "$own" ]; then
      version="v$own"
      if ! is_release_version "$version"; then
        echo "::error title=GitGo::Cargo.toml version '${own}' is not a valid gitgo release."
        exit 1
      fi
    fi
  else
    # `version` names a major tag without a local Cargo.toml (a branch, a
    # commit, `uses: ./`, or the release-only action repository): resolve the
    # vN.x.y release tag on the same commit.
    remote="https://github.com/${action_repo}.git"
    # From /, so the workspace's checkout credentials are not sent; no prompt.
    if ! tags="$(cd / && GIT_TERMINAL_PROMPT=0 git ls-remote --tags "$remote" 2>&1)"; then
      echo "::error title=GitGo::could not read the tags of ${remote} to find which release ${version} points at ($(printf '%s\n' "$tags" | grep -v '^[[:space:]]*$' | tail -n 1)). Set version to a release tag such as v1.1.0."
      exit 1
    fi
    release="$(printf '%s\n' "$tags" | awk -v major="$version" '
      { name = $2; sub(/^refs\/tags\//, "", name)
        if (name ~ /\^\{\}$/) { sub(/\^\{\}$/, "", name); peeled[name] = $1 } else { direct[name] = $1 } }
      END {
        at = (major in peeled) ? peeled[major] : direct[major]
        if (at == "") exit
        n_final = 0; n_pre = 0
        for (t in direct) {
          sha = (t in peeled) ? peeled[t] : direct[t]
          if (sha == at && index(t, major ".") == 1 && t ~ /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/) {
            core = t; sub(/\+.*$/, "", core)
            if (core ~ /-/) pre[++n_pre] = t
            else final[++n_final] = t
          }
        }
        if (n_final > 0) {
          for (i = 1; i <= n_final; i++) print final[i]
        } else {
          for (i = 1; i <= n_pre; i++) print pre[i]
        }
      }' | sort -V | tail -n 1)"
    if [ -z "$release" ]; then
      echo "::error title=GitGo::${version} does not point at a ${version}.x.y release in ${remote}. Set version to a release tag such as v1.1.0, or latest."
      exit 1
    fi
    version="$release"
  fi
fi
if [ -n "${GITGO_VERSION:-}" ] && ! is_release_version "$version"; then
  echo "::error title=GitGo::version '${GITGO_VERSION}' resolved to '${version}', which is not a valid gitgo release."
  exit 1
fi

case "${RUNNER_OS:-}-${RUNNER_ARCH:-}" in
  Linux-X64) target=x86_64-unknown-linux-gnu ;;
  Linux-ARM64) target=aarch64-unknown-linux-gnu ;;
  macOS-ARM64) target=aarch64-apple-darwin ;;
  macOS-X64) target=x86_64-apple-darwin ;;
  Windows-X64) target=x86_64-pc-windows-msvc ;;
  *) target='' ;;
esac
ref_name="a local action path"
if [ -n "$version" ]; then ref_name="ref '${version}'"; fi
no_binary="no gitgo release binary for ${ref_name} on ${RUNNER_OS:-?}/${RUNNER_ARCH:-?}"
no_cargo=", and this runner has no cargo to build one"
fix="Pin the action to a release tag, or set up Rust before this step."
# The Linux release binaries link against glibc, so they don't run on Alpine
# or another musl system.
if [ "${RUNNER_OS:-}" = Linux ] && compgen -G '/lib/ld-musl-*' >/dev/null; then
  target=''
  no_binary="GitGo's Linux release binaries need glibc, and this job runs on musl (Alpine)"
  no_cargo=''
  fix="Run the job on a glibc image, such as ubuntu-latest or a Debian-based image."
fi

if [ -n "${RUNNER_TEMP:-}" ]; then
  tmp="$RUNNER_TEMP"
else
  tmp="$(mktemp -d)"
fi
bin_dir="$tmp/gitgo-bin"
mkdir -p "$bin_dir"

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Downloads and unpacks the release binary. Returns 1 when the release or its
# asset doesn't exist (so the caller can build instead); exits on a checksum
# mismatch, which is never retried with a build.
download() {
  # Unconditional semver check right before constructing any download URL,
  # regardless of whether version came from GITGO_VERSION, ACTION_REF,
  # Cargo.toml, or git ls-remote.
  if ! is_release_version "$version"; then
    echo "::error title=GitGo::version '${version}' is not a valid gitgo release."
    exit 1
  fi
  local base="https://github.com/${action_repo}/releases/download"
  local curl_proto=(--proto '=https' --proto-redir '=https')
  if [ -n "${GITGO_RELEASE_BASE:-}" ]; then
    # Test hook: the action's tests serve releases from a local folder, and only
    # when explicitly enabled via GITGO_ALLOW_FILE_RELEASE_BASE=1. Production
    # runs reject file:// or any non-default GITGO_RELEASE_BASE.
    if [ "${GITGO_ALLOW_FILE_RELEASE_BASE:-}" = 1 ] && [[ "$GITGO_RELEASE_BASE" == file://* ]]; then
      base="$GITGO_RELEASE_BASE"
      curl_proto=(--proto '=file' --proto-redir '=file')
    else
      echo "::error title=GitGo::GITGO_RELEASE_BASE '${GITGO_RELEASE_BASE}' is not allowed."
      exit 1
    fi
  fi
  local name="gitgo-${target}.tar.gz"
  local url="$base/${version}/$name"
  # GitHub serves the newest release's assets at releases/latest/download/.
  if [ "$version" = latest ]; then url="${base%/download}/latest/download/$name"; fi
  echo "Downloading $url"
  # Relative archive names: GNU tar on Windows reads `D:\...` as a remote host.
  (
    cd "$tmp"
    curl -fsSL "${curl_proto[@]}" --connect-timeout 30 --max-time 300 --retry 3 -o "$name" "$url" || exit 3
    curl -fsSL "${curl_proto[@]}" --connect-timeout 30 --max-time 300 --retry 3 -o "$name.sha256" "$url.sha256" || exit 3
    expected="$(cut -d' ' -f1 < "$name.sha256" | tr -d '\r\n')"
    actual="$(sha256 "$name")"
    if [ -z "$expected" ] || [ "${#expected}" -ne 64 ] || [ "$expected" != "$actual" ]; then
      echo "::error title=GitGo::checksum mismatch for $url (expected $expected, got $actual)"
      exit 1
    fi
    tar -xzf "$name" -C "$bin_dir"
  )
  local rc=$?
  if [ "$rc" = 3 ]; then return 1; fi
  if [ "$rc" != 0 ]; then exit "$rc"; fi
}

build() {
  if [ ! -d "${GITHUB_ACTION_PATH}/crates/gitgo-cli" ]; then
    echo "::error title=GitGo::${no_binary}, and this action distribution has no Rust source to build from. ${fix}"
    exit 1
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    echo "::error title=GitGo::${no_binary}${no_cargo}. ${fix}"
    exit 1
  fi
  echo "Building gitgo from ${GITHUB_ACTION_PATH} (${no_binary})"
  # A CI build: skip the release profile's fat LTO, it only makes the binary smaller.
  CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$tmp/gitgo-target}" cargo install --locked --quiet --path "${GITHUB_ACTION_PATH}/crates/gitgo-cli" --root "$tmp/gitgo-root"
  cp "$tmp/gitgo-root/bin/"gitgo* "$bin_dir/"
}

if [ -n "$target" ] && is_release_version "$version"; then
  if ! download; then
    if [ -n "${GITGO_VERSION:-}" ]; then
      echo "::error title=GitGo::no gitgo release binary at ${version} for ${target}. Check that release ${version} exists, or remove version to use the action's own release."
      exit 1
    fi
    if command -v cargo >/dev/null 2>&1; then
      echo "::warning title=GitGo::no release binary at ${version} for ${target}; building from source instead"
    fi
    build
  elif ! err="$("$bin_dir/gitgo" --version 2>&1)"; then
    # Downloaded, but it doesn't run here: an older glibc than the release
    # was built against, for one.
    err="$(printf '%s\n' "$err" | grep -v '^[[:space:]]*$' | head -n 1)"
    no_binary="the gitgo ${version} binary for ${target} does not run on this runner (${err#"$bin_dir/gitgo: "})"
    fix="Set up Rust before this step to build from source."
    if [ "${RUNNER_OS:-}" = Linux ]; then fix="Run the job on ubuntu-latest, or set up Rust before this step to build from source."; fi
    rm -f "$bin_dir/gitgo"
    if command -v cargo >/dev/null 2>&1; then echo "::warning title=GitGo::${no_binary}; building from source instead"; fi
    build
  fi
else
  build
fi

echo "$bin_dir" >> "$GITHUB_PATH"
"$bin_dir/gitgo" --version
