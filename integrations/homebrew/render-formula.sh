#!/usr/bin/env bash
# Render Formula/gitgo.rb from a release tag and its four .sha256 files.
#
# Usage:
#   integrations/homebrew/render-formula.sh --version 1.1.1 --dir ./artifacts [--repo gitgo-hq/gitgo] [--out Formula/gitgo.rb]
set -euo pipefail

version=""
artifacts_dir=""
repo="gitgo-hq/gitgo"
out_file=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      version="${2#v}"
      shift 2
      ;;
    --dir)
      artifacts_dir="$2"
      shift 2
      ;;
    --repo)
      repo="$2"
      shift 2
      ;;
    --out)
      out_file="$2"
      shift 2
      ;;
    *)
      echo "render-formula.sh: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$version" ] || [ -z "$artifacts_dir" ]; then
  echo "usage: $0 --version X.Y.Z --dir ARTIFACTS_DIR [--repo OWNER/REPO] [--out FILE]" >&2
  exit 2
fi

if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "render-formula.sh: invalid version: $version" >&2
  exit 2
fi

read_sha() {
  local target="$1"
  local file="$artifacts_dir/gitgo-${target}.tar.gz.sha256"
  if [ ! -f "$file" ]; then
    echo "render-formula.sh: missing checksum file: $file" >&2
    exit 1
  fi
  local sha
  sha="$(awk '{print $1; exit}' "$file")"
  if ! [[ "$sha" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "render-formula.sh: invalid sha256 in $file: $sha" >&2
    exit 1
  fi
  printf '%s' "$sha" | tr '[:upper:]' '[:lower:]'
}

sha_mac_arm="$(read_sha aarch64-apple-darwin)"
sha_mac_intel="$(read_sha x86_64-apple-darwin)"
sha_linux_arm="$(read_sha aarch64-unknown-linux-gnu)"
sha_linux_intel="$(read_sha x86_64-unknown-linux-gnu)"

render() {
  cat <<EOF
class Gitgo < Formula
  desc "Self-maintaining APIs: verified upgrade PRs, security gates, and merge train"
  homepage "https://gitgo.dev"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/${repo}/releases/download/v#{version}/gitgo-aarch64-apple-darwin.tar.gz"
      sha256 "${sha_mac_arm}"
    end

    on_intel do
      url "https://github.com/${repo}/releases/download/v#{version}/gitgo-x86_64-apple-darwin.tar.gz"
      sha256 "${sha_mac_intel}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/${repo}/releases/download/v#{version}/gitgo-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "${sha_linux_arm}"
    end

    on_intel do
      url "https://github.com/${repo}/releases/download/v#{version}/gitgo-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "${sha_linux_intel}"
    end
  end

  def install
    bin.install "gitgo"
    bin.install "gitgo-mcp"
  end

  test do
    assert_match "gitgo", shell_output("#{bin}/gitgo --version")
    assert_match "gitgo-mcp", shell_output("#{bin}/gitgo-mcp --version")
  end
end
EOF
}

if [ -n "$out_file" ]; then
  mkdir -p "$(dirname "$out_file")"
  render > "$out_file"
else
  render
fi
