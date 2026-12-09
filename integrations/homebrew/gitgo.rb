# Reference Homebrew formula for GitGo (prebuilt CLI and MCP server binaries).
# Stable release tags automatically render the pinned version and SHA-256
# checksums via `integrations/homebrew/render-formula.sh` and publish
# `Formula/gitgo.rb` to `gitgo-hq/homebrew-tap`.
#
# Install from the tap:
#   brew install gitgo-hq/tap/gitgo
class Gitgo < Formula
  desc "Self-maintaining APIs: verified upgrade PRs, security gates, and merge train"
  homepage "https://gitgo.dev"
  version "1.1.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/gitgo-hq/gitgo/releases/download/v#{version}/gitgo-aarch64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_AARCH64_APPLE_DARWIN"
    end

    on_intel do
      url "https://github.com/gitgo-hq/gitgo/releases/download/v#{version}/gitgo-x86_64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/gitgo-hq/gitgo/releases/download/v#{version}/gitgo-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_AARCH64_UNKNOWN_LINUX_GNU"
    end

    on_intel do
      url "https://github.com/gitgo-hq/gitgo/releases/download/v#{version}/gitgo-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_X86_64_UNKNOWN_LINUX_GNU"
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
