# The Homebrew formula of redactproxy @VERSION@, for the tap
# hamza-cskn/homebrew-tap (docs/releasing.md):
#
#   brew install hamza-cskn/tap/redactproxy
class Redactproxy < Formula
  desc "Lets a coding agent use your secrets without seeing them"
  homepage "https://github.com/hamza-cskn/redaction-proxy"
  version "@NUMBER@"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/hamza-cskn/redaction-proxy/releases/download/@VERSION@/redactproxy-darwin-arm64.tar.gz"
      sha256 "@SHA256 redactproxy-darwin-arm64.tar.gz@"
    end
    on_intel do
      url "https://github.com/hamza-cskn/redaction-proxy/releases/download/@VERSION@/redactproxy-darwin-amd64.tar.gz"
      sha256 "@SHA256 redactproxy-darwin-amd64.tar.gz@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/hamza-cskn/redaction-proxy/releases/download/@VERSION@/redactproxy-linux-arm64.tar.gz"
      sha256 "@SHA256 redactproxy-linux-arm64.tar.gz@"
    end
    on_intel do
      url "https://github.com/hamza-cskn/redaction-proxy/releases/download/@VERSION@/redactproxy-linux-amd64.tar.gz"
      sha256 "@SHA256 redactproxy-linux-amd64.tar.gz@"
    end
  end

  def install
    bin.install "redactproxy"
    prefix.install "THIRD-PARTY.txt"
    generate_completions_from_executable(bin/"redactproxy", "completion", shells: [:bash])
  end

  def caveats
    <<~EOS
      It needs Docker: Docker Desktop on macOS, Docker Engine on Linux.
      In your project's folder:
        redactproxy
      "redactproxy doctor -computer" says what is missing.
    EOS
  end

  test do
    assert_match "redactproxy v#{version}", shell_output("#{bin}/redactproxy version")
  end
end
