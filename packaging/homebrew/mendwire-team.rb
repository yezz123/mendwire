# Written by scripts/packages.sh in https://github.com/yezz123/mendwire for each
# release. Changes made here get lost.
class MendwireTeam < Formula
  desc "Lets several AI agents work on one job of Mendwire"
  homepage "https://github.com/yezz123/mendwire"
  version "@VERSION@"
  license "MIT"

  # Both only understand each other when they are from the same release. With this,
  # an upgrade of mendwire also upgrades mendwire-team.
  depends_on "yezz123/tap/mendwire"

  on_macos do
    on_arm do
      url "@BASE_URL@/mendwire-team_@VERSION@_darwin_arm64.tar.gz"
      sha256 "@SHA256_team_darwin_arm64@"
    end
    on_intel do
      url "@BASE_URL@/mendwire-team_@VERSION@_darwin_amd64.tar.gz"
      sha256 "@SHA256_team_darwin_amd64@"
    end
  end

  on_linux do
    on_arm do
      url "@BASE_URL@/mendwire-team_@VERSION@_linux_arm64.tar.gz"
      sha256 "@SHA256_team_linux_arm64@"
    end
    on_intel do
      url "@BASE_URL@/mendwire-team_@VERSION@_linux_amd64.tar.gz"
      sha256 "@SHA256_team_linux_amd64@"
    end
  end

  def install
    bin.install "mendwire-team"
  end

  test do
    assert_match "mendwire-team ", shell_output("#{bin}/mendwire-team --version")
  end
end
