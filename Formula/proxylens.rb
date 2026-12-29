class Proxylens < Formula
  include Language::Python::Virtualenv

  desc "AI-native HTTP/HTTPS/WebSocket debugging proxy CLI and MCP server"
  homepage "https://github.com/robs12134/proxylens"
  url "https://github.com/robs12134/proxylens/releases/download/v1.3.0/proxylens-1.3.0.tar.gz"
  sha256 "2c6e1a6e8e4ee36cfa504b4b8ba0eda8448c1b918225b723b782d72473ac12f2"
  license "MIT"
  head "https://github.com/robs12134/proxylens.git", branch: "main"

  depends_on "python@3.12"

  # Python dependencies (mitmproxy, httpx, aiohttp, beautifulsoup4,
  # cryptography) are pinned as resources. Regenerate them for each
  # release before publishing the tap:
  #   brew update-python-resources Formula/proxylens.rb
  # Until resources are generated, `brew install --build-from-source`
  # from this tap will fail at the resource stage; the uv/pip and
  # Docker Compose installs in the README remain the supported paths.

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "proxylens", shell_output("#{bin}/proxylens --help")
  end
end
