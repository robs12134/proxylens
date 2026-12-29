class Proxylens < Formula
  desc "AI-native HTTP/HTTPS/WebSocket/gRPC/MQTT debugging proxy CLI, Live Web Inspector & 33-tool MCP server"
  homepage "https://github.com/robs12134/proxylens"
  url "https://files.pythonhosted.org/packages/7a/57/25bf1558457b4455e0184ad60bd4308efc7fb306a9f0c8c661c7788e54aa/proxylens-1.4.0.tar.gz"
  sha256 "b948986c266b7587e8e3abb960931e0dd51876da46b689dc6960cb67e448de1e"
  license "MIT"
  head "https://github.com/robs12134/proxylens.git", branch: "main"

  depends_on "python@3.12"

  def install
    venv = libexec/"venv"
    python = Formula["python@3.12"].opt_bin/"python3.12"
    system python, "-m", "venv", venv

    ENV["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    system venv/"bin/pip", "install", "--no-cache-dir", "--prefer-binary", "."

    bin.install_symlink venv/"bin/proxylens"
    bin.install_symlink venv/"bin/proxylens-mcp"
  end

  def caveats
    <<~EOS
      Start ProxyLens + Live Web Inspector (http://127.0.0.1:8889/):
        proxylens doctor
        proxylens start --port 8888 --control-port 8889

      Configure MCP for Claude Code, Cursor, or Claude Desktop:
        proxylens setup claude-code
    EOS
  end

  test do
    assert_match "proxylens #{version}", shell_output("#{bin}/proxylens --version")
  end
end
