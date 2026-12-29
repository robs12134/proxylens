class Proxylens < Formula
  desc "AI-native HTTP/HTTPS/WebSocket/gRPC/MQTT debugging proxy CLI, Live Web Inspector & 33-tool MCP server"
  homepage "https://github.com/robs12134/proxylens"
  url "https://files.pythonhosted.org/packages/02/86/9d5b687f528202776fed6d9f3a89b0ba3535b5d76f0c7a18f102ef0a711e/proxylens-1.4.1.tar.gz"
  sha256 "93b667836677ce192bfaeacb012c8078b5f8be0b135c7fa3a2481ea68dd30347"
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
