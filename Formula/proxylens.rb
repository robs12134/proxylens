class Proxylens < Formula
  desc "AI-native HTTP/HTTPS/WebSocket/gRPC/MQTT debugging proxy CLI, Live Web Inspector & 33-tool MCP server"
  homepage "https://github.com/robs12134/proxylens"
  url "https://files.pythonhosted.org/packages/92/5e/9a8b908274189f2659045fd0a5ef117a9fd86d424a93659f6ed36c42e5fe/proxylens-1.4.2.tar.gz"
  sha256 "2639c8b8dc0f227de22612a78952ba7845da85d31aa915d33df2d8ed30a78708"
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
