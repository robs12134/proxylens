#!/usr/bin/env python3
"""
Configurable installer for the ProxyLens MCP server and agent skill.

Examples:
  python3 install.py
  python3 install.py --data-dir ~/.local/share/proxylens --port 8888
  python3 install.py --skip-skill
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent
VENV_PYTHON = REPO_DIR / ".venv" / "bin" / "python"
SKILL_SOURCE = REPO_DIR / "skills" / "proxylens" / "SKILL.md"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Install ProxyLens MCP server and agent skill")
    parser.add_argument(
        "--mcp-config",
        default="~/.gemini/config/mcp_config.json",
        help="Path to MCP client config file (default: ~/.gemini/config/mcp_config.json)",
    )
    parser.add_argument(
        "--skills-dir",
        default="~/.gemini/config/skills",
        help="Directory to install the proxylens skill (default: ~/.gemini/config/skills)",
    )
    parser.add_argument(
        "--data-dir",
        default="~/.local/share/proxylens",
        help="Directory for sessions, CA certificates, and rules (default: ~/.local/share/proxylens)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8888,
        help="Default proxy listen port (default: 8888)",
    )
    parser.add_argument(
        "--control-port",
        type=int,
        default=8889,
        help="Default localhost control API & Live Web Inspector port (default: 8889)",
    )
    parser.add_argument(
        "--skip-skill",
        action="store_true",
        help="Skip installing the agent SKILL.md",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    python_bin = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
    data_dir = str(Path(args.data_dir).expanduser().resolve())
    mcp_config_path = Path(args.mcp_config).expanduser()
    mcp_config_path.parent.mkdir(parents=True, exist_ok=True)

    if mcp_config_path.is_file():
        cfg = json.loads(mcp_config_path.read_text(encoding="utf-8"))
    else:
        cfg = {}

    cfg.setdefault("mcpServers", {})
    cfg["mcpServers"].pop("charles-proxy", None)
    cfg["mcpServers"]["proxylens"] = {
        "command": python_bin,
        "args": ["-m", "charles_mcp.server"],
        "env": {
            "CHARLES_MCP_DATA_DIR": data_dir,
            "CHARLES_MCP_PORT": str(args.port),
            "CHARLES_MCP_CONTROL_PORT": str(args.control_port),
        },
    }

    mcp_config_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    print(f"Registered 'proxylens' MCP server in {mcp_config_path} (python={python_bin})")

    if not args.skip_skill and SKILL_SOURCE.is_file():
        skill_dest = Path(args.skills_dir).expanduser() / "proxylens" / "SKILL.md"
        skill_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SKILL_SOURCE, skill_dest)
        print(f"Installed 'proxylens' skill to {skill_dest}")

    print("\nDone! Restart your agent session to pick up ProxyLens (Web Inspector: http://127.0.0.1:" + str(args.control_port) + "/).")


if __name__ == "__main__":
    main()
