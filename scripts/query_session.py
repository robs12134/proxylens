#!/usr/bin/env python3
"""Standalone helper script to search or aggregate flows in a charles-proxy-mcp session directory."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from charles_mcp.config import AppPaths
from charles_mcp.controller import CharlesController


def main() -> None:
    parser = argparse.ArgumentParser(description="Query or transform a charles-proxy-mcp session directory")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--grep", default=None, help="Regex pattern to grep across session")
    parser.add_argument("--host", default=None)
    parser.add_argument("--transform", default=None, help="Inline Python transform expression or function")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    paths = AppPaths(data_dir=Path(args.data_dir).expanduser()) if args.data_dir else AppPaths()
    ctrl = CharlesController(paths)

    if args.grep:
        res = ctrl.traffic_grep(pattern=args.grep, host=args.host)
    elif args.transform:
        res = ctrl.traffic_transform_script(script_code=args.transform, host=args.host, output_filename=args.out)
    else:
        res = ctrl.traffic_structure()

    print(json.dumps(res, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
