#!/usr/bin/env python3
"""Standalone helper script to convert any captured flow directory or response file into a dictionary/schema."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from charles_mcp.dict_converter import body_to_text_and_dict, flatten_dict, infer_schema, query_dict


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert a captured flow or HTTP body to a normalized dictionary")
    parser.add_argument("path", help="Path to a flow directory or raw response file")
    parser.add_argument("--target", choices=["response", "request"], default="response")
    parser.add_argument("--content-type", default=None)
    parser.add_argument("--flatten", action="store_true")
    parser.add_argument("--schema", action="store_true")
    parser.add_argument("--query", default=None, help="Dot/bracket query, e.g. 'data.items[0:5].id'")
    parser.add_argument("--out", default=None, help="Write JSON output to file")
    args = parser.parse_args()

    p = Path(args.path).expanduser().resolve()
    if p.is_dir():
        meta = json.loads((p / "meta.json").read_text(encoding="utf-8"))
        ct = args.content_type or meta.get(f"{args.target}_content_type", "")
        raw = (p / f"{args.target}_body.bin").read_bytes()
    else:
        ct = args.content_type or ""
        raw = p.read_bytes()

    _, parsed, fmt = body_to_text_and_dict(raw, ct)
    result = parsed
    if args.query and result is not None:
        result = query_dict(result, args.query)
    if args.flatten and result is not None:
        result = flatten_dict(result)
    if args.schema and result is not None:
        result = {"format": fmt, "schema": infer_schema(result)}

    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote {args.out}")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
