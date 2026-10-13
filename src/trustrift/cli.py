"""TrustRift offline analysis CLI. No COM activation, networking or exploitation."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from .analyzer import analyze, load_inventory
from .diff import compare

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="trustrift", description="Read-only COM and privileged-service research")
    parser.add_argument("inventory", help="Local Windows or synthetic JSON inventory")
    parser.add_argument("--compare", help="Optional second inventory (diff mode)")
    parser.add_argument("--out", help="Output JSON report (default: print to stdout)")
    parser.add_argument("--limit", type=int, default=25, help="Maximum candidates (1–200)")
    args = parser.parse_args(argv)
    try:
        base = load_inventory(args.inventory)
        if args.compare:
            result = compare(base, load_inventory(args.compare))
        else:
            result = analyze(base, limit=args.limit)
        output = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"TrustRift: {e}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
