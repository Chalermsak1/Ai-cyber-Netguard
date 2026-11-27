"""Command line entry point for local batch processing."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .pipeline import run_pipeline


def main(argv=None):
    parser = argparse.ArgumentParser(description="Normalize firewall logs and extract node and edge features.")
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path, help="new directory for the batch")
    parser.add_argument("--window-seconds", type=int, default=300)
    parser.add_argument("--history-windows", type=int, default=12)
    parser.add_argument("--min-history-windows", type=int, default=3)
    parser.add_argument("--classification", type=Path, help="optional JSON zone and asset mappings")
    args = parser.parse_args(argv)
    try:
        classification = (
            json.loads(args.classification.read_text(encoding="utf-8"))
            if args.classification else None
        )
        report = run_pipeline(
            args.inputs, args.output, window_seconds=args.window_seconds,
            history_windows=args.history_windows, min_history_windows=args.min_history_windows,
            classification=classification,
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"netscope: {exc}", file=sys.stderr)
        return 1
    print(f"{report['status']}: {args.output / 'quality_report.json'}")
    return 2 if report["status"] == "partial" else 0


if __name__ == "__main__":
    raise SystemExit(main())
