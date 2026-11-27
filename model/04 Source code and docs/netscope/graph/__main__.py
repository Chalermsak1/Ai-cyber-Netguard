"""Export queried graph windows as JSON Lines."""

import argparse
import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path

from ..model import EPOCH, timestamp
from .analytics import analyze_graph
from .engine import query_windows
from .models import GraphQuery


def _epoch(value):
    try:
        elapsed = timestamp(value) - EPOCH
        if elapsed.microseconds:
            raise ValueError("graph query boundaries use whole seconds")
        return elapsed.days * 86400 + elapsed.seconds
    except (ValueError, OverflowError) as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _serialize(window, args):
    graph = window.graph
    result = {
        **graph.graph,
        "nodes": [data for _, data in graph.nodes(data=True)],
        "edges": [data for _, _, data in graph.edges(data=True)],
        "denied_attempts": list(window.denied_attempts.values()),
        "observation_counts": window.observation_counts,
        "source_observed": window.source_observed,
        "historical_windows": window.historical_windows,
        "zone_groups": [
            {"status": status, "zone": zone, "members": nodes}
            for (status, zone), nodes in window.zone_groups().items()
        ],
        "zone_communication": [
            {"source_zone": src, "destination_zone": dst, "observations": count}
            for (src, dst), count in window.zone_communication().items()
        ],
    }
    if args.analytics:
        result["analytics"] = asdict(analyze_graph(
            graph, betweenness_samples=None if args.exact_betweenness else args.betweenness_samples,
            communities=not args.no_communities,
        ))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Query the NetScope Network Graph Engine")
    parser.add_argument("database", type=Path)
    parser.add_argument("--from", dest="start_epoch", type=_epoch, required=True)
    parser.add_argument("--to", dest="end_epoch", type=_epoch, required=True)
    parser.add_argument("--window-seconds", type=int, default=300)
    parser.add_argument("--history-windows", type=int, default=12)
    parser.add_argument("--min-history-windows", type=int, default=3)
    parser.add_argument("--ip", dest="ips", action="append", default=[])
    parser.add_argument("--subnet", dest="subnets", action="append", default=[])
    parser.add_argument("--endpoint", choices=("either", "source", "destination"), default="either")
    parser.add_argument("--port", dest="ports", type=int, action="append", default=[])
    parser.add_argument("--port-side", choices=("either", "source", "destination"), default="destination")
    parser.add_argument("--protocol", dest="protocols", type=int, action="append", default=[])
    parser.add_argument("--service", dest="services", action="append", default=[])
    parser.add_argument("--inventory", type=Path, help="JSON object keyed by IP address")
    parser.add_argument("--analytics", action="store_true")
    parser.add_argument("--exact-betweenness", action="store_true")
    parser.add_argument("--betweenness-samples", type=int, default=128)
    parser.add_argument("--no-communities", action="store_true")
    args = parser.parse_args(argv)
    try:
        query = GraphQuery(**{name: getattr(args, name) for name in GraphQuery.__dataclass_fields__})
        inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory else None
        for window in query_windows(args.database, query, inventory=inventory):
            print(json.dumps(_serialize(window, args), separators=(",", ":")))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"netscope graph: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
