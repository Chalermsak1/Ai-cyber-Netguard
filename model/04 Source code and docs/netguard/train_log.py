"""Encode a FortiGate export and fit an anomaly model on earlier source windows."""

import argparse
import csv
import hmac
import json
import secrets
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import accumulate
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from netguard.run_model import sha256
from netscope.adapters import records
from netscope.model import normalize, utc_string

WINDOW_SECONDS = 60
TRANSPORTS = ("tcp", "udp", "icmp", "other")
PROTOCOL_GROUPS = {6: 0, 17: 1, 1: 2, 58: 2}
FEATURES = (
    "observations", "unique_destinations", "unique_destination_ports",
    "icmp_unique_destinations", "max_ports_per_destination",
    *(f"{name}_observations" for name in TRANSPORTS),
)
EVENT_COLUMNS = (
    "source_record", "event_time_utc", "window_start_utc", "source_id", "destination_id",
    "source_port", "destination_port", *(f"is_{name}" for name in TRANSPORTS),
    "source_annotation",
)


@dataclass
class SourceWindow:
    protocols: list[int] = field(default_factory=lambda: [0] * len(TRANSPORTS))
    destinations: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    icmp_destinations: set[str] = field(default_factory=set)
    annotations: int = 0

    def add(self, destination, port, protocol_index, annotation):
        self.protocols[protocol_index] += 1
        ports = self.destinations[destination]
        if port is not None:
            ports.add(port)
        if protocol_index == PROTOCOL_GROUPS[1]:
            self.icmp_destinations.add(destination)
        self.annotations += annotation

    def values(self):
        return (
            sum(self.protocols), len(self.destinations), len(set().union(*self.destinations.values())),
            len(self.icmp_destinations), max(map(len, self.destinations.values())), *self.protocols,
        )


def train(source: Path, output: Path):
    if output.exists():
        raise FileExistsError(f"Output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)

    @lru_cache(maxsize=65536)
    def host_id(ip):
        return "host_" + hmac.digest(key, ip.encode("ascii"), "sha256").hex()[:32]

    windows = defaultdict(SourceWindow)
    source_counts, issues = Counter(), Counter()
    earliest, latest = None, None
    read = rejected = warned = incomplete = 0

    # Publish the artifacts together once training and encoding both succeed.
    with tempfile.TemporaryDirectory(dir=output.parent) as stage:
        folder = Path(stage) / "run"
        folder.mkdir(mode=0o700)
        with (folder / "encoded_events.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(EVENT_COLUMNS)
            for record in records(source, "csv"):
                if record.incomplete:
                    incomplete += 1
                    issues[record.error] += 1
                    continue
                read += 1
                if record.error:
                    rejected += 1
                    issues[record.error] += 1
                    continue
                parsed = normalize(record.fields)
                issues.update(parsed.errors + parsed.warnings)
                if parsed.errors:
                    rejected += 1
                    continue
                warned += bool(parsed.warnings)
                event = parsed.event
                stamp = event["event_epoch"]
                earliest = stamp if earliest is None else min(earliest, stamp)
                latest = stamp if latest is None else max(latest, stamp)
                start = stamp // WINDOW_SECONDS * WINDOW_SECONDS
                src, dst = event["src_ip"], event["dst_ip"]
                source_counts[src] += 1
                protocol = PROTOCOL_GROUPS.get(event["protocol"], len(TRANSPORTS) - 1)
                annotation = event["has_threat_annotation"]
                windows[start, src].add(dst, event["dst_port"], protocol, annotation)
                writer.writerow((
                    record.number, event["event_at"], utc_string(start), host_id(src), host_id(dst),
                    event["src_port"], event["dst_port"],
                    *(int(protocol == i) for i in range(len(TRANSPORTS))), annotation,
                ))

        if incomplete or earliest is None:
            raise ValueError(f"Cannot train on an empty or incomplete export: {dict(issues)}")
        keys = sorted(windows)
        observations_by_minute = Counter()
        for (start, _), window in windows.items():
            observations_by_minute[start] += sum(window.protocols)
        minutes = sorted(observations_by_minute)
        if len(minutes) < 2:
            raise ValueError("Need multiple observed minutes to split training and holdout")
        cumulative_counts = accumulate(observations_by_minute[start] for start in minutes[:-1])
        target_scaled = 7 * (read - rejected)
        cutoff, _ = min(zip(minutes[1:], cumulative_counts),
                        key=lambda pair: abs(10 * pair[1] - target_scaled))
        is_train = np.array([start < cutoff for start, _ in keys])
        if is_train.sum() < 2 or is_train.all():
            raise ValueError("Need at least two earlier source windows and one later window")

        matrix = np.array([windows[key].values() for key in keys], dtype=np.int64)
        model = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
        model.fit(matrix[is_train])
        scores = -model.score_samples(matrix)
        flags = model.predict(matrix) == -1

        with (folder / "scored_windows.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("window_start_utc", "source_id", "split", *FEATURES,
                             "source_annotations", "anomaly_score", "flagged"))
            for i, (start, src) in enumerate(keys):
                writer.writerow((utc_string(start), host_id(src), "train" if is_train[i] else "holdout",
                                 *matrix[i], windows[start, src].annotations, scores[i], int(flags[i])))

        splits = {}
        for name, mask in (("train", is_train), ("holdout", ~is_train)):
            selected = [keys[i] for i in np.flatnonzero(mask)]
            splits[name] = {
                "first_window_start_utc": utc_string(selected[0][0]),
                "last_window_start_utc": utc_string(selected[-1][0]),
                "source_windows": len(selected),
                "active_minutes": len({start for start, _ in selected}),
                "distinct_sources": len({src for _, src in selected}),
                "observations": int(matrix[mask, 0].sum()),
                "flagged_windows": int(flags[mask].sum()),
                "flagged_fraction": float(flags[mask].mean()),
                "source_annotated_observations": sum(windows[k].annotations for k in selected),
            }

        metadata = {
            "model": "IsolationForest", "sklearn_version": sklearn.__version__,
            "random_state": model.random_state, "n_estimators": model.n_estimators,
            "training_contamination_setting": model.contamination,
            "window_seconds": WINDOW_SECONDS, "features_in_order": FEATURES,
            "anomaly_score": "negative sklearn score_samples, higher is more anomalous",
            "score_threshold": float(-model.offset_),
            "flag_rule": "anomaly_score > score_threshold",
        }
        joblib.dump({"estimator": model, **metadata}, folder / "isolation_forest.joblib", compress=3)
        report = {
            "source_file": source.name, "source_sha256": sha256(source),
            "records_read": read, "encoded_records": read - rejected, "rejected_records": rejected,
            "records_with_warnings": warned, "parse_issues": dict(issues),
            "first_event_utc": utc_string(earliest), "last_event_utc": utc_string(latest),
            "distinct_sources": len(source_counts), "largest_source_observations": max(source_counts.values()),
            "split_method": "Chronological full-minute boundary closest to 70% of encoded observations",
            "holdout_starts_utc": utc_string(cutoff), "splits": splits, **metadata,
            "encoding": "Per-run HMAC-SHA256 host IDs, one-hot protocol, nullable ports. "
                        "Numeric model features aggregate by source and UTC minute.",
            "limits": [
                "One capture with a chronological holdout from the same environment.",
                "Firewall annotations are exported separately from model features and lack independent labels.",
                "The flagged fraction measures review workload. Precision, recall and F1 are unavailable.",
                "Observation counts can include repeated records from the same session.",
                "The run-specific encoding key is not retained. Host tokens align only within this run.",
            ],
        }
        if sum(split["observations"] for split in splits.values()) != report["encoded_records"]:
            raise RuntimeError("Window totals do not reconcile with encoded records")
        (folder / "run_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        folder.rename(output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="FortiGate CSV export")
    parser.add_argument("--output", required=True, type=Path, help="New directory for model and encodings")
    args = parser.parse_args()
    report = train(args.source, args.output)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
