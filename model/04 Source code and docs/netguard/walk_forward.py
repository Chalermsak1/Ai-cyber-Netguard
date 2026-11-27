"""Test NETGUARD on consecutive hour blocks and prepare a blind review worksheet."""

import argparse
import csv
import json
import random
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
from sklearn.ensemble import IsolationForest

from netguard.benchmark_model import flag_stats
from netguard.train_log import SourceWindow, TRANSPORTS

TREE_COUNTS = (50, 200, 400)
CONTROL_COUNT = 20
REVIEW_SEED = 42


def session_overlap(database, source_digest, cutoff, expected_rows):
    """Count shared exported session keys and find the earlier records to purge."""
    params = {"cutoff": int(cutoff.timestamp()), "digest": source_digest}
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        count = conn.execute("SELECT count(*) FROM events WHERE source_sha256=?", (source_digest,)).fetchone()[0]
        if count != expected_rows:
            raise ValueError("Normalized database does not reconcile to this input export")
        stats = conn.execute("""
            WITH session_split AS (
                SELECT sum(event_epoch < :cutoff) AS earlier, sum(event_epoch >= :cutoff) AS later
                FROM events
                WHERE source_sha256 = :digest AND session_id NOT IN ('', '0')
                GROUP BY device_id, session_id, src_ip, dst_ip, protocol, src_port, dst_port
            )
            SELECT count(*), count(*) FILTER (WHERE earlier > 0), count(*) FILTER (WHERE later > 0),
                   count(*) FILTER (WHERE earlier > 0 AND later > 0),
                   coalesce(sum(later), 0), coalesce(sum(later) FILTER (WHERE earlier > 0), 0)
            FROM session_split
        """, params).fetchone()
        earlier_records = {item[0] for item in conn.execute("""
            WITH session_rows AS (
                SELECT record_number, event_epoch,
                       max(event_epoch >= :cutoff) OVER (
                           PARTITION BY device_id, session_id, src_ip, dst_ip, protocol, src_port, dst_port
                       ) AS later
                FROM events
                WHERE source_sha256 = :digest AND session_id NOT IN ('', '0')
            )
            SELECT record_number FROM session_rows WHERE event_epoch < :cutoff AND later = 1
        """, params)}
    stats = dict(zip(("total_keys", "train_keys", "holdout_keys", "shared_keys",
                      "holdout_rows_with_session_key", "holdout_rows_with_shared_key"), stats, strict=True))
    return stats, earlier_records


def purge_training(run, training_rows, cutoff, removed):
    windows = defaultdict(SourceWindow)
    seen_removed = set()
    with (run / "encoded_events.csv").open(newline="", encoding="utf-8") as stream:
        for event in csv.DictReader(stream):
            if event["window_start_utc"] >= cutoff:
                continue
            record_number = int(event["source_record"])
            if record_number in removed:
                seen_removed.add(record_number)
                continue
            protocol = next(i for i, name in enumerate(TRANSPORTS) if event[f"is_{name}"] == "1")
            destination_port = event["destination_port"]
            windows[event["window_start_utc"], event["source_id"]].add(
                event["destination_id"], int(destination_port) if destination_port else None, protocol, 0)
    training_keys = [(row["window_start_utc"], row["source_id"]) for row in training_rows]
    if removed != seen_removed or not windows.keys() <= set(training_keys):
        raise ValueError("Encoded event IDs and training windows do not reconcile to the evidence database")
    return np.array([windows[key].values() for key in training_keys if key in windows])


def evaluate(run, database, output):
    if output.exists():
        raise FileExistsError(f"Output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata = json.loads((run / "run_report.json").read_text(encoding="utf-8"))
    with (run / "scored_windows.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    cutoff = datetime.fromisoformat(metadata["holdout_starts_utc"])
    times = [datetime.fromisoformat(row["window_start_utc"]) for row in rows]
    hours = np.array([(stamp - cutoff) // timedelta(hours=1) for stamp in times])
    initial_holdout = hours >= 0
    if not initial_holdout.any() or any(
            row["split"] != ("holdout" if holdout else "train")
            for row, holdout in zip(rows, initial_holdout, strict=True)):
        raise ValueError("Window rows do not match the original chronological split")
    features = metadata["features_in_order"]
    matrix = np.array([[int(row[key]) for key in features] for row in rows])
    annotations = np.array([int(row["source_annotations"]) for row in rows])
    annotations_present = annotations > 0
    original_flags = np.array([row["flagged"] == "1" for row in rows])
    fixed_flags = {}
    rolling_flags = {}
    blocks = []
    scores = {}

    def fit(trees, training):
        return IsolationForest(n_estimators=trees, contamination=metadata["training_contamination_setting"],
                               random_state=metadata["random_state"]).fit(training)

    for trees in TREE_COUNTS:
        fixed = fit(trees, matrix[~initial_holdout])
        fixed_flags[trees] = (fixed.predict(matrix) == -1) & initial_holdout
        rolling_flags[trees] = np.zeros(len(rows), dtype=bool)
        scores[trees] = np.full(len(rows), np.nan)
    if not np.array_equal(fixed_flags[200][initial_holdout], original_flags[initial_holdout]):
        raise RuntimeError("Original model flags failed to reproduce")

    for hour in sorted(set(hours[initial_holdout])):
        train_mask, test_mask = hours < hour, hours == hour
        start = cutoff + timedelta(hours=int(hour))
        block = {"start_utc": start.isoformat(), "end_utc": (start + timedelta(hours=1)).isoformat(),
                 "train_windows": int(train_mask.sum()), "test_windows": int(test_mask.sum()),
                 "test_observations": int(matrix[test_mask, features.index("observations")].sum()),
                 "annotated_windows": int(annotations_present[test_mask].sum()), "forests": {}}
        for trees in TREE_COUNTS:
            model = fit(trees, matrix[train_mask])
            scores[trees][test_mask] = batch_scores = -model.score_samples(matrix[test_mask])
            rolling_flags[trees][test_mask] = flags = batch_scores > -model.offset_
            block["forests"][trees] = flag_stats(flags, annotations[test_mask])
        blocks.append(block)
    if not all(np.isfinite(values[initial_holdout]).all() for values in scores.values()):
        raise RuntimeError("Some holdout windows were not scored")

    overlap, removed_records = session_overlap(database, metadata["source_sha256"], cutoff,
                                               metadata["encoded_records"])
    training_rows = [row for row, holdout in zip(rows, initial_holdout, strict=True) if not holdout]
    purged = purge_training(run, training_rows, metadata["holdout_starts_utc"], removed_records)
    kept_observations = int(purged[:, features.index("observations")].sum()) if len(purged) else 0
    if len(purged) < 2 or kept_observations + len(removed_records) != metadata["splits"]["train"]["observations"]:
        raise ValueError("Session purge left insufficient training data or failed row reconciliation")
    purged_flags = {}
    for trees in TREE_COUNTS:
        model = fit(trees, purged)
        purged_flags[trees] = np.zeros(len(rows), dtype=bool)
        purged_flags[trees][initial_holdout] = model.predict(matrix[initial_holdout]) == -1

    any_flag = np.logical_or.reduce([*fixed_flags.values(), *rolling_flags.values()])
    focus = np.flatnonzero(initial_holdout & (any_flag | annotations_present)).tolist()
    controls = np.flatnonzero(initial_holdout & ~any_flag & ~annotations_present).tolist()
    rng = random.Random(REVIEW_SEED)
    selected = focus + rng.sample(controls, min(CONTROL_COUNT, len(controls)))
    rng.shuffle(selected)
    report = {
        "source_sha256": metadata["source_sha256"], "holdout_starts_utc": metadata["holdout_starts_utc"],
        "evaluated_windows": int(initial_holdout.sum()),
        "annotated_windows": int((annotations_present & initial_holdout).sum()),
        "blocks_with_annotations": sum(block["annotated_windows"] > 0 for block in blocks),
        "block_count": len(blocks), "contamination_setting": metadata["training_contamination_setting"],
        "seed": metadata["random_state"], "blocks": blocks,
        "comparison": {
            trees: {"fixed": flag_stats(fixed_flags[trees] & initial_holdout, annotations),
                    "walk_forward": flag_stats(rolling_flags[trees] & initial_holdout, annotations),
                    "changed_flags": int((fixed_flags[trees] != rolling_flags[trees]).sum())}
            for trees in TREE_COUNTS
        },
        "original_split_session_overlap": overlap,
        "session_purged_sensitivity": {
            "training_observations_removed": len(removed_records),
            "training_observations_retained": kept_observations,
            "training_windows_retained": len(purged),
            "forests": {
                trees: {**flag_stats(purged_flags[trees], annotations),
                        "changed_flags": int((purged_flags[trees] != fixed_flags[trees]).sum())}
                for trees in TREE_COUNTS
            },
        },
        "review_worksheet": {"total_windows": len(selected), "random_comparison_windows": len(selected) - len(focus),
                             "selection": "All annotated or flagged windows from the fixed and hourly refit tests, "
                                          "plus seeded random comparison windows. The session purge is assessed separately."},
        "limits": [
            "Each observed hour block is scored by models fitted to all earlier source windows of this one capture.",
            "Session overlap uses reported device/session/endpoint/protocol/port tuples and excludes missing or zero session IDs.",
            "The session purge is a sensitivity check using later session IDs to exclude matching earlier records. Both periods still come from one capture.",
            "Firewall annotation overlap is descriptive. Independent review is needed for detection metrics.",
            "The review sample enriches flagged and annotated cases and is not a representative accuracy sample.",
        ],
    }

    with TemporaryDirectory(dir=output.parent) as stage:
        folder = Path(stage) / "run"
        folder.mkdir(mode=0o700)
        with (folder / "review_windows.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("review_id", "window_start_utc", "source_id", *features, "manual_label", "review_notes"))
            for n, i in enumerate(selected, 1):
                writer.writerow((f"review_{n:03}", rows[i]["window_start_utc"], rows[i]["source_id"], *matrix[i], "", ""))
        with (folder / "walk_forward_scores.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("window_start_utc", "source_id", "block_hour", "source_annotations",
                             *(f"{value}_{trees}" for trees in TREE_COUNTS for value in (
                                 "rolling_score", "fixed_flag", "rolling_flag", "purged_flag"))))
            for i in np.flatnonzero(initial_holdout):
                writer.writerow((rows[i]["window_start_utc"], rows[i]["source_id"], hours[i], annotations[i],
                                 *(value for trees in TREE_COUNTS for value in (
                                     scores[trees][i], int(fixed_flags[trees][i]), int(rolling_flags[trees][i]),
                                     int(purged_flags[trees][i])))))
        (folder / "walk_forward_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        folder.rename(output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Output directory produced by netguard.train_log")
    parser.add_argument("database", type=Path, help="NetScope evidence database from the same export")
    parser.add_argument("--output", type=Path, required=True, help="New directory for reports and review data")
    args = parser.parse_args()
    evaluate(args.run, args.database, args.output)
    print(args.output / "walk_forward_report.json")


if __name__ == "__main__":
    main()
