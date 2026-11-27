"""Audit the actual encoding and stress-test NETGUARD on the designated capture."""

import argparse
import csv
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import ZIP_DEFLATED, ZipFile

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from netguard.benchmark_model import benchmark_latency, flag_stats, review
from netguard.run_model import sha256
from netguard.train_log import FEATURES, PROTOCOL_GROUPS, TRANSPORTS, WINDOW_SECONDS
from netguard.validate_captures import volume_baseline
from netguard.walk_forward import purge_training, session_overlap
from netscope.model import utc_string

TREE_COUNTS = (25, 50, 100)
SEEDS = (0, 7, 42)
ALERT_FRACTIONS = (0.01, 0.05, 0.10)
CONTROL_REPETITIONS = 10
SHAPE_FEATURES = (
    "log_observations", "destination_fraction", "destination_port_fraction",
    "icmp_fanout_fraction", "max_ports_per_destination_fraction",
    *(f"{protocol}_fraction" for protocol in TRANSPORTS),
)
MAIN_KEYS = ("window_start_utc", "source_id", "split")


def behavior_mix(counts):
    """Use per-window ratios so volume remains one feature instead of dominating several."""
    mix = counts / counts[:, :1]
    mix[:, 0] = np.log1p(counts[:, 0])
    return mix


def verify_encoding(database, digest, path, window_rows):
    """Reconcile each encoded record with source evidence and recompute the features."""
    mapping, reverse = {}, {}
    grouped = defaultdict(list)
    audit = Counter()
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as conn, \
         path.open(newline="", encoding="utf-8") as stream:
        raw = conn.execute("""
            SELECT record_number, event_epoch, event_at, src_ip, dst_ip, src_port, dst_port,
                   protocol, has_threat_annotation
            FROM events WHERE source_sha256=? ORDER BY record_number
        """, (digest,))
        for record, encoded in zip(raw, csv.DictReader(stream), strict=True):
            n, epoch, at, src, dst, sport, dport, protocol, annotation = record
            src_id, dst_id = encoded["source_id"], encoded["destination_id"]
            for ip, token in ((src, src_id), (dst, dst_id)):
                if (not token.startswith("host_") or len(token) != 37
                        or any(c not in "0123456789abcdef" for c in token[5:])
                        or mapping.setdefault(ip, token) != token or reverse.setdefault(token, ip) != ip):
                    raise ValueError(f"Host encoding mismatch at source record {n}")
            window = utc_string(epoch // WINDOW_SECONDS * WINDOW_SECONDS)
            index = PROTOCOL_GROUPS.get(protocol, len(TRANSPORTS) - 1)
            bits = tuple(str(int(i == index)) for i in range(len(TRANSPORTS)))
            checks = {"source_record": str(n), "event_time_utc": at, "window_start_utc": window,
                      "source_port": "" if sport is None else str(sport),
                      "destination_port": "" if dport is None else str(dport),
                      "source_annotation": str(annotation)}
            checks.update({f"is_{k}": v for k, v in zip(TRANSPORTS, bits, strict=True)})
            if any(encoded[k] != v for k, v in checks.items()):
                raise ValueError(f"Encoded values differ from source evidence at record {n}")
            grouped[window, src_id].append((dst_id, dport, index, annotation))
            audit["records"] += 1
            audit["icmp_records_with_blank_ports"] += index == PROTOCOL_GROUPS[1] and sport is None and dport is None
    if len(grouped) != len(window_rows):
        raise ValueError("Encoded source windows do not match training export")
    for row in window_rows:
        events = grouped.pop((row["window_start_utc"], row["source_id"]))
        ports_by_host = defaultdict(set)
        for dst, port, _, _ in events:
            if port is not None:
                ports_by_host[dst].add(port)
        protocols = Counter(event[2] for event in events)
        actual = (len(events), len({e[0] for e in events}), len({e[1] for e in events if e[1] is not None}),
                  len({e[0] for e in events if e[2] == PROTOCOL_GROUPS[1]}),
                  max(map(len, ports_by_host.values()), default=0), *(protocols[i] for i in range(len(TRANSPORTS))))
        if actual != tuple(int(row[k]) for k in FEATURES) or sum(e[3] for e in events) != int(row["source_annotations"]):
            raise ValueError("Recomputed features differ from the exported model matrix")
    return {**audit, "distinct_encoded_hosts": len(mapping), "verified_feature_windows": len(window_rows)}


@dataclass
class Scenario:
    name: str
    train: np.ndarray
    test: np.ndarray
    details: dict


def sensitivity_scenarios(run, database, metadata, rows, matrix, initial_train):
    cutoff = datetime.fromisoformat(metadata["holdout_starts_utc"])
    for hours in (0, 1, 2, 3):
        point = cutoff + timedelta(hours=hours)
        boundary = utc_string(int(point.timestamp()))
        train = np.array([r["window_start_utc"] < boundary for r in rows])
        overlap, removed = session_overlap(database, metadata["source_sha256"], point, metadata["encoded_records"])
        earlier = [r for r, keep in zip(rows, train, strict=True) if keep]
        purged = purge_training(run, earlier, boundary, removed)
        if int(purged[:, 0].sum()) + len(removed) != int(matrix[train, 0].sum()):
            raise ValueError("Purged training records did not reconcile")
        if hours == 0:
            yield Scenario("original_holdout", matrix[train], ~train, {"cutoff_utc": boundary})
        yield Scenario(f"purge_at_{hours}h", purged, ~train, {
            "cutoff_utc": boundary, "removed_training_records": len(removed), "session_overlap_before_purge": overlap,
        })

    totals = Counter()
    for row in rows:
        totals[row["source_id"]] += int(row["observations"])
    dominant = np.array([r["source_id"] == totals.most_common(1)[0][0] for r in rows])
    yield Scenario("dominant_source_unseen", matrix[initial_train & ~dominant], ~initial_train & dominant, {})
    yield Scenario("other_sources_unseen", matrix[initial_train & dominant], ~initial_train & ~dominant, {})


def compare(scenario, matrix, annotations, decision_rows):
    train, test = scenario.train, matrix[scenario.test]
    proxy = annotations[scenario.test]
    if len(train) < 2 or not len(test):
        raise ValueError(f"{scenario.name}: needs two training windows and a test window")
    supported = test[:, 0] >= np.min(train[:, 0])
    result = {**scenario.details, "training_windows": len(train), "training_observations": int(train[:, 0].sum()),
              "test_windows": len(test), "test_observations": int(test[:, 0].sum()),
              "test_annotated_windows": int((proxy > 0).sum()), "training_minimum_observations": int(np.min(train[:, 0])),
              "below_training_minimum": int((~supported).sum()),
              "annotated_windows_below_training_minimum": int((~supported & (proxy > 0)).sum()), "trials": []}
    for encoder, transform in (("counts", np.asarray), ("behavior_mix", behavior_mix)):
        train_x, test_x = transform(train), transform(test)
        for trees in TREE_COUNTS:
            for seed in SEEDS:
                estimator = IsolationForest(n_estimators=trees, contamination=0.05, random_state=seed).fit(train_x)
                train_scores = -estimator.score_samples(train_x)
                scores = -estimator.score_samples(test_x)
                if not np.isfinite(scores).all():
                    raise ValueError("Nonfinite Isolation Forest scores")
                trial = {"encoding": encoder, "trees": trees, "seed": seed,
                         "fixed_review_budgets": review(scores, proxy), "thresholds": {}}
                for fraction in ALERT_FRACTIONS:
                    threshold = -estimator.offset_ if fraction == 0.05 else float(np.quantile(train_scores, 1 - fraction))
                    flags = scores > threshold
                    trial["thresholds"][str(fraction)] = {"threshold": float(threshold),
                        "all_windows": flag_stats(flags, proxy), "supported_windows_only": flag_stats(flags & supported, proxy)}
                    if seed == 42 and fraction == 0.05 and trees in (25, 50):
                        decision_rows[encoder, trees] = (scores, flags, supported)
                result["trials"].append(trial)
    return result


def removal_control(run, database, metadata, rows, matrix, training, annotations):
    cutoff = metadata["holdout_starts_utc"]
    _, shared_records = session_overlap(database, metadata["source_sha256"], datetime.fromisoformat(cutoff),
                                        metadata["encoded_records"])
    training_rows = [row for row, keep in zip(rows, training, strict=True) if keep]
    with (run / "encoded_events.csv").open(newline="", encoding="utf-8") as stream:
        available = [int(r["source_record"]) for r in csv.DictReader(stream) if r["window_start_utc"] < cutoff]
    results = []
    matrices = {}
    for seed in range(CONTROL_REPETITIONS):
        rng = np.random.default_rng(seed)
        removed = set(rng.choice(available, size=len(shared_records), replace=False))
        retained = purge_training(run, training_rows, cutoff, removed)
        if int(retained[:, 0].sum()) + len(removed) != len(available):
            raise ValueError("Matched removal control did not reconcile")
        model = IsolationForest(n_estimators=50, contamination=0.05, random_state=42).fit(retained)
        flags = model.predict(matrix[~training]) == -1
        results.append({"removal_seed": seed, "training_windows": len(retained),
                        **flag_stats(flags, annotations[~training])})
        matrices[f"random_removal_{seed}_train_counts"] = retained
    return {"records_removed_per_trial": len(shared_records), "trials": results}, matrices


def assess_replay(estimator, matrix, reference):
    expected = -estimator.score_samples(matrix)
    chunked = np.concatenate([-estimator.score_samples(chunk) for chunk in np.array_split(matrix, 7)])
    order = np.random.default_rng(42).permutation(len(matrix))
    permuted = -estimator.score_samples(matrix[order])
    if not np.array_equal(expected, chunked) or not np.array_equal(expected[order], permuted):
        raise ValueError("Scores changed with batch size or row order")
    return {"holdout_flag_disagreements": int(((expected > -estimator.offset_) != reference).sum()),
            "batch_and_order_invariance": True}


def run_stress(source, run, database, output):
    if output.exists():
        raise FileExistsError(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata = json.loads((run / "run_report.json").read_text(encoding="utf-8"))
    if sha256(source) != metadata["source_sha256"]:
        raise ValueError("The source does not match the training capture")
    with (run / "scored_windows.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    encoding = run / "encoded_events.csv"
    start = perf_counter()
    verification = verify_encoding(database, metadata["source_sha256"], encoding, rows)
    verification["elapsed_seconds"] = perf_counter() - start
    if verification["records"] != metadata["encoded_records"]:
        raise ValueError("Verified record count differs from training metadata")
    matrix = np.array([[int(r[k]) for k in FEATURES] for r in rows], dtype=np.int64)
    mix = behavior_mix(matrix)
    annotations = np.array([int(r["source_annotations"]) for r in rows])
    training = np.array([r["split"] == "train" for r in rows])
    original_bundle = joblib.load(run / "isolation_forest.joblib")  # Trusted project estimator.
    saved = joblib.load(run / "isolation_forest_fast.joblib")
    original_scores = -original_bundle["estimator"].score_samples(matrix)
    saved_scores = -saved["estimator"].score_samples(matrix)
    known_flags = np.array([r["flagged"] == "1" for r in rows])
    if (not np.allclose(original_scores, [float(r["anomaly_score"]) for r in rows], rtol=0, atol=1e-12)
            or not np.array_equal(saved_scores[~training] > saved["score_threshold"], known_flags[~training])):
        raise ValueError("Original or fast model failed score replay")
    baseline = volume_baseline(run, saved)
    lighter = IsolationForest(n_estimators=25, contamination=0.05, random_state=42).fit(matrix[training])
    reference = known_flags[~training]
    replay = {"fast_50": assess_replay(saved["estimator"], matrix[~training], reference),
              "challenger_25": assess_replay(lighter, matrix[~training], reference)}
    fits = (("original_200", original_bundle["estimator"]), ("fast_50", saved["estimator"]),
            ("challenger_25", lighter))
    report = {"source_sha256": metadata["source_sha256"], "encoding_verification": verification,
              "saved_50_tree_holdout": flag_stats(reference, annotations[~training]),
              "volume_baseline": {**baseline, **flag_stats(
                  matrix[~training, 0] > baseline["alert_when_observations_exceed"], annotations[~training])},
              "timing": {name: benchmark_latency(estimator, matrix[~training]) for name, estimator in fits},
              "replay": replay,
              "scenarios": {}, "limits": [
                  "One source export. Chronological and source-isolated stress sets measure sensitivity within this capture.",
                  "Source annotations are weak evidence and were excluded from inputs, fitting and threshold setting.",
                  "The support check abstains when a window contains fewer observations than every fitted training window. An abstention needs review or more data.",
                  "Contamination settings derive cutoffs from training windows. Holdout alert counts may differ substantially.",
                  "No independently confirmed labels or monitoring exposure. Detection accuracy and alerts per 24 monitored hours are unavailable.",
              ]}
    schema = {"source_sha256": metadata["source_sha256"], "event_rows": verification["records"],
              "window_rows": len(rows), "group_by": ["source_id", "UTC minute"], "window_seconds": WINDOW_SECONDS,
              "event_encoding": {"host_ids": "HMAC-SHA256 tokens consistent within the original encoding run",
                                 "ports": "Blank if missing or inapplicable; 0 remains a valid encoded integer",
                                 "protocol": dict(zip(TRANSPORTS, ([6], [17], [1, 58], ["remaining protocol values"]), strict=True)),
                                 "source_annotation": "Audit reference only; excluded from all feature matrices"},
              "count_feature_columns_in_model_order": FEATURES, "challenger_feature_columns_in_model_order": SHAPE_FEATURES,
              "challenger_transform": "log1p(observations), then divide each other count by observations",
              "scenario_matrices": "Each named _train_counts array is exact to that scenario. "
                                   "Each _test_row_indices array selects zero-indexed data rows in model_features.csv. "
                                   "Apply the challenger transform to train counts when using the behavior mix encoding.",
              "metadata_columns": MAIN_KEYS, "input_order": "Original scored_windows.csv row order"}
    report["matched_random_record_removal"], scenario_matrices = removal_control(
        run, database, metadata, rows, matrix, training, annotations)
    with TemporaryDirectory(dir=output.parent) as stage:
        folder = Path(stage) / "result"
        folder.mkdir(mode=0o700)
        with (folder / "stress_scores.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("scenario", *MAIN_KEYS[:2], "encoding", "trees", "score", "flagged", "below_training_minimum"))
            for scenario in sensitivity_scenarios(run, database, metadata, rows, matrix, training):
                scenario_matrices[f"{scenario.name}_train_counts"] = scenario.train
                scenario_matrices[f"{scenario.name}_test_row_indices"] = np.flatnonzero(scenario.test)
                decisions = {}
                report["scenarios"][scenario.name] = compare(scenario, matrix, annotations, decisions)
                for (encoder, trees), (scores, flags, supported) in decisions.items():
                    for i, score, flag, support in zip(np.flatnonzero(scenario.test), scores, flags, supported, strict=True):
                        writer.writerow((scenario.name, rows[i]["window_start_utc"], rows[i]["source_id"], encoder, trees,
                                         score, int(flag), int(not support)))
                report["scenarios"][scenario.name]["count_model_25_vs_50_flag_disagreements"] = int(
                    (decisions["counts", 25][1] != decisions["counts", 50][1]).sum())
                if scenario.name == "original_holdout" and not np.allclose(
                        decisions["counts", 50][0], saved_scores[~training], atol=1e-12, rtol=0):
                    raise ValueError("Benchmark forest did not reproduce the saved 50-tree scores")
        with (folder / "model_features.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow((*MAIN_KEYS, *FEATURES, *SHAPE_FEATURES))
            writer.writerows([*(r[k] for k in MAIN_KEYS), *x, *m] for r, x, m in zip(rows, matrix, mix, strict=True))
        (folder / "encoding_schema.json").write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        (folder / "stress_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        np.savez_compressed(folder / "scenario_matrices.npz", **scenario_matrices)
        if replay["challenger_25"]["holdout_flag_disagreements"] == 0 and all(
                scenario["count_model_25_vs_50_flag_disagreements"] == 0 for scenario in report["scenarios"].values()):
            joblib.dump({**saved, "estimator": lighter, "n_estimators": lighter.n_estimators,
                         "score_threshold": float(-lighter.offset_)}, folder / "isolation_forest_25.joblib", compress=3)
        with ZipFile(folder / "NETGUARD-encoding.zip", "w", compression=ZIP_DEFLATED) as archive:
            archive.write(encoding, "encoded_events.csv")
            for name in ("model_features.csv", "encoding_schema.json", "scenario_matrices.npz"):
                archive.write(folder / name, name)
        folder.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "run", "database", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    run_stress(args.source, args.run, args.database, args.output)
    print(args.output / "stress_report.json")


if __name__ == "__main__":
    main()
