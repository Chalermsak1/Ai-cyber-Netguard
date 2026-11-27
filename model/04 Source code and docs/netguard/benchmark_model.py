"""Replay a local NETGUARD run and compare scores on its chronological holdout."""

import argparse
import csv
import json
from pathlib import Path
from time import perf_counter_ns

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

REVIEW_BUDGETS = (5, 10, 20)
TREE_COUNTS = (50, 100, 200, 400)
SEEDS = (*range(8), 42)
BASELINES = ("observations", "unique_destinations", "icmp_unique_destinations",
             "max_ports_per_destination")


def benchmark_latency(model, matrix, repetitions=30):
    timings = {}
    for label, batch in (("single_window", matrix[:1]), ("holdout_batch", matrix)):
        model.score_samples(batch)
        durations = []
        for _ in range(repetitions):
            start = perf_counter_ns()
            model.score_samples(batch)
            durations.append((perf_counter_ns() - start) / 1_000_000)
        timings[label] = {"windows": len(batch), "median_ms": float(np.median(durations)),
                          "p95_ms": float(np.percentile(durations, 95))}
    return timings


def review(scores, annotation_counts):
    """Report what a fixed review budget covers, including score ties."""
    annotated = annotation_counts > 0
    order = np.argsort(-scores, kind="stable")
    results = {}
    for budget in REVIEW_BUDGETS:
        k = min(budget, len(order))
        top = order[:k]
        cutoff = scores[top[-1]]
        above = scores > cutoff
        tied = scores == cutoff
        available = k - int(above.sum())
        annotated_above = int((above & annotated).sum())
        annotated_tied = int((tied & annotated).sum())
        unannotated_tied = int(tied.sum()) - annotated_tied
        results[str(budget)] = {
            "reviewed_windows": k,
            "annotated_windows": int(annotated[top].sum()),
            "source_annotated_records": int(annotation_counts[top].sum()),
            "annotation_range_with_threshold_ties": [
                annotated_above + max(0, available - unannotated_tied),
                annotated_above + min(available, annotated_tied),
            ],
        }
    return results


def flag_stats(flags, annotation_counts):
    return {
        "flagged_windows": int(flags.sum()),
        "annotated_windows_flagged": int((flags & (annotation_counts > 0)).sum()),
        "source_annotated_records_flagged": int(annotation_counts[flags].sum()),
    }


def benchmark(run, fast_candidate_path=None):
    # Load only a trusted local model produced by the training command.
    saved = joblib.load(run / "isolation_forest.joblib")
    metadata = json.loads((run / "run_report.json").read_text(encoding="utf-8"))
    model = saved["estimator"]
    features = list(saved["features_in_order"])
    with (run / "scored_windows.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    train = np.array([row["split"] == "train" for row in rows])
    holdout = ~train
    cutoff = metadata["holdout_starts_utc"]
    if not train.any() or not holdout.any() or any(
            row["split"] != ("train" if row["window_start_utc"] < cutoff else "holdout") for row in rows):
        raise ValueError("Training and holdout must have disjoint timestamps")
    matrix = np.array([[int(row[name]) for name in features] for row in rows], dtype=np.int64)
    test = matrix[holdout]
    test_rows = [row for row, training in zip(rows, train, strict=True) if not training]
    annotations = np.array([int(row["source_annotations"]) for row in test_rows])
    replay = -model.score_samples(matrix)
    flags = replay > saved["score_threshold"]
    if (not np.isfinite(replay).all()
            or not np.allclose(replay, [float(row["anomaly_score"]) for row in rows], atol=1e-12, rtol=0)
            or not np.array_equal(flags, [row["flagged"] == "1" for row in rows])):
        raise ValueError("Saved model failed to reproduce the exported scores and flags")

    saved_flags = flags[holdout]
    report = {
        "source_sha256": metadata["source_sha256"],
        "model_replay_windows": len(rows), "train_windows": int(train.sum()),
        "holdout_windows": len(test), "holdout_annotated_windows": int((annotations > 0).sum()),
        "holdout_annotated_records": int(annotations.sum()), "holdout_starts_utc": cutoff,
        "saved_model": {
            "threshold": saved["score_threshold"], **flag_stats(saved_flags, annotations),
            "review_budgets": review(replay[holdout], annotations),
            "timing": benchmark_latency(model, test),
            "annotated_holdout_windows": [
                {"window_start_utc": row["window_start_utc"], "annotation_count": int(count),
                 "score": float(score), "flagged": bool(flag)}
                for row, count, score, flag in zip(test_rows, annotations, replay[holdout], saved_flags, strict=True)
                if count
            ],
        },
        "baselines": {name: review(test[:, features.index(name)].astype(float), annotations)
                      for name in BASELINES},
        "isolation_forest_candidates": {},
        "limits": [
            "All comparisons reuse one capture and the same chronological holdout. Candidate comparisons are exploratory.",
            "Source annotations provide an overlap check. True attacks and benign windows require independent labels.",
            "Top-k results represent a retrospective review budget. Scores tied at the boundary can change the count.",
            "Runtime measures scoring of precomputed features, excluding parsing, file I/O, and startup.",
        ],
    }

    fast_candidate = None
    fastest_batch_ms = report["saved_model"]["timing"]["holdout_batch"]["median_ms"]
    for trees in TREE_COUNTS:
        results = []
        for seed in SEEDS:
            challenger = IsolationForest(n_estimators=trees, contamination=model.contamination, random_state=seed)
            start = perf_counter_ns()
            challenger.fit(matrix[train])
            fit_ms = (perf_counter_ns() - start) / 1_000_000
            scores = -challenger.score_samples(test)
            candidate_flags = scores > -challenger.offset_
            trial = {"seed": seed, "fit_ms": fit_ms, **flag_stats(candidate_flags, annotations),
                     "review_budgets": review(scores, annotations),
                     "matches_saved_flags": bool(np.array_equal(candidate_flags, saved_flags))}
            if seed == model.random_state:
                trial["timing"] = benchmark_latency(challenger, test)
                batch_ms = trial["timing"]["holdout_batch"]["median_ms"]
                if trees < model.n_estimators and trial["matches_saved_flags"] and batch_ms < fastest_batch_ms:
                    fast_candidate = (challenger, trial)
                    fastest_batch_ms = batch_ms
            results.append(trial)
        report["isolation_forest_candidates"][str(trees)] = results
    if fast_candidate_path is not None and fast_candidate is not None:
        challenger, trial = fast_candidate
        with fast_candidate_path.open("xb") as stream:
            joblib.dump({**saved, "estimator": challenger, "n_estimators": challenger.n_estimators,
                         "score_threshold": float(-challenger.offset_),
                         "is_exploratory_challenger": True}, stream, compress=3)
        report["exported_fast_candidate"] = {"file": fast_candidate_path.name,
                                              "n_estimators": challenger.n_estimators, **trial}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="Output directory produced by netguard.train_log")
    parser.add_argument("--output", type=Path, required=True, help="New JSON report file")
    parser.add_argument("--fast-candidate", type=Path,
                        help="Export the fastest smaller forest matching the saved holdout flags")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new report path")
    if args.fast_candidate and (args.fast_candidate.exists() or args.fast_candidate.resolve() == args.output.resolve()):
        parser.error("Choose a new candidate path distinct from the report")
    result = benchmark(args.run, args.fast_candidate)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(args.output)


if __name__ == "__main__":
    main()
