"""Grow the count-based NETGUARD forest until its scores stabilize or the budget ends."""

import argparse
import csv
import json
from itertools import combinations
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from netguard.benchmark_model import benchmark_latency, flag_stats, review
from netguard.run_model import sha256
from netguard.train_log import FEATURES

CHECKPOINTS = (25, 50, 100, 200, 400, 800, 1600, 3200)
SEEDS = (0, 7, 42)
MAE_LIMIT = 0.005
P95_LIMIT = 0.015
REQUIRED_STABLE_STEPS = 2


def fit_forest(trees, seed, warm_start=False):
    return IsolationForest(n_estimators=trees, contamination=0.05, random_state=seed, warm_start=warm_start)


def development_folds(rows, matrix, train):
    """Do not let windows from the same UTC minute straddle a fold."""
    minutes = np.array([r["window_start_utc"] for r in rows])
    timeline = np.unique(minutes[train])
    if len(timeline) < 8:
        raise ValueError("Need at least eight training minutes for the chronological folds")
    for earlier, later in ((2, 4), (4, 6), (6, 8)):
        learning = train & (minutes < timeline[earlier])
        validation = train & np.isin(minutes, timeline[earlier:later])
        yield {"fit_windows": int(learning.sum()), "validation_windows": int(validation.sum()),
               "validation_minutes_utc": timeline[earlier:later].tolist()}, matrix[learning], matrix[validation]


def grow_forests(folds):
    models = {(i, seed): fit_forest(CHECKPOINTS[0], seed, warm_start=True)
              for i in range(len(folds)) for seed in SEEDS}
    history, previous, stable_steps = [], {}, 0
    for trees in CHECKPOINTS:
        current, durations = {}, []
        for (i, seed), model in models.items():
            _, train, validation = folds[i]
            model.set_params(n_estimators=trees)
            start = perf_counter()
            model.fit(train)
            durations.append(perf_counter() - start)
            scores = -model.score_samples(validation)
            if not np.isfinite(scores).all():
                raise ValueError("Nonfinite validation scores")
            current[i, seed] = scores, scores > -model.offset_
        spread = np.concatenate([np.abs(current[i, a][0] - current[i, b][0])
                                 for i in range(len(folds)) for a, b in combinations(SEEDS, 2)])
        checkpoint = {"trees": trees, "incremental_fit_seconds": sum(durations),
                      "cross_seed_mean_absolute_score_difference": float(spread.mean())}
        if previous:
            change = np.concatenate([np.abs(current[k][0] - previous[k][0]) for k in current])
            disagreements = sum(int((current[k][1] != previous[k][1]).sum()) for k in current)
            step = {"score_mae": float(change.mean()), "score_p95_absolute_change": float(np.quantile(change, .95)),
                    "alert_decisions_changed": disagreements, "decisions_compared": int(change.size)}
            stable = step["score_mae"] <= MAE_LIMIT and step["score_p95_absolute_change"] <= P95_LIMIT and not disagreements
            stable_steps = stable_steps + 1 if stable else 0
            checkpoint.update(step, stable=stable, consecutive_stable_steps=stable_steps)
        history.append(checkpoint)
        if stable_steps >= REQUIRED_STABLE_STEPS:
            return history, True
        previous = current
    return history, False


def retrain(run, stress, output):
    if output.exists():
        raise FileExistsError(f"Output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    meta = json.loads((run / "run_report.json").read_text(encoding="utf-8"))
    schema = json.loads((stress / "encoding_schema.json").read_text(encoding="utf-8"))
    if schema["source_sha256"] != meta["source_sha256"] or tuple(schema["count_feature_columns_in_model_order"]) != FEATURES:
        raise ValueError("Stress encoding does not match the training capture and feature schema")
    with (run / "scored_windows.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    matrix = np.array([[int(r[key]) for key in FEATURES] for r in rows])
    train = np.array([r["split"] == "train" for r in rows])
    expected = np.array([r["window_start_utc"] < meta["holdout_starts_utc"] for r in rows])
    if not np.array_equal(train, expected) or train.all() or not train.any():
        raise ValueError("Model window labels do not match the time split")
    annotations = np.array([int(row["source_annotations"]) for row in rows])
    original = joblib.load(stress / "isolation_forest_25.joblib")  # Trusted project artifact.
    folds = list(development_folds(rows, matrix, train))
    history, stabilized = grow_forests(folds)
    trees = history[-1]["trees"]
    final = fit_forest(trees, 42).fit(matrix[train])
    checkpoint = fit_forest(25, 42).fit(matrix[train])
    estimates = {"existing_25": -original["estimator"].score_samples(matrix),
                 "retrained": -final.score_samples(matrix)}
    if not np.array_equal(estimates["existing_25"], -checkpoint.score_samples(matrix)):
        raise ValueError("Retraining at the reference size did not reproduce the established model")
    thresholds = {"existing_25": original["score_threshold"], "retrained": float(-final.offset_)}
    holdout = {}
    for name, scores in estimates.items():
        later_scores = scores[~train]
        holdout[name] = {**flag_stats(later_scores > thresholds[name], annotations[~train]),
                         "review_budgets": review(later_scores, annotations[~train])}
    # Probe the top of the planned budget after the stop decision is frozen.
    # This probe has no influence on the selected checkpoint.
    reference = final if trees == CHECKPOINTS[-1] else fit_forest(CHECKPOINTS[-1], 42).fit(matrix[train])
    reference_scores = -reference.score_samples(matrix[~train])
    reference_flags = reference_scores > -reference.offset_
    reference_result = {"trees": reference.n_estimators, **flag_stats(reference_flags, annotations[~train]),
                        "alert_decisions_changed_vs_retrained": int((reference_flags != (
                            estimates["retrained"][~train] > thresholds["retrained"])).sum()),
                        "score_mae_vs_retrained": float(np.abs(reference_scores - estimates["retrained"][~train]).mean())}
    stress_results = {}
    with np.load(stress / "scenario_matrices.npz", allow_pickle=False) as data:
        if not np.array_equal(matrix[train], data["original_holdout_train_counts"]) or not np.array_equal(
                np.flatnonzero(~train), data["original_holdout_test_row_indices"]):
            raise ValueError("Stress matrices refer to a different encoding")
        for scenario in ("purge_at_0h", "purge_at_1h", "dominant_source_unseen", "other_sources_unseen"):
            training = data[f"{scenario}_train_counts"]
            indices = data[f"{scenario}_test_row_indices"]
            previous = fit_forest(25, 42).fit(training).predict(matrix[indices]) == -1
            expanded = fit_forest(trees, 42).fit(training).predict(matrix[indices]) == -1
            stress_results[scenario] = {"training_windows": len(training), "test_windows": len(indices),
                "existing_25": flag_stats(previous, annotations[indices]),
                "retrained": flag_stats(expanded, annotations[indices]),
                "alert_decisions_changed": int((previous != expanded).sum())}
    report = {
        "source_sha256": meta["source_sha256"], "window_features_sha256": sha256(run / "scored_windows.csv"),
        "trees_in_retrained_model": trees, "maximum_trial_trees": CHECKPOINTS[-1],
        "stop_reason": "two_consecutive_stable_increases" if stabilized else "configured_tree_budget_exhausted",
        "stability_rule": {"mean_absolute_score_change_at_most": MAE_LIMIT,
                           "p95_absolute_score_change_at_most": P95_LIMIT, "alert_decisions_changed_at_most": 0,
                           "consecutive_increases": REQUIRED_STABLE_STEPS},
        "development": {"seeds": SEEDS, "folds": [fold[0] for fold in folds], "checkpoints": history},
        "final_training": {"windows": int(train.sum()), "observations": int(matrix[train, 0].sum())},
        "holdout": {"windows": int((~train).sum()), "annotated_windows": int((annotations[~train] > 0).sum()),
                    "alert_decisions_changed": int(((estimates["existing_25"][~train] > thresholds["existing_25"]) !=
                                                       (estimates["retrained"][~train] > thresholds["retrained"])).sum()),
                    **holdout},
        "stress_results": stress_results,
        "upper_budget_holdout_probe": reference_result,
        "latency": {"existing_25": benchmark_latency(original["estimator"], matrix[~train]),
                    "retrained": benchmark_latency(final, matrix[~train])},
        "limits": ["The stopping rule measures changes to unsupervised scores and decisions on earlier windows.",
                   "The later windows come from the same already-studied capture and provide an exploratory check.",
                   "Detection accuracy and a generalizable performance ceiling require independent data and analyst labels."],
    }
    with TemporaryDirectory(dir=output.parent) as stage:
        folder = Path(stage) / "run"
        folder.mkdir(mode=0o700)
        artifact = folder / "isolation_forest_retrained.joblib"
        joblib.dump({**original, "estimator": final, "n_estimators": trees, "score_threshold": thresholds["retrained"],
                     "convergence_stop_reason": report["stop_reason"]}, artifact, compress=3)
        reloaded = joblib.load(artifact)["estimator"]
        if not np.array_equal(-reloaded.score_samples(matrix), estimates["retrained"]):
            raise ValueError("Reloaded model did not reproduce its scores")
        with (folder / "retraining_scores.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(("window_start_utc", "source_id", "split", "existing_25_score", "existing_25_alert",
                             "retrained_score", "retrained_alert"))
            for i, row in enumerate(rows):
                writer.writerow((row["window_start_utc"], row["source_id"], row["split"],
                                 *(value for name in estimates for value in (estimates[name][i],
                                     int(estimates[name][i] > thresholds[name])))))
        report["retrained_model_sha256"] = sha256(artifact)
        (folder / "retraining_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        folder.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("run", "stress", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    retrain(args.run, args.stress, args.output)
    print(args.output / "retraining_report.json")


if __name__ == "__main__":
    main()
