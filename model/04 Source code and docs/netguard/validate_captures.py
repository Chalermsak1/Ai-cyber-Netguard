"""Score new FortiGate captures and compare alerts after independent human review."""

import argparse
import csv
import hmac
import json
import secrets
from collections import Counter, defaultdict
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np

from netguard.run_model import sha256
from netguard.train_log import FEATURES, PROTOCOL_GROUPS, TRANSPORTS, WINDOW_SECONDS, SourceWindow
from netscope.adapters import records
from netscope.model import timestamp, normalize, utc_string

CASE_KEY = ("capture_id", "window_start_utc", "source_id")
LABELS = {"confirmed_security_event", "benign", "uncertain", ""}
METHODS = ("model_alert", "baseline_alert")


def captures(manifest, training):
    with manifest.open(newline="", encoding="utf-8-sig") as stream:
        entries = list(csv.DictReader(stream))
    if not entries:
        raise ValueError("The manifest needs at least one independent capture")
    original_start = int(timestamp(training["first_event_utc"]).timestamp())
    original_end = int(timestamp(training["last_event_utc"]).timestamp()) + 1
    seen = {training["source_sha256"]}
    capture_ids = set()
    result = []
    for row in entries:
        name = row["capture_id"].strip()
        if not name or not name[0].isalnum() or not all(c.isalnum() or c in "-_" for c in name) or name in capture_ids:
            raise ValueError("Capture IDs must be unique and contain letters, digits, underscores or dashes")
        capture_ids.add(name)
        start = timestamp(row["start_utc"])
        end = timestamp(row["end_utc"])
        if end <= start or any(t.second or t.microsecond for t in (start, end)):
            raise ValueError(f"{name}: monitoring bounds must be ordered and align to whole minutes")
        start, end = int(start.timestamp()), int(end.timestamp())
        path = manifest.parent / row["path"]
        digest = sha256(path)
        if digest in seen:
            raise ValueError(f"{name}: capture duplicates the original data or another manifest entry")
        seen.add(digest)
        if start < original_end and end > original_start:
            raise ValueError(f"{name}: declared monitoring overlaps the original export")
        result.append((name, path, digest, start, end))
    result.sort(key=lambda item: item[3])
    if any(a[4] > b[3] for a, b in zip(result, result[1:])):
        raise ValueError("Monitoring periods must be disjoint so monitored days are counted once")
    return result


def volume_baseline(run, model):
    with (run / "scored_windows.csv").open(newline="", encoding="utf-8") as stream:
        train = [r for r in csv.DictReader(stream) if r["split"] == "train"]
    values = np.array([[int(row[key]) for key in FEATURES] for row in train])
    target = int((model["estimator"].predict(values) == -1).sum())
    counts = sorted((int(row["observations"]) for row in train), reverse=True)
    cutoff = counts[target] if target < len(counts) else -1
    return {"alert_when_observations_exceed": cutoff, "training_windows": len(train),
            "training_model_alerts": target, "training_baseline_alerts": sum(v > cutoff for v in counts)}


def prepare(run, model_path, manifest, output):
    if output.exists():
        raise FileExistsError(f"Evaluation directory already exists: {output}")
    training = json.loads((run / "run_report.json").read_text(encoding="utf-8"))
    inputs = captures(manifest, training)
    bundle = joblib.load(model_path)  # Trusted model from this project's training or benchmark run.
    if tuple(bundle["features_in_order"]) != FEATURES or bundle["window_seconds"] != WINDOW_SECONDS:
        raise ValueError("Model feature schema does not match the capture encoder")
    baseline = volume_baseline(run, bundle)
    key = secrets.token_bytes(32)

    @lru_cache(maxsize=65536)
    def host(ip):
        return "host_" + hmac.digest(key, ip.encode("ascii"), "sha256").hex()[:32]

    output.parent.mkdir(parents=True, exist_ok=True)
    sources = Counter()
    metadata = []
    with TemporaryDirectory(dir=output.parent) as stage:
        pending = Path(stage) / "evaluation"
        pending.mkdir(mode=0o700)
        with (pending / "review_events.csv").open("w", newline="", encoding="utf-8") as events, \
             (pending / "review_windows.csv").open("w", newline="", encoding="utf-8") as review, \
             (pending / "scores.csv").open("w", newline="", encoding="utf-8") as scores:
            evidence, worksheet, scorer = map(csv.writer, (events, review, scores))
            evidence.writerow((*CASE_KEY, "source_record", "event_time_utc", "destination_id",
                               "protocol", "source_port", "destination_port", "firewall_action"))
            worksheet.writerow((*CASE_KEY, *FEATURES, "manual_label", "review_notes"))
            scorer.writerow((*CASE_KEY, "model_score", "observations", *METHODS))
            for name, path, digest, start, end in inputs:
                windows = defaultdict(SourceWindow)
                local_sources = Counter()
                for record in records(path, "csv"):
                    if record.error:
                        raise ValueError(f"{name}: CSV decoding failed at record {record.number}: {record.error}")
                    result = normalize(record.fields)
                    if result.errors:
                        raise ValueError(f"{name}: invalid event at record {record.number}: {', '.join(result.errors)}")
                    event = result.event
                    stamp = event["event_epoch"]
                    if not start <= stamp < end:
                        raise ValueError(f"{name}: record {record.number} is outside its monitored interval")
                    window = stamp // WINDOW_SECONDS * WINDOW_SECONDS
                    source, dest = host(event["src_ip"]), host(event["dst_ip"])
                    protocol = PROTOCOL_GROUPS.get(event["protocol"], len(TRANSPORTS) - 1)
                    windows[window, source].add(dest, event["dst_port"], protocol, 0)
                    local_sources[source] += 1
                    evidence.writerow((name, utc_string(window), source, record.number, event["event_at"], dest,
                                       event["protocol"], event["src_port"], event["dst_port"],
                                       "action:" + event["event_action"]))
                if not windows:
                    raise ValueError(f"{name}: capture contains no normalized events")
                sources.update(local_sources)
                keys = sorted(windows)
                matrix = np.array([windows[k].values() for k in keys])
                model_scores = -bundle["estimator"].score_samples(matrix)
                for (window, source), values, score in zip(keys, matrix, model_scores, strict=True):
                    case = (name, utc_string(window), source)
                    worksheet.writerow((*case, *values, "", ""))
                    scorer.writerow((*case, score, values[0], int(score > bundle["score_threshold"]),
                                     int(values[0] > baseline["alert_when_observations_exceed"])))
                metadata.append({"capture_id": name, "sha256": digest, "start_utc": utc_string(start),
                                 "end_utc": utc_string(end), "observations": local_sources.total(),
                                 "source_windows": len(windows), "distinct_source_ips": len(local_sources)})
        report = {"captures": metadata, "distinct_source_ips": len(sources),
                  "largest_source_observation_fraction": max(sources.values()) / sources.total(),
                  "model_sha256": sha256(model_path), "model_threshold": bundle["score_threshold"],
                  "model_trees": bundle["n_estimators"], "baseline": baseline,
                  "original_capture_sha256": training["source_sha256"]}
        (pending / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        pending.rename(output)


def measure(evaluation, labels_path):
    metadata = json.loads((evaluation / "evaluation.json").read_text(encoding="utf-8"))
    with (evaluation / "scores.csv").open(newline="", encoding="utf-8") as stream:
        scores = {tuple(row[k] for k in CASE_KEY): row for row in csv.DictReader(stream)}
    labels = {}
    with labels_path.open(newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            key = tuple(row[k] for k in CASE_KEY)
            label = row["manual_label"].strip()
            if key not in scores or key in labels or label not in LABELS:
                raise ValueError("Review file has an unknown case, duplicate case or invalid label")
            labels[key] = label
    confirmed = {k for k, label in labels.items() if label == "confirmed_security_event"}
    benign = {k for k, label in labels.items() if label == "benign"}
    daily = defaultdict(lambda: {"monitored_seconds": 0, **dict.fromkeys(METHODS, 0)})
    for capture in metadata["captures"]:
        cursor, stop = timestamp(capture["start_utc"]), timestamp(capture["end_utc"])
        while cursor < stop:
            midnight = cursor.replace(hour=0, minute=0, second=0) + timedelta(days=1)
            end = min(midnight, stop)
            daily[cursor.date().isoformat()]["monitored_seconds"] += int((end - cursor).total_seconds())
            cursor = end
    for key, row in scores.items():
        for method in METHODS:
            daily[key[1][:10]][method] += int(row[method])
    monitored_days = sum(day["monitored_seconds"] for day in daily.values()) / 86400
    comparison = {}
    for method in METHODS:
        alerts = {key for key, row in scores.items() if row[method] == "1"}
        caught = len(alerts & confirmed)
        comparison[method] = {"total_alerts": len(alerts), "alerts_per_24_monitored_hours": len(alerts) / monitored_days,
                              "confirmed_windows_detected": caught,
                              "detection_rate_among_confirmed_windows": caught / len(confirmed) if confirmed else None,
                              "benign_windows_flagged": len(alerts & benign)}
    return {"scored_windows": len(scores), "confirmed_windows": len(confirmed), "benign_windows": len(benign),
            "uncertain_or_unlabeled_windows": len(scores) - len(confirmed) - len(benign),
            "monitored_days": monitored_days, "calendar_day_alert_counts_utc": dict(sorted(daily.items())),
            "comparison": comparison,
            "interpretation": "Detection rate applies to confirmed, reviewed source windows. Alert workload uses all scored windows and declared monitoring time."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("prepare")
    for arg in ("run", "model", "manifest", "output"):
        setup.add_argument(arg, type=Path)
    metrics = commands.add_parser("measure")
    metrics.add_argument("evaluation", type=Path)
    metrics.add_argument("labels", type=Path)
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.run, args.model, args.manifest, args.output)
        print(args.output / "review_windows.csv")
    else:
        print(json.dumps(measure(args.evaluation, args.labels), indent=2))


if __name__ == "__main__":
    main()
