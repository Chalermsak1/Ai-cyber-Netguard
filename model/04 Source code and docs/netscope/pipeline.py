"""Archive sources, normalize in a single run, and publish reconciled outputs."""

import hashlib
import json
import tempfile
from collections import Counter
from contextlib import closing
from decimal import Decimal
from pathlib import Path

from .adapters import records
from .classification import Classifier
from .features import SEMANTICS, aggregate
from .model import KNOWN_FIELDS, is_annotated, normalize, utc_string
from .storage import create_database, insert_event

FORMATS = {".csv": "csv", ".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl"}
VERSION = 1
TRAFFIC_CLASSES = ("accepted", "denied", "lifecycle", "security", "unclassified")


def source_json(value):
    """Encode parsed JSON numbers exactly and keep numbers distinct from text."""
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(key) + ":" + source_json(item)
                              for key, item in sorted(value.items())) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(source_json, value)) + "]"
    if isinstance(value, Decimal):
        return str(value)
    return json.dumps(value, separators=(",", ":"))


def _archive(source, directory):
    pending = directory / "spool"
    sha = hashlib.sha256()
    size = 0
    with source.open("rb") as infile, pending.open("wb") as outfile:
        while block := infile.read(1024 * 1024):
            sha.update(block)
            size += len(block)
            outfile.write(block)
    digest = sha.hexdigest()
    archive = directory / digest
    repeated = archive.exists()
    if repeated:
        pending.unlink()
    else:
        pending.rename(archive)
        archive.chmod(0o400)
    return digest, archive, size, repeated


def _ingest(connection, archive, digest, source_format, classifier, window_seconds):
    counts = Counter({key: 0 for key in (
        "records_read", "normalized_records", "quarantined_records", "duplicate_records",
        "unreadable_segments", "warned_records", "feature_eligible_records",
        "source_annotations_seen", "source_annotations_in_features",
        "unparsed_or_unreadable_sources",
    )})
    reasons, fields_present, fields_nonempty, traffic, actions, protocols = (
        Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
    )
    zone_counts = Counter({"cross_zone": 0, "same_zone": 0, "unknown_zone": 0})
    endpoint_scopes, endpoint_asset_sources = Counter(), Counter()
    parsed_records = 0
    earliest = latest = None
    for record in records(archive, source_format):
        fields = record.fields
        source_fields = None
        event = None
        notes = []
        if record.error:
            notes = [record.error]
        if fields is not None:
            parsed_records += 1
            fields_present.update(fields.keys())
            fields_nonempty.update(key for key, value in fields.items() if value not in (None, ""))
            counts["source_annotations_seen"] += is_annotated(fields)
            source_fields = source_json(fields)
            result = normalize(fields)
            notes = result.errors + result.warnings
            if not result.errors:
                event = result.event
        if record.incomplete:
            outcome = "unreadable"
            counts["unparsed_or_unreadable_sources"] = 1
            counts["unreadable_segments"] += 1
        else:
            counts["records_read"] += 1
            outcome = "normalized" if event is not None else "quarantined"
            counts[outcome + "_records"] += 1
        if event is not None:
            fingerprint = hashlib.sha256(source_fields.encode()).hexdigest()
            original = connection.execute(
                "SELECT event_id FROM events WHERE content_sha256=? AND duplicate_of IS NULL",
                (fingerprint,),
            ).fetchone()
            if event["loguid"] is not None and original is None:
                same_uid = connection.execute(
                    "SELECT 1 FROM events WHERE device_id=? AND loguid=? AND content_sha256<>? LIMIT 1",
                    (event["device_id"], event["loguid"], fingerprint),
                ).fetchone()
                if same_uid:
                    notes.append("loguid_content_conflict")
            if fields.keys() - KNOWN_FIELDS:
                notes.append("unmapped_source_fields")
            counts["warned_records"] += bool(notes)
        reasons.update(notes)
        connection.execute(
            "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)",
            (digest, record.number, record.line_start, record.line_end, outcome,
             source_fields, json.dumps(notes)),
        )
        if event is None:
            continue

        src, dst, cross_zone = classifier.classify(event, fields)
        epoch = event["event_epoch"]
        event.update(
            event_id=f"{digest}:{record.number}", source_sha256=digest, record_number=record.number,
            content_sha256=fingerprint, duplicate_of=original["event_id"] if original else None,
            window_start_epoch=epoch // window_seconds * window_seconds,
            src_classification=json.dumps(src), dst_classification=json.dumps(dst), cross_zone=cross_zone,
        )
        insert_event(connection, event)
        if original:
            counts["duplicate_records"] += 1
            continue
        counts["feature_eligible_records"] += 1
        counts["source_annotations_in_features"] += event["has_threat_annotation"]
        traffic[event["traffic_class"]] += 1
        actions[event["event_action"]] += 1
        protocols[str(event["protocol"])] += 1
        zone_counts[{None: "unknown_zone", 0: "same_zone", 1: "cross_zone"}[cross_zone]] += 1
        for endpoint in (src, dst):
            endpoint_scopes[endpoint["address_scope"]] += 1
            endpoint_asset_sources[endpoint["asset_type_source"] or "unknown"] += 1
        # Parse instants for comparison when JSON contains fractional seconds.
        value = event["event_at"].removesuffix("Z")
        whole, _, fraction = value.partition(".")
        ordered = whole + "." + fraction.ljust(6, "0")
        if earliest is None or ordered < earliest[0]:
            earliest = (ordered, event["event_at"])
        if latest is None or ordered > latest[0]:
            latest = (ordered, event["event_at"])

    if counts["records_read"] != counts["normalized_records"] + counts["quarantined_records"]:
        raise RuntimeError("record reconciliation failed")
    if counts["normalized_records"] != counts["duplicate_records"] + counts["feature_eligible_records"]:
        raise RuntimeError("deduplication reconciliation failed")
    return {
        **counts, "reasons": reasons, "source_keys": sorted(fields_present),
        "unmapped_source_keys": sorted(fields_present.keys() - KNOWN_FIELDS),
        "parsed_field_records": parsed_records,
        "missing_key_counts": {
            key: parsed_records - total for key, total in sorted(fields_present.items())
        },
        "empty_or_null_key_counts": {
            key: total - fields_nonempty[key] for key, total in sorted(fields_present.items())
            if total != fields_nonempty[key]
        },
        "unparsed_record_count": counts["records_read"] - parsed_records,
        "traffic_classes": {category: traffic[category] for category in TRAFFIC_CLASSES},
        "actions": actions, "protocols": protocols, "zone_counts": zone_counts,
        "endpoint_scopes": endpoint_scopes, "endpoint_asset_type_sources": endpoint_asset_sources,
        "event_time_start": earliest[1] if earliest else None,
        "event_time_end": latest[1] if latest else None,
    }


def run_pipeline(inputs, output, *, window_seconds=300, history_windows=12,
                 min_history_windows=3, classification=None):
    if not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400")
    if not 1 <= min_history_windows <= history_windows:
        raise ValueError("require 1 <= min_history_windows <= history_windows")
    classifier = Classifier(classification)
    inputs = [Path(item) for item in inputs]
    if not inputs:
        raise ValueError("at least one input is required")
    for source in inputs:
        if source.suffix.lower() not in FORMATS or not source.is_file():
            raise ValueError(f"expected an existing .csv, .json, .jsonl or .ndjson file: {source}")
    output = Path(output).absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "schema_version": VERSION,
        "window_seconds": window_seconds,
        "history_windows": history_windows,
        "min_history_windows": min_history_windows,
        "classification": classification if classification is not None else {},
        "feature_semantics": SEMANTICS,
        "sources": [],
    }
    with tempfile.TemporaryDirectory(prefix=".netscope-", dir=output.parent) as temp:
        stage = Path(temp) / "run"
        stage.mkdir(mode=0o700)
        raw = stage / "raw"
        raw.mkdir(mode=0o700)
        with closing(create_database(stage / "events.sqlite3")) as connection, connection:
            for source in inputs:
                source_format = FORMATS[source.suffix.lower()]
                digest, archive, size, repeated = _archive(source, raw)
                summary = {
                    "original_name": source.name, "sha256": digest, "format": source_format,
                    "byte_count": size, "archive_path": f"raw/{digest}", "duplicate_input": repeated,
                }
                if not repeated:
                    connection.execute("INSERT INTO sources VALUES (?, ?, ?, ?, ?)",
                                       (digest, source.name, source_format, size, summary["archive_path"]))
                    summary.update(_ingest(connection, archive, digest, source_format,
                                           classifier, window_seconds))
                report["sources"].append(summary)
            with (stage / "node_features.jsonl").open("w", encoding="utf-8") as nodes, (
                stage / "edge_features.jsonl"
            ).open("w", encoding="utf-8") as edges:
                report["features"] = aggregate(
                    connection, nodes, edges, window_seconds=window_seconds,
                    history_windows=history_windows, min_history_windows=min_history_windows,
                )
            report["features"]["unique_source_ips"] = connection.execute(
                "SELECT COUNT(DISTINCT src_ip) FROM feature_evidence"
            ).fetchone()[0]
            report["features"]["unique_destination_ips"] = connection.execute(
                "SELECT COUNT(DISTINCT dst_ip) FROM feature_evidence"
            ).fetchone()[0]
        report["status"] = ("partial" if any(s.get("unreadable_segments") for s in report["sources"])
                            else "complete")
        (stage / "quality_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                                   encoding="utf-8")
        stage.rename(output)
    return report
