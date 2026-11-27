"""Decode the audited CSV dialect and JSON records with the same source keys."""

import csv
import json
import re
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Iterator

KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
CSV_SIGNATURE = {"data_timestamp", "src_ip", "dst_ip"}
JSON_LIMIT_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class SourceRecord:
    number: int
    fields: dict | None
    line_start: int | None = None
    line_end: int | None = None
    error: str | None = None
    incomplete: bool = False


def _parse_cells(cells: list[str], header: list[str]) -> dict:
    if len(cells) != len(header):
        raise ValueError("csv_width_mismatch")
    fields = {}
    for cell, expected_key in zip(cells, header):
        if not cell:
            continue
        key, separator, value = cell.partition("=")
        if not separator or not KEY.fullmatch(key):
            raise ValueError("invalid_csv_key_value")
        if key in fields:
            raise ValueError("duplicate_source_key")
        if expected_key and expected_key != key:
            raise ValueError("csv_header_key_mismatch")
        if value.startswith('"'):
            if len(value) < 2 or not value.endswith('"'):
                raise ValueError("invalid_scalar_quotes")
            value = value[1:-1]
        if '"' in value:
            raise ValueError("unsupported_embedded_scalar_quotes")
        fields[key] = value
    if not fields:
        raise ValueError("empty_record")
    return fields


def _csv_records(path: Path) -> Iterator[SourceRecord]:
    # Decode physical lines individually so an encoding failure does not eat a
    # buffered prefix of previously readable records.
    with path.open("rb") as source:
        def lines():
            for line, data in enumerate(source, 1):
                yield data.decode("utf-8-sig" if line == 1 else "utf-8")

        reader = csv.reader(lines(), strict=True)
        try:
            header = next(reader, [])
        except (UnicodeError, csv.Error):
            yield SourceRecord(1, None, 1, None, "unreadable_csv_header", True)
            return
        if not CSV_SIGNATURE.issubset(header):
            yield SourceRecord(1, None, 1, None, "unsupported_csv_header", True)
            return
        number = 0
        while True:
            start = reader.line_num + 1
            try:
                cells = next(reader)
            except StopIteration:
                break
            except (UnicodeError, csv.Error):
                yield SourceRecord(number + 1, None, start, None, "unreadable_csv_tail", True)
                break
            number += 1
            try:
                fields = _parse_cells(cells, header)
            except ValueError as exc:
                yield SourceRecord(number, None, start, reader.line_num, str(exc))
            else:
                yield SourceRecord(number, fields, start, reader.line_num)


class JSONObject(list):
    """Keeps keys in order until per-record duplicate keys can be checked."""


def _json_value(value):
    if isinstance(value, JSONObject):
        result = {}
        for key, item in value:
            if key in result:
                raise ValueError("duplicate_source_key")
            result[key] = _json_value(item)
        return result
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    return value


def _reject_constant(_value):
    raise ValueError("invalid_json_constant")


def _load_json(source):
    return json.loads(source, object_pairs_hook=JSONObject, parse_constant=_reject_constant,
                      parse_float=Decimal)


def _json_record(value, number, line=None):
    if not isinstance(value, JSONObject) or not value:
        return SourceRecord(number, None, line, line, "expected_nonempty_json_object")
    try:
        fields = _json_value(value)
    except RecursionError:
        return SourceRecord(number, None, line, line, "nested_json_limit")
    except ValueError as exc:
        return SourceRecord(number, None, line, line, str(exc))
    return SourceRecord(number, fields, line, line)


def _json_lines(path: Path) -> Iterator[SourceRecord]:
    with path.open("rb") as source:
        number = 0
        for line, raw in enumerate(source, 1):
            if line == 1:
                raw = raw.removeprefix(b"\xef\xbb\xbf")
            if not raw.strip():
                continue
            number += 1
            try:
                value = _load_json(raw.decode("utf-8"))
                yield _json_record(value, number, line)
            except (UnicodeError, ValueError, RecursionError, ArithmeticError):
                yield SourceRecord(number, None, line, line, "invalid_json_record")


def _json_document(path: Path) -> Iterator[SourceRecord]:
    if path.stat().st_size > JSON_LIMIT_BYTES:
        yield SourceRecord(1, None, error="json_document_size_limit_use_jsonl", incomplete=True)
        return
    try:
        document = _load_json(path.read_text(encoding="utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError, ArithmeticError):
        yield SourceRecord(1, None, error="unreadable_json_document", incomplete=True)
        return
    if isinstance(document, JSONObject):
        yield _json_record(document, 1)
    elif isinstance(document, list):
        for number, item in enumerate(document, 1):
            yield _json_record(item, number)
    else:
        yield SourceRecord(1, None, error="expected_json_object_or_array")


def records(path: Path, source_format: str) -> Iterator[SourceRecord]:
    adapters = {"csv": _csv_records, "json": _json_document, "jsonl": _json_lines}
    yield from adapters[source_format](path)
