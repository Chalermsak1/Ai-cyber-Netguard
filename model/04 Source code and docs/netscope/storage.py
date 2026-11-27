"""SQLite schema for local batch output and feature evidence joins."""

import sqlite3

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE sources (
    sha256 TEXT PRIMARY KEY, original_name TEXT NOT NULL, format TEXT NOT NULL,
    byte_count INTEGER NOT NULL, archive_path TEXT NOT NULL
) STRICT;
CREATE TABLE evidence (
    source_sha256 TEXT NOT NULL REFERENCES sources,
    record_number INTEGER NOT NULL, line_start INTEGER, line_end INTEGER,
    outcome TEXT NOT NULL CHECK(outcome IN ('normalized', 'quarantined', 'unreadable')),
    source_fields TEXT, reasons TEXT NOT NULL,
    PRIMARY KEY (source_sha256, record_number)
) STRICT;
CREATE TABLE events (
    event_id TEXT PRIMARY KEY,
    source_sha256 TEXT NOT NULL, record_number INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL, duplicate_of TEXT REFERENCES events,
    event_epoch INTEGER NOT NULL, event_at TEXT NOT NULL, itime_epoch INTEGER, export_itime_at TEXT,
    window_start_epoch INTEGER NOT NULL,
    src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, host_ip TEXT, src_nat_ip TEXT, dst_nat_ip TEXT,
    src_port INTEGER, dst_port INTEGER, src_natport INTEGER, dst_natport INTEGER,
    protocol INTEGER NOT NULL, device_id TEXT NOT NULL, loguid TEXT, session_id TEXT, service TEXT,
    event_type TEXT NOT NULL, event_subtype TEXT NOT NULL, event_action TEXT NOT NULL,
    traffic_class TEXT NOT NULL CHECK(traffic_class IN
        ('accepted', 'denied', 'lifecycle', 'security', 'unclassified')),
    has_threat_annotation INTEGER NOT NULL CHECK(has_threat_annotation IN (0, 1)),
    net_sentbytes INTEGER, net_recvbytes INTEGER, net_sentpkts INTEGER,
    net_rcvdpkts INTEGER, net_sessionduration INTEGER,
    src_classification TEXT NOT NULL, dst_classification TEXT NOT NULL, cross_zone INTEGER,
    UNIQUE (source_sha256, record_number),
    FOREIGN KEY (source_sha256, record_number) REFERENCES evidence
) STRICT;
CREATE INDEX unique_content_lookup ON events (content_sha256) WHERE duplicate_of IS NULL;
CREATE INDEX loguid_lookup ON events (device_id, loguid) WHERE loguid IS NOT NULL;
CREATE INDEX feature_window_lookup ON events (window_start_epoch, traffic_class, src_ip, dst_ip)
    WHERE duplicate_of IS NULL;
CREATE VIEW feature_evidence AS SELECT * FROM events WHERE duplicate_of IS NULL;
CREATE VIEW accepted_traffic AS SELECT * FROM feature_evidence WHERE traffic_class = 'accepted';
CREATE VIEW denied_traffic AS SELECT * FROM feature_evidence WHERE traffic_class = 'denied';
CREATE VIEW source_findings AS
    SELECT e.*, r.source_fields FROM feature_evidence AS e JOIN evidence AS r
      USING (source_sha256, record_number)
    WHERE e.has_threat_annotation = 1;
"""


def create_database(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def insert_event(connection, event):
    columns = ", ".join(event)
    placeholders = ", ".join("?" for _ in event)
    connection.execute(f"INSERT INTO events ({columns}) VALUES ({placeholders})", tuple(event.values()))
