# Phase 1 data quality report

Run date 2026-11-26 (Asia/Bangkok). The pipeline processed the real FortiGate CSV attached to Phase 0 with 5-minute UTC windows, a 12-window lookback, and a minimum of three observed prior windows for historical deviation.

The source and archived copy both match SHA-256 `997a297369b58d00aa866d7ecf1dc884e1fc4128153e378d1949d92c0be3e4be` and are 96,326,964 bytes. The machine-readable report is saved at `outputs/phase1/quality_report.json`. The report includes missingness by key, validation reasons, action and protocol distributions, and source provenance.

## Ingestion and validation

| Control | Real-data result |
| --- | ---: |
| Data records read | 100,000 |
| Normalized records | 100,000 |
| Quarantined records | 0 |
| Unreadable source segments | 0 |
| Exact extracted-record duplicates | 0 |
| Records eligible for feature extraction | 100,000 |
| Observed source keys retained | 58 |
| Source-annotated findings | 25 |
| Records with quality warnings | 1 |
| Invalid IPs or populated ports | 0 |
| ICMP records with null source and destination ports | 27,447 |
| Records missing all four packet and byte counters plus session duration | 778 |
| Distinct source and destination IPs | 17 and 15,530 |

The single warning is a missing optional `itime` at record 1,686, physical CSV line 1,687. The event retains its valid `data_timestamp`. UTC event-time coverage is 2024-10-18 23:34:57Z through 2024-10-19 11:46:24Z. The filename's advertised week exceeds this measured coverage.

All 100,000 normalized events join to their evidence record and the archived source. Exact duplicates in future files will retain that same traceability while contributing only once to features. Validation of quarantine and duplicate paths used synthetic fixtures because neither was present in the real CSV.

## Traffic and feature reconciliation

| Traffic class | Observations | Meaning |
| --- | ---: | --- |
| Accepted | 20,323 | Explicit forward accepts |
| Denied | 7 | Explicit forward denies |
| Lifecycle | 79,640 | Forward starts, resets, closes, timeouts, and IP connection errors |
| Security | 30 | UTM anomaly and application-control records |
| Unclassified | 0 | Other event classes or actions |

The 25 findings consist of 18 UTM anomaly annotations and seven forward policy-denial annotations. These fields come from the source export.

The run produced **29,921 node rows** and **29,839 directed edge rows** across **54 observed windows**. Edge counts and outgoing node counts each reconcile to the 100,000 normalized observations and to the counts for every traffic class. An independent SQLite grouping also matched each edge's observation count, ICMP count, and reported maximum sent-byte counter.

The source contains repeated session observations and cumulative counter snapshots. The pipeline preserves observed values above the signed 32-bit range, including the maximum sent counter of 15,805,817,602 bytes. The byte features expose maxima and sample counts.

## Asset and zone coverage

Observed host-type metadata could be attributed to an endpoint on 53,563 of 200,000 endpoint observations. The pipeline retains the exporter field and identifies its provenance. The remaining 146,437 endpoint observations have no attributed asset type.

The dataset supplies no authoritative zone mappings. All 100,000 records therefore have unknown cross-zone status. Zero confirmed crossings describes the lack of mapped evidence. Synthetic tests verified explicit zone mapping, specificity precedence, and crossing counts.

## Verification

Ten automated tests passed. The supplied CSV exercised real ingestion, reconciliation, provenance and feature extraction. Synthetic tests covered JSON/JSONL, malformed inputs, exact duplicates, conflicting source IDs, typed field boundaries, zone crossings, and lookback edge cases. SQLite integrity and foreign-key checks passed on the real output. The run took 9.69 seconds on this workspace host. That is a single elapsed-time measurement under local conditions.
