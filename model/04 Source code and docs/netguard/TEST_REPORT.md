# NETGUARD test report

Tested on 26 November 2026 (Asia/Bangkok), using the supplied Google Drive project. The test dataset is named `unsen.csv` in the folder.

## Result

The corrected app passes all ten browser check groups, both model regression tests, and all 18 existing NetScope Python tests. The extracted delivery bundle also opens from disk and imports its model JSON with the browser offline. No uncaught browser errors were observed.

## Setup and model execution

- Original HTML and supporting files preserved in `outputs/netguard/source/`.
- Corrected source: `netguard/NETGUARD.html`.
- Model runner: `netguard/run_model.py`; environment: `outputs/netguard/venv/`.
- Training: 72,552 rows, 698 directed endpoint pair/cross-zone groups from `clean_anonymized_log.csv`.
- Scoring: 100,000 rows, 15,545 endpoint pair/cross-zone groups from `unsen.csv`.
- Export: 15,535 hosts, 32,477 per-port connections, 22 observed/fallback zones.
- Isolation Forest flagged 38 groups, expanded to 838 per-port graph alerts. The direct CSV rule-based import produces five alerts; these are different scoring methods.
- Seven blocked log observations aggregate into three denied-only connections, all with zero propagation weight.
- All 100,000 rows were accepted by the model runner; graph observation counts reconcile to the input count.
- JSON includes input SHA-256 hashes, feature definitions, training settings, audit counts, and limitations.

## Reproduced faults and fixes

| Finding | Evidence / correction |
| --- | --- |
| FortiGate wrappers treated as literal values | Original fixture produced `src_ip=192.0.2.1`, failed real-IP recognition, and retained `event_action=deny`. The corrected parser extracts the values. |
| Denied traffic could propagate | Original denied RDP fixture had weight 0.92872. Corrected weight is zero; a directed-path fixture proves the denied destination is excluded. |
| Selected host from an old file could break a new load | Clear old selection before rendering a replacement graph. Tested selected-fixture-to-full-CSV replacement. |
| Malformed uploads could corrupt graph state or fail opaquely | Validate graph structure; preserve the loaded dataset and expose an error for empty CSV, wrong headers, malformed JSON and dangling endpoints. |
| Large simulations could render the whole reachable graph | Cap the drawing at 420 connections, including simulation paths; compute reachability on the complete graph. Tested the edge cap on the real graph. |
| Selecting a zone absent from the drawing did not reveal it | Load that zone's connections into the bounded drawing. |
| Mobile horizontal overflow | Bound flex/grid children and wrap graph controls. Verified at 390 × 844 pixels. |
| Incorrect interpretation of outputs | Label counts as log observations, byte values as counter sums, and simulation weights as heuristics. Show real model-run metadata without fabricated F1 scores. |

Additional hardening: escape imported display strings, handle read failures, guard unavailable browser storage, reject malformed/empty graph JSON, prevent older file reads from replacing newer loads, preserve imported edge actions and reasons, and avoid quadratic alert deduplication. Imported files remain local during analysis.

## Browser checks

- PASS — Wrapped FortiGate values, ICMP recognition, blocked edge exclusion
- PASS — Blast radius follows allowed fixture path and excludes denied destination
- PASS — Full 91.9 MB test CSV import, including replacing a selected graph
- PASS — Model JSON import reconciles graph, observations, alerts, and model panel
- PASS — Real graph blast radius start, output, playback and clear
- PASS — Zone filter, host selection, alert search and theme control
- PASS — Empty CSV, wrong headers, malformed JSON and dangling edges retain prior graph
- PASS — 390 px mobile layout has no horizontal overflow
- PASS — Extracted ZIP app opens from disk and imports model JSON while offline
- PASS — No uncaught browser errors across all scenarios

Final local Chromium measurements: full CSV import **3.088 seconds**; model JSON import **0.299 seconds**. These are single-run measurements, not a benchmark or performance guarantee. The test serves the pinned D3 file locally; the ZIP includes that same dependency and uses system fonts.

## Validation limits

This verifies application behavior and reproducible model execution. There are no supplied attack labels, so precision, recall, F1 and false-positive rate cannot be established. The 838 alerts are not confirmed attacks. Separate training/test files do not establish independent samples. Feature aggregation follows the supplied whole-file prototype; there is no window-based scan/beacon detector or attack injection evaluation.

Training zones are anonymized identifiers; test zones are interface labels or fallbacks, with no authoritative VLAN/critical-asset inventory. The training CSV lacks action values. Test lifecycle records are treated as potential paths; absence of a deny does not prove an accepted session. Repeated observations and byte-counter snapshots are retained. Scores and path weights are not calibrated attack probabilities. See the [Isolation Forest API reference](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) for score and decision-threshold semantics.

Desktop Chromium and its 390-pixel responsive viewport were tested; Safari, Firefox, real mobile devices and production deployment were not tested. Original Drive files were not modified. No cloud deployment was performed.

## Deliverables

- `outputs/netguard/NETGUARD-tested.zip`: corrected page, model JSON, local D3 plus license, runner, requirements and opening instructions.
- `outputs/netguard/network_graph_data.json`: generated scored graph.
- `outputs/netguard/browser-results.json`: machine-readable browser evidence.
- `outputs/netguard/desktop.png` and `mobile.png`: verified screenshots.
- `netguard/README.md`: reproduction commands and interpretation.
