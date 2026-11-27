# NETGUARD setup and testing

The original shared files are preserved in `outputs/netguard/source/`. This directory contains the corrected page, a reproducible Isolation Forest runner, and regression tests. Generated data remains under the Git-ignored `outputs/` directory.

## Open the tested application

Extract `outputs/netguard/NETGUARD-tested.zip` and open `NETGUARD.html` in a browser. Choose **โหลดไฟล์ Log** and select the included `network_graph_data.json`. The **ผลโมเดล AI** tab shows the actual model run. Loading `unsen.csv` directly uses the page's rule-based scoring instead.

The ZIP contains D3 locally and uses system fonts, so the page and local file uploads work without an internet connection. The source page in this directory retains the original CDN and font references.

## Reproduce the model run

From the repository root:

```sh
python3.12 -m venv outputs/netguard/venv
outputs/netguard/venv/bin/python -m pip install -r netguard/requirements.txt
outputs/netguard/venv/bin/python netguard/run_model.py \
  --train outputs/netguard/source/clean_anonymized_log.csv \
  --test outputs/netguard/source/unsen.csv \
  --output outputs/netguard/network_graph_data.json
```

The shared test file is spelled `unsen.csv`. The runner streams both CSVs, strips FortiGate `key=value` wrappers, fits only the training aggregates, and scores the separate test aggregates. JSON stores scored graph data; Python executes the model.

The five features match the supplied prototype: cross-zone flag, observation count, unique destination ports, high-risk port hits, and timestamp span, grouped by directed endpoint pair and cross-zone status over each entire file. The run uses 100 Isolation Forest trees, contamination 0.05, and seed 42. It does not add attack labels or fabricate evaluation metrics.

## Train on one FortiGate export

From the repository root, with the Python environment above:

```sh
outputs/netguard/venv/bin/python -m netguard.train_log /path/to/firewall-export.csv \
  --output outputs/netguard/actual-log-model
```

Choose a new output directory for each run. `encoded_events.csv` contains pseudonymous host IDs, one-hot protocol columns, and nullable ports. The same ID links a host's rows in both CSVs within one run. `scored_windows.csv` contains numeric features and anomaly scores by source and UTC minute. The model fits on the earliest approximately 70% of observations, with a cutoff at a complete minute boundary, and scores the later windows with the same threshold. `run_report.json` records the settings, cutoff, and counts. `isolation_forest.joblib` contains the fitted model and ordered feature names. Load it with the recorded scikit-learn version.

Firewall annotations remain separate from model features. Both periods come from one capture, and the flags identify windows for review. Accuracy metrics require independently verified labels.

Replay the saved scores and compare alternatives on the same holdout:

```sh
outputs/netguard/venv/bin/python -m netguard.benchmark_model outputs/netguard/actual-log-model \
  --output outputs/netguard/actual-log-model/performance_benchmark.json \
  --fast-candidate outputs/netguard/actual-log-model/isolation_forest_fast.joblib
```

The report compares annotation overlap at fixed review budgets, shows variation across training seeds, and times scoring on the local machine. The optional export saves the fastest smaller forest among candidates using the original seed and matching the original holdout flags. Keep model comparisons on this capture exploratory.

Run the deeper checks with the original attachment and Phase 1 evidence database:

```sh
outputs/netguard/venv/bin/python -m netguard.stress_test /path/to/firewall-export.csv \
  outputs/netguard/actual-log-model outputs/phase1/events.sqlite3 outputs/netguard/model-stress-test
```

The stress test independently rebuilds the feature counts from the encoded events, checks score replay across batch sizes and row orders, and compares count and volume-normalized encodings under chronological, session-purged, and source-isolated conditions. The compressed encoding bundle contains the pseudonymized events, both feature matrices, the schema, and exact training inputs and test row indices for the stress scenarios. Source annotations are retained for comparison and excluded from fitting. A window below the training volume floor is counted separately when testing abstention.

To repeat the convergence run on that encoding:

```sh
outputs/netguard/venv/bin/python -m netguard.retrain_model \
  outputs/netguard/actual-log-model outputs/netguard/model-stress-test outputs/netguard/retraining-round
```

The command checks successive tree counts across three chronological development folds and three seeds. After two stable increases, or at the tree budget, it refits the selected forest on the original training windows, verifies score replay, and checks it against the earlier 25-tree model. A separate upper-budget probe checks the later windows after the checkpoint is chosen. These comparisons measure score stability and alert workload on this capture. Detection accuracy requires independent analyst labels.

To test hourly refitting and measure the effect of shared session keys, use the NetScope Phase 1 database for the same export:

```sh
outputs/netguard/venv/bin/python -m netguard.walk_forward outputs/netguard/actual-log-model \
  outputs/phase1/events.sqlite3 --output outputs/netguard/walk-forward-validation
```

For manual review, open `review_windows.csv` and match `window_start_utc` and `source_id` to the encoded events. Use `confirmed_security_event`, `benign`, or `uncertain` in `manual_label` and note the evidence used. Review before opening the walk-forward scores to avoid seeing the model decisions. The worksheet includes all windows flagged in the fixed and hourly refit tests, all annotated windows, and a random sample of other windows. Accuracy estimates need a representative, independently labeled capture.

## Validate on independent captures

Collect separate FortiGate CSV exports across different hosts and dates, and record their confirmed monitoring intervals in a manifest. Set the start and exclusive end to whole UTC minutes. Leave gaps in monitoring outside the declared intervals. Paths can be absolute or relative to the manifest.

```csv
capture_id,path,start_utc,end_utc
capture_a,/path/to/capture_a.csv,2024-11-01T00:00:00Z,2024-11-02T00:00:00Z
capture_b,/path/to/capture_b.csv,2024-11-05T00:00:00Z,2024-11-06T00:00:00Z
```

```sh
outputs/netguard/venv/bin/python -m netguard.validate_captures prepare \
  outputs/netguard/actual-log-model outputs/netguard/actual-log-model/isolation_forest_fast.joblib \
  /path/to/captures.csv outputs/netguard/independent-validation
```

Give the analyst `review_windows.csv` and `review_events.csv`. Mark each reviewed source window `confirmed_security_event`, `benign`, or `uncertain`, with the evidence in `review_notes`. Keep `scores.csv` separate during review. If the analyst reviews a subset, use a representative sample and record its selection method.

```sh
outputs/netguard/venv/bin/python -m netguard.validate_captures measure \
  outputs/netguard/independent-validation /path/to/reviewed_windows.csv
```

The comparison uses the saved model threshold and a fixed traffic-volume baseline. The baseline uses only the training windows and aims to match the model's training alert count, with ties allowed to reduce its count. The report includes daily UTC alert counts, alerts per 24 hours of declared monitoring, and the fraction of analyst-confirmed source windows flagged. A detection rate is unavailable until at least one window has been independently confirmed.

## Verification

```sh
outputs/netguard/venv/bin/python -m unittest discover -s netguard/tests -p 'test_*.py' -v
npm ci --prefix explorer
npm exec --prefix explorer -- playwright install chromium
node netguard/tests/browser.cjs
.venv-graph/bin/python -m unittest discover -s tests -v
```

The browser suite uses a temporary loopback server, the exact downloaded D3 build, the complete 100,000-row CSV, and the generated JSON. It tests the source page and opens the extracted ZIP page directly from disk in an offline browser context. Results and screenshots are saved in `outputs/netguard/`.

## Interpretation

The 838 graph alerts come from 38 anomalous pair/cross-zone aggregates, expanded to their observed per-port connections. They are anomaly flags requiring investigation, not confirmed attacks. No attack ground truth is provided, so precision, recall, F1, and false-positive rate remain unknown. Training and test files are separate, but their statistical independence has not been established.

Interface names are observed zones, not authoritative VLAN inventory. Missing interface zones fall back to a subnet or identifier-derived zone. The anonymized training file has no action column, and its zone scheme differs from the test interfaces; these differences can affect model behavior. The runner does not infer critical assets.

Denied-only connections have zero traversal weight. Other action values, including lifecycle values such as `start`, remain potential observed paths, not proof of an accepted session. Duplicate observations and repeated byte counters are retained. Node byte totals sum the incident log counters. Path weights and anomaly scores are heuristic values, not calibrated compromise probabilities.

The visual graph is limited to 420 connections for responsiveness. Simulation calculations and summary counts use the full graph. Alert search and host/zone selection can reveal connections outside the current drawing.
