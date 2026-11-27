# NetScope firewall log pipeline

NetScope archives firewall exports, normalizes observations in SQLite, and produces windowed node and directed edge features for historical analysis.

## Run

Use Python 3.10 or newer with SQLite 3.37 or newer, as required by SQLite strict tables. The pipeline uses the standard library.

```sh
python3 -m netscope /path/to/firewall-export.csv --output outputs/firewall-run
python3 -m unittest discover -s tests -v
```

The output directory must be new. Run inputs in the same order for reproducible duplicate references. Additional input paths can be provided before the options to analyze several files from the same network context. Identical file bytes within a run are archived once. Run separate batches when different networks reuse the same IP address space.

The default window is 300 seconds. The history looks back 12 windows and needs at least three observed prior windows for deviation. Change these settings with `--window-seconds`, `--history-windows`, and `--min-history-windows`. The window and its history are based on UTC event time. Each window includes its start and excludes its end.

The CSV reader supports the supplied FortiGate export dialect. It reads CSV quoting before parsing embedded `key=value` cells, including fields under blank header slots. JSON support accepts one object, an array of objects, or one object per nonblank line in JSONL/NDJSON. These objects use the source keys documented in [DATASET_AUDIT.md](DATASET_AUDIT.md). JSON support was verified with synthetic fixtures. Whole JSON documents have a 128 MiB limit. Use JSONL for larger files. CSV and JSONL stream record by record.

Required values are event time, source and destination IP, IP protocol number, device identity, event type, subtype, and action. Timestamps accept Unix seconds and RFC 3339 values with a timezone offset and up to six fractional digits. Missing or invalid optional values remain null in typed columns, with raw values available in evidence. Invalid required values go to quarantine. CSV errors that make later record boundaries unreliable produce a partial run with the unreadable tail recorded. The CLI returns 0 after a complete run, 2 after a partial run, and 1 for a run error. A complete run can still contain quarantined records.

## Outputs and evidence

| Output | Contents |
| --- | --- |
| `raw/<sha256>` | Byte-for-byte archived source, named by digest |
| `events.sqlite3` | Sources, evidence records, normalized events, traffic views, and source findings |
| `node_features.jsonl` | Per-window features keyed by traffic class and IP |
| `edge_features.jsonl` | Per-window features keyed by traffic class and directed source/destination IP pair |
| `quality_report.json` | Source identity, reconciliation, parsing and validation issues, missing fields, and feature settings |

Use the `events` table for all normalized records. Exact extracted-record duplicates reference the first event via `duplicate_of`. Feature views exclude these duplicate copies. A reused source log ID with different content is retained and flagged. Matching session IDs never trigger deletion. Duplicate matching compares extracted field maps, including original scalar types, rather than coalescing JSON and CSV types or records with different timestamps.

Each normalized record links to its evidence and the original archive. CSV and JSONL records are located by physical line span. Whole JSON uses one-based object/array record positions. Record-level parse failures have source coordinates even when no field map can be recovered. An unreadable tail is reported separately because its record count is unknown.

For example, use the feature output's window, traffic class, and endpoints to retrieve its contributors.

```sql
SELECT e.event_id, e.event_at, e.loguid, r.line_start, r.line_end,
       r.source_fields, r.reasons, s.archive_path
FROM feature_evidence AS e
JOIN evidence AS r USING (source_sha256, record_number)
JOIN sources AS s ON s.sha256 = e.source_sha256
WHERE e.window_start_epoch = :window_start
  AND e.traffic_class = :traffic_class
  AND e.src_ip = :src_ip AND e.dst_ip = :dst_ip;
```

For node evidence, use the same window and class and match either endpoint. Use `accepted_traffic` and `denied_traffic` for separate subsets. The `source_findings` view surfaces deduplicated source annotations with original fields. It represents the export's observations. Quarantined and duplicate evidence remains available through the underlying tables and archive.

## Feature semantics

| Feature | Definition |
| --- | --- |
| Unique destination IPs and out-degree | Distinct outgoing peers of a node within its traffic class and window |
| In-degree | Distinct source peers of a node within its traffic class and window |
| Unique outgoing ports | Distinct non-null destination ports on outgoing records |
| Connection frequency | Outgoing node observations or directed edge observations, also reported per minute of window duration. A node has a separate incoming count and incident event count. |
| ICMP frequency | ICMP or ICMPv6 observation count |
| Sent and received bytes | Maximum reported counter in each direction and its sample count. Node counters are oriented to the node, so receive and send are swapped on incoming rows. Counter snapshots can reflect activity outside the window. |
| Cross-zone communication | Cross-zone, same-zone, and unknown counts using the mapped zones of both endpoints |
| New connection | Within accepted traffic, a directed IP pair absent from the preceding observed lookback. Null when no earlier observation-bearing window exists in the lookback. |
| Historical behavior deviation | Current connection frequency minus the prior-window mean for the same entity and traffic class. A z-score is provided when enough prior windows exist and their variance is positive. |

Each feature row belongs to one class: explicit forwarded `accept`, explicit forwarded `deny`, forward lifecycle, UTM security, or unclassified. A forward accept with a conflicting threat-block action goes to the security class with a warning. Counts represent log observations and can include multiple observations of one reported session. For self-loops the source and destination each contribute to degree, and the record counts once toward node incident metrics.

Baseline calculations exclude the current window. A window with eligible events provides an observation for history, including a zero for an entity absent from it. Entirely unobserved windows do not contribute to the baseline. Indicators are relative to the supplied time span and history settings.

## Asset and zone classification

Address scope and interface role are recorded when they can be derived from the IP or interface label. Host type is used as an observed asset type only when its host IP matches the endpoint. It remains an observation from the exporter.

Use `--classification path/to/mappings.json` to provide authoritative mappings. These sample values are synthetic.

```json
{
  "assets": {"192.0.2.10": {"id": "workstation-01", "type": "Workstation", "zone": "clients"}},
  "cidr_zones": {"198.51.100.0/24": "services"},
  "interface_zones": {"uplink(wan)": "edge"},
  "device_interface_zones": {"synthetic-device": {"guest(lan)": "guest"}}
}
```

Exact inventory zones take precedence, then the longest matching CIDR, then a device-specific interface mapping, then a global interface mapping. With no explicit mapping, zone remains null. The supplied CSV has interface roles and sparse asset metadata, with no authoritative zone map.

Run artifacts under `outputs/` are ignored by Git because they contain raw firewall data. The verified real-data run is summarized in [DATA_QUALITY_REPORT.md](DATA_QUALITY_REPORT.md), and implementation scope is recorded in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Network graph engine

The graph engine requires Python 3.12 or newer and the packages in `requirements-graph.txt`. Use the Phase 1 database as input.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements-graph.txt
.venv/bin/python -m unittest discover -s tests -v

mkdir -p outputs/phase2
.venv/bin/python -m netscope.graph outputs/phase1/events.sqlite3 \
  --from 2024-10-18T23:30:00Z --to 2024-10-19T11:50:00Z \
  --window-seconds 300 --analytics > outputs/phase2/windows.jsonl
```

The Python interface returns a `GraphWindow` with a NetworkX `DiGraph`, denied attempts, event counts, and zone summaries. Each graph is built directly from deduplicated normalized events. The SQLite database is opened read-only.

```python
from netscope.graph import GraphQuery, analyze_graph, query_windows

query = GraphQuery(
    start_epoch=1729294200,
    end_epoch=1729297800,
    window_seconds=300,
    subnets=("10.35.0.0/16",),
    endpoint="destination",
    ports=(445,),
    protocols=(6,),
    services=("SMB",),
)
for window in query_windows("outputs/phase1/events.sqlite3", query):
    metrics = analyze_graph(window.graph)
    print(window.start_epoch, window.graph.number_of_edges(), len(metrics.isolates))
```

### Query and topology

- Each graph starts at the requested time or a multiple of the window size after it. Windows are half-open and the final one ends at the requested end time. The CLI accepts epoch seconds or offset-aware timestamps at whole-second boundaries. `source_observed` distinguishes a window containing normalized records from a gap, even when event filters remove all its observations.
- Repeat `--ip`, `--subnet`, `--port`, `--protocol`, or `--service` to allow multiple values. IPs and subnets form one endpoint filter, and traffic must also satisfy every supplied port, protocol, and service filter. Endpoint direction is configurable. The port selector defaults to the destination, and service names match case-insensitively.
- NetworkX edges aggregate accepted observations by ordered IP pair. A pair can simultaneously have an entry in `denied_attempts`. That entry remains outside the graph and has separate counts, metadata, and evidence IDs. Lifecycle and UTM records can establish endpoint presence and are included in traffic class counts.
- Node attributes include asset metadata, accepted in-degree and out-degree, destination diversity, port diversity, frequency, ICMP, and reported byte snapshots. Edge attributes include protocol, port, service, time, observation counts, reported byte maxima, zones, and contributing `event_ids`. Join those IDs to `events`, `evidence`, and `sources` to retrieve the raw archive and record coordinates.
- Pass `--inventory` with a JSON object keyed by IP, with optional `id`, `type`, and `zone` fields per entry. Inventory and observed endpoints can appear as isolates. Inventory-only nodes are subject to IP and subnet selection, while port, protocol, and service filters apply to observations. Matching relationships retain both endpoints. Supply inventory for the same IP namespace as the input database.
- Zone summaries group nodes by mapped, unknown, or ambiguous zone. An inventory zone takes precedence over inferred ambiguity, while source zone candidates remain visible. Directed zone communication counts aggregate actual zone pairs from accepted observations. The real export has no authoritative zone mappings.

### Metrics and history

Degree centrality uses directed in- and out-neighbor counts. PageRank uses accepted observation counts as edge weights. Betweenness uses directed, unweighted shortest paths. The default samples up to 128 source nodes on larger graphs with a fixed seed, and reports whether each run was exact or sampled. Pass `--exact-betweenness` for exact results on every graph. [NetworkX PageRank](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.link_analysis.pagerank_alg.pagerank.html), [NetworkX betweenness](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.centrality.betweenness_centrality.html)

Communities use seeded Louvain on an undirected projection of accepted communication. Reciprocal observation weights are combined, self-loops are excluded from the projection, and isolates are reported as singleton communities when a projection is available. Windows without relationships between distinct nodes report no community result. [NetworkX Louvain communities](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.community.louvain.louvain_communities.html)

The baseline uses earlier observed windows within the configured lookback and applies the same filters as the requested graph. An absent relationship contributes zero in an observed window. Gaps contribute no samples. A clipped final window receives a duration-adjusted expected count. `new_edge` tracks a directed accepted pair missing from that observed history and is null when prior coverage is unavailable. The frequency deviation requires the configured minimum history, and its z-score also needs nonzero variance.

The regression fixture at `tests/fixtures/synthetic_graph.jsonl` uses documentation IP ranges. The verified real graph export is `outputs/phase2/windows.jsonl`.

## Interactive Network Explorer

The React, TypeScript, and Cytoscape.js app uses the processed Phase 1 database through the NetworkX graph engine. It starts in the observed five-minute window with the most accepted records and loads one neighborhood page at a time.

```sh
npm ci --prefix explorer
npm run build --prefix explorer
.venv/bin/python -m netscope.explorer outputs/phase1/events.sqlite3
```

Open [Network Explorer](http://127.0.0.1:8765/) while the server is running. The Python environment needs the Phase 2 graph dependencies. For live frontend builds, run `npm run dev --prefix explorer` with the Python API running at its default port. The API opens SQLite read-only and serves the production frontend on the same loopback address.

- Select an asset on the map, through the **Visible assets** list, or by searching an IP or observed hostname. Expand its neighbors with a depth of one to four hops. Breadcrumbs return to previously inspected assets. Focus shows the selected neighborhood, and Groups collapses or restores the loaded assets in a zone or address scope.
- Use the Inspector to see asset metadata, connection direction, ports, services, actions, byte snapshot maxima, and sampled source record references. Denied attempts appear as dashed links when enabled. Path tracing uses directed accepted edges from the selected window and filters, including edges outside the loaded map.
- Apply time, zone, destination port, protocol, service, and risk filters to start a new investigation. Zone and risk filters keep matching assets and their immediate connection endpoints. Source flags are based on firewall annotations in the chosen time window.
- Each page contains up to 16 relationships. The map keeps existing positions during expansion and holds up to 250 assets and 420 edges. Breadcrumbs preserve the loaded scene. Use **Map** to reset to the starting neighborhood.

For authoritative zones and critical assets, pass `--inventory /path/to/inventory.json`. The file maps IPs to optional `id`, `type`, `zone`, and boolean `critical` fields. The UI visually distinguishes User, Server, and IoT when those zone names are supplied. The actual CSV contains no authoritative zone or criticality mapping. Without inventory, zone remains unmapped and groups use address scope where needed.

The graph API is under `/api/v1/explorer/`. It exposes `metadata`, `overview`, `search`, `neighbors`, `edge`, and `path`. Time and traffic filters apply on the server before paging or tracing. The API is intended for trusted local use.

### Explorer interaction tests

```sh
npm run build --prefix explorer
npm exec --prefix explorer -- playwright install chromium
NETSCOPE_PYTHON="$PWD/.venv/bin/python" npm test --prefix explorer
```

The tests run the real API on a separate port with synthetic documentation IPs, observed relationships from the synthetic fixture, and explicit fixture inventory. To run the supplied-data browser test as well, start the real-data server and add `NETSCOPE_REAL_URL=http://127.0.0.1:8765/` to the test command. Set `NETSCOPE_BROWSER_CHANNEL=chrome` to use installed Chrome.
