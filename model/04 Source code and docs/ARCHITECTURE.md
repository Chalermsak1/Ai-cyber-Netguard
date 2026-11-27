# Proposed architecture

Date: 2026-11-26 (Asia/Bangkok). Status: **Proposed**, based on the Phase 0 audit. No application, database, API, or deployment has been implemented.

## Evidence and design boundaries

The repository was empty except for Git metadata, with no commits, application framework, dependencies, or reusable modules. The target design is therefore a new system proposal. See [PROJECT_STATUS.md](PROJECT_STATUS.md) for repository evidence and [DATASET_AUDIT.md](DATASET_AUDIT.md) for the complete source profile.

The available input is one 96,326,964-byte export containing 100,000 observations, 61 physical CSV slots, and 58 embedded field keys. It covers about 12 hours, has 17 source IPs, and is dominated by one source. It contains 25 source threat annotations, not an independently adjudicated attack-label set. Its traffic, anomaly, and application-control events have different optional fields.

The initial product should provide reproducible historical import, event search, quality reporting, network activity summaries, and source-annotated finding review. Accurate session-volume accounting and validated attack classification require additional evidence. Team size, deployment environment, retention, concurrent users, availability objectives, and expected future ingest rate are unknown.

Planning assumptions, to be revisited during development:

- Start with local, batch import and one logical data namespace. The first milestone can operate through a CLI and a small API; build the dashboard after the data contract is reliable.
- Use a modular backend with a separately runnable import worker, one database, and protected file storage. Separate processes do not require independent microservices or repositories.
- Preserve original evidence and every extracted source field. Model observed data explicitly; leave unavailable data null.
- No live firewall access, automatic blocking, external threat-intelligence lookup, supervised classifier, or packet inspection is required for the initial scope.

## Target system and data flow

```mermaid
flowchart LR
    CLI[Trusted local import CLI] --> Intake[Dataset registration and checksum]
    UI[Browser dashboard] --> API[REST API]
    API --> Intake
    Intake --> Raw[Protected immutable source files]
    Intake --> Jobs[Durable ingestion runs]
    Jobs --> Worker[Batch import worker]
    Raw --> Worker
    Worker --> Adapter[CSV and key-value adapter]
    Adapter --> Validate[Typed validation and provenance]
    Validate --> Stage[Run-scoped staging]
    Validate --> Reject[Quarantine with reason codes]
    Stage --> Publish[Reconcile and atomically publish]
    Publish --> DB[(PostgreSQL)]
    Reject --> DB
    Jobs --> DB
    API --> Query[Query and aggregation services]
    Query --> DB
    DB --> Findings[Source finding projection and later heuristics]
    Findings --> DB
```

The source-finding projection runs against a specific ingestion run. Its results are published with that run, so clients cannot observe half-imported findings. Every query resolves the dataset's active successful run and uses it consistently for the request.

### Import sequence and failure behavior

1. **Register and retain.** Stream the selected file to a server-generated storage key, compute SHA-256, record size and original filename, and complete storage atomically. Check readability and free space. Do not accept an arbitrary server filesystem path or remote URL through the HTTP API. The trusted local CLI may read the explicitly selected local file.
2. **Identify format.** Select a versioned adapter, provisionally named `fortigate_kv_csv_v1`. The name is a proposed internal identifier. Match the observed embedded-key representation; do not assume that every file called CSV has this layout or that every future firewall export has 61 slots.
3. **Create or resume a durable run.** Store parser version, normalization version, status, attempts, progress, and a lease. A worker claims a run transactionally. A crashed worker's lease can expire and be reclaimed. Initially use one worker and restart from the beginning with idempotent writes; byte-offset resume can wait.
4. **Parse and validate in bounded batches.** Decode CSV, then extract cells by key. Enforce resource limits, valid keys, scalar grammar, and field types. Preserve unknown keys and record schema drift. Duplicate keys or ambiguous quoting are errors. If broken CSV quoting prevents reliable record boundaries, fail the run rather than silently skipping text.
5. **Persist evidence and outcomes.** Store typed events and all source scalars under the run. Quarantine rejected records with source coordinates and reason codes. A missing optional `itime` is an accepted-row warning. Missing ICMP ports, sparse threat fields, and absent counters on applicable event classes are valid.
6. **Project source findings.** Preserve the 25 annotated observations as findings with `producer_kind=export_annotation`; keep the seven policy violations and the 18 anomaly records distinguishable. Do not convert 12 informational NTP application-control events into attack findings merely because they are UTM logs.
7. **Reconcile.** Require input records = accepted records + rejected records. Warnings are a subset of accepted records, not an additional mutually exclusive count. For this source the baseline is 100,000 accepted, zero structurally rejected, one missing-`itime` warning, and 25 export-annotated findings. Report metadata uncertainties separately.
8. **Publish.** Within a transaction, mark the validated run successful and point the dataset to it. Queries exclude incomplete runs. Retain failed-run diagnostics for review. Retrying a run must not add events, findings, or aggregates a second time.

Upload limits are configuration, not a property of this schema. A provisional 128 MiB limit accommodates the audited 91.865 MiB file; streaming, disk quotas, timeouts, field-size limits, and a configurable maximum record count must be enforced. No import throughput has been benchmarked yet.

## Modules and dependencies

Suggested module boundaries below are plans, not existing directories.

| Module | Owns | Dependencies |
| --- | --- | --- |
| `domain` | Event types, source-field contracts, quality reasons, provenance, finding origin | Standard library and type-validation primitives |
| `adapters` | CSV dialect recognition, cell grammar, source-key extraction | `domain`; no database or HTTP code |
| `validation` | Numeric/IP/port/MAC/time checks, event-specific optionality | `domain` |
| `storage` | Raw file retention, PostgreSQL repositories, transactional writes | `domain`; database/file drivers |
| `ingestion` | Run lifecycle, leases, streaming batches, reconciliation, publication | `adapters`, `validation`, repository/file interfaces |
| `analytics` | Dataset-scoped filters, counts, distributions, evidence queries | `domain`, read repository interfaces |
| `findings` | Export annotation projection; later versioned heuristic runs | `domain`, read/write repository interfaces |
| `assets` | Provenanced endpoint/metadata observations; later curated mappings | `domain`, repository interfaces |
| `api` | Authentication/authorization, request schemas, HTTP errors, OpenAPI | Application services; no parser logic in route handlers |
| `cli` / `worker` | Process entry points and configuration | `ingestion`, `storage` wiring |
| `web` | Search, import progress, data-quality and findings views | Generated/documented API contract only |

```mermaid
flowchart TD
    Entry[API / CLI / Worker] --> App[Ingestion / Analytics / Findings / Assets]
    App --> Contracts[Domain and repository interfaces]
    Parser[Adapters and validation] --> Contracts
    App --> Parser
    Impl[PostgreSQL and file-storage implementations] --> Contracts
    Entry --> Impl
    Browser[Web client] --> HTTP[OpenAPI HTTP contract]
    HTTP --> Entry
```

Application services use repository interfaces. Entry-point wiring supplies concrete implementations. Domain types and adapters remain usable in a command-line audit without starting the web server. This permits focused tests and avoids dependency cycles.

## Database design

Use PostgreSQL as the initial persistent system of record. Typed hot fields support validated queries; `source_fields JSONB` retains all extracted scalar strings, including sparse enrichment and future keys. The immutable source file remains authoritative for original bytes, quoting, empty slots, and ordering, which JSONB does not preserve. [PostgreSQL JSON types](https://www.postgresql.org/docs/current/datatype-json.html)

### Entities

| Entity | Proposed fields and constraints | Purpose |
| --- | --- | --- |
| `datasets` | UUID PK; namespace UUID; original filename; storage key; SHA-256; byte length; detected format; creation time; nullable active-ingestion-run FK; unique `(namespace_id, sha256)` | One source blob per namespace, independent of parser retries |
| `ingestion_runs` | UUID PK; dataset FK; adapter and normalization versions; state; attempts; worker/lease; input/accepted/rejected/warning counts; source-finding count; start/finish times; diagnostics; unique `(dataset_id, adapter_version, normalization_version)` | One reproducible interpretation of a dataset; retries reuse the run |
| `events` | UUID PK; ingestion-run FK; source record number and line span; raw-record hash; source `loguid`; typed hot fields below; `source_fields JSONB`; quality flags; unique `(ingestion_run_id, source_record_number)` | Every accepted log observation, preserving multiplicity |
| `quarantine_records` | Run FK; source record/line coordinates; reason-code list; raw source reference; unique `(ingestion_run_id, source_record_number)` where the boundary is known | Every rejected record with a reviewable explanation |
| `security_findings` | UUID PK; ingestion-run FK; event FK; producer kind; rule/source key; producer version; source threat fields; optional detection-run FK; evidence; lifecycle state | Separate source annotations, later heuristic results, and reviewed dispositions |
| `asset_observations` | UUID PK; run/event FKs; observed role (`source`, `destination`, `host`); IP; device/context; observed time; observed metadata JSONB | Evidence of endpoint properties, without asserting authoritative identity |
| `review_labels` (later) | UUID PK; event/finding FK; label value; reviewer identity; review time; basis/version | Explicit human adjudication, separate from original annotations |
| `detection_runs` (later) | UUID PK; dataset/run FKs; rule-set version; parameters; window definition; status | Reproducible heuristic experiments, with no automatic label promotion |
| `audit_events` | Actor; action; target; timestamp; request ID; minimal change metadata | Access-sensitive uploads, raw exports, configuration, and reviews |

An active-run FK must belong to its dataset and refer to a successful run. Enforce that invariant through a transactional publication service and a database constraint/trigger or validated composite-key design. Migrations must define the chosen enforcement before publication is implemented.

```mermaid
erDiagram
    DATASETS ||--o{ INGESTION_RUNS : interprets
    INGESTION_RUNS ||--o{ EVENTS : accepts
    INGESTION_RUNS ||--o{ QUARANTINE_RECORDS : rejects
    EVENTS ||--o{ SECURITY_FINDINGS : supports
    EVENTS ||--o{ ASSET_OBSERVATIONS : records
    SECURITY_FINDINGS ||--o{ REVIEW_LABELS : reviewed_by
    DETECTION_RUNS ||--o{ SECURITY_FINDINGS : produces
```

The ER diagram emphasizes evidence relationships. `review_labels` and `detection_runs` are later additions; their absence must not block the first import milestone.

### Event field contract

| Normalized field | Source field | PostgreSQL type and rule |
| --- | --- | --- |
| `event_at` | `data_timestamp` | Non-null `TIMESTAMPTZ`, from validated epoch seconds; UTC exchange |
| `export_itime_at` | `itime` | Nullable `TIMESTAMPTZ`; meaning not yet verified as collection time |
| `imported_at` | System-generated | `TIMESTAMPTZ`; separate import time, never substituted for event time |
| `source_loguid` | `loguid` | `TEXT`, preserving exact identifier; indexed, not globally unique |
| `source_device_id/name/type` | `data_sourceid`, `data_sourcename`, `data_sourcetype` | `TEXT`; retain exporter values |
| `src_ip`, `dst_ip`, `host_ip`, `src_nat_ip` | Corresponding source keys | `INET`; required source/destination for the initial accepted-event contract; others nullable |
| `src_port`, `dst_port`, `src_nat_port` | Corresponding source keys | Nullable `INTEGER`, check 0–65,535; preserve original zero NAT values |
| `ip_protocol` | `net_proto` | `SMALLINT`, check 0–255; preserve unrecognized protocol numbers |
| `event_type/subtype/action/severity` | Corresponding `event_*` keys | `TEXT`; validate syntax, preserve unknown new values with a warning |
| `service`, `application_name/category/id` | `app_service`, `app_name`, `app_cat`, `app_id` | Text, nullable according to the adapter; service present in this source |
| `sent_bytes`, `received_bytes`, `sent_packets`, `received_packets` | Corresponding `net_*` fields | Nullable nonnegative `BIGINT`; reported counters, not verified deltas |
| `session_duration_seconds` | `net_sessionduration` | Nullable nonnegative `BIGINT`; seconds provisional from source semantics |
| `source_session_id` | `net_sessionid` | `TEXT`; identifier, not event/session primary key |
| `source_fields` | All extracted keys | JSONB object of source strings, retaining all 58 observed keys when present |
| `quality_flags` | Validation results | Structured reason codes; absent values remain absent/null |

PostgreSQL `INET` supports IPv4 and IPv6 host values and network operators, allowing future IPv6 without redesign. The audited input contains only IPv4. [PostgreSQL network types](https://www.postgresql.org/docs/current/datatype-net-types.html)

Signed 32-bit counters are insufficient: byte values exceed 15 billion. `BIGINT` is appropriate for observed counters; reject overflow with a reason rather than casting to float. Preserve IDs as text. For future counter values beyond BIGINT, version the contract or use exact `NUMERIC`, based on actual evidence. [PostgreSQL numeric types](https://www.postgresql.org/docs/current/datatype-numeric.html)

All 58 fields map either to a typed hot column or to `source_fields`; none is silently discarded. Less frequently queried interface, MAC, geographic, hardware, OS, event-message/profile, source-domain, administrative/endpoint identifiers, and threat fields remain accessible in that map and in appropriate projections. Promote a rare field to a typed column only when query needs justify it.

### Identity, duplicate policy, and publication

- Reuploading identical bytes within a namespace returns the existing dataset. A new parser/normalization version creates a distinct interpretation and requires explicit publication; old interpretations remain traceable.
- Within a run, row identity is the source record number. A retry verifies the stored record hash before reusing an existing row. Conflicting content for the same source coordinates fails the run.
- Never impose uniqueness on `net_sessionid`, a five-tuple, or global `loguid`. Preserve true repeated observations and even duplicate source rows. Report duplicate counts independently of record accounting.
- The SHA-256 content hash can identify possible repeated events, but it is not a deletion instruction. In this audit there are no duplicate source events under the tested definitions.
- Restrict default queries to one dataset and one active ingestion run. Cross-dataset queries require an explicit dataset set and a documented treatment of overlapping exports, or they can double-count the same underlying activity.
- Derive source annotations idempotently with a unique key such as `(ingestion_run_id, event_id, producer_kind, producer_version, source_rule_key)`. An analyst review adds a separate record and never overwrites the source annotation.

### Indexes and analytical strategy

Begin with B-tree indexes on `(ingestion_run_id, event_at, id)`, `(ingestion_run_id, src_ip, event_at)`, `(ingestion_run_id, dst_ip, event_at)`, and the row-identity constraint. Add a finding index on `(ingestion_run_id, producer_kind, id)`. Measure action/protocol/service queries before adding more indexes; broad JSONB GIN indexes can wait.

Use parameterized, dataset-scoped SQL and server-side aggregation. Load validated batches through client-streamed PostgreSQL `COPY FROM STDIN` into run-scoped staging, then reconcile and publish. Do not copy this original malformed-header representation directly into final typed tables. Psycopg supports row-oriented COPY and transactional rollback. [Psycopg COPY documentation](https://www.psycopg.org/psycopg3/docs/basic/copy.html)

The first analytics layer reports event counts, distinct observed endpoints, protocol/service/action distributions, null coverage, and finding counts. Counts must reconcile to the selected event set. For byte counters, return `metric_semantics=reported_snapshot` and the contributing-record count. Avoid a total-bandwidth KPI until snapshot semantics have been confirmed and tested.

Later session reconstruction must scope device/session IDs with time, flow, and restart boundaries; treat session ID zero as unassociated. Counter deltas need handling for missing initial snapshots, resets, rollover, late observations, cross-device paths, and sessions that predate the export. The file alone cannot establish correct billing-grade or packet-accurate traffic volume.

Add derived rollups only after query profiling, keyed by run/version and bucket. Rebuild or publish them atomically with the selected interpretation. Partitioning, ClickHouse, object-store Parquet, and distributed queues are growth options, not current requirements.

## API structure

Use `/api/v1`. The API is a proposal; these routes do not currently exist.

| Method and path | Behavior |
| --- | --- |
| `GET /health/live` | Process liveness without sensitive details |
| `GET /health/ready` | Database/storage readiness for orchestration |
| `POST /api/v1/datasets` | Stream a multipart upload; return dataset/run IDs; 202 for queued import, 200 for an already registered checksum |
| `GET /api/v1/datasets` | Authorized dataset metadata, cursor-paginated |
| `GET /api/v1/datasets/{dataset_id}` | Actual coverage, active interpretation, counts, provenance, limitations |
| `POST /api/v1/datasets/{dataset_id}/ingestion-runs` | Start/retry an identified adapter/version interpretation with idempotency protection |
| `GET /api/v1/datasets/{dataset_id}/ingestion-runs` | Run history and progress |
| `GET /api/v1/ingestion-runs/{run_id}` | State, progress counters, quality summary, publication outcome |
| `GET /api/v1/datasets/{dataset_id}/quality` | Missingness, invalid/rejected counts, schema warnings, duplicates, time offsets |
| `GET /api/v1/datasets/{dataset_id}/events` | Filtered log observations with stable cursor pagination |
| `GET /api/v1/datasets/{dataset_id}/events/{event_id}` | Typed values, full extracted source fields, provenance, warnings |
| `GET /api/v1/datasets/{dataset_id}/aggregations` | Allowlisted dimensions/metrics with matching filter semantics |
| `GET /api/v1/datasets/{dataset_id}/findings` | Export annotations initially; filter by producer, threat name, severity, action |
| `GET /api/v1/datasets/{dataset_id}/asset-observations` | Observed endpoint metadata and its source evidence |
| `GET /api/v1/datasets/{dataset_id}/quarantine` | Authorized rejected-record diagnostics |

Event filters: `from`, `to`, `src_ip`/CIDR, `dst_ip`/CIDR, `protocol`, `src_port`, `dst_port`, `action`, `service`, `event_type`, `event_subtype`, `has_threat_annotation`, `limit`, and `cursor`. Use UTC RFC3339 instants, a half-open interval `[from, to)`, and explicit IP/CIDR parsing. Require a bounded time range for large analytical queries; for this initial dataset a missing range can default to its measured full coverage and return that scope explicitly.

Use keyset pagination on `(event_at, event_id)` with a cursor that binds dataset, ingestion-run version, filters, and ordering. Preserve that run throughout a paginated traversal, even if a new run is published. A deleted/expired run or mismatched cursor returns a specific error rather than switching interpretation mid-page. Default page size 100 and maximum 1,000 are provisional configuration.

Responses include dataset ID, ingestion-run ID, coverage, and metric/annotation semantics. Return exact source IDs as strings. Represent BIGINT counters/aggregates as decimal strings in the wire contract to avoid JavaScript integer precision loss for future values; counts known to fit the documented safe range may be JSON integers. Missing optional values are JSON null, not zero.

Errors use `{code, message, request_id, details}` with bounded, non-sensitive details. Use 400/422 for invalid contracts, 401/403 for auth failures, 404 for inaccessible/unknown resources, 409 for state/version conflicts, 413 for upload limits, and 429 for query/concurrency limits. Log raw diagnostic detail only in controlled storage. Idempotency keys are bound to actor/namespace and request content.

Raw-source downloads, finding-review mutations, and derived heuristic runs can be added after the first milestone with explicit roles, audit events, and versioned contracts. Do not expose arbitrary SQL or raw server-path access as an analytical shortcut.

## Recommended technology stack and trade-offs

Recommendations are based on the measured batch size and data-contract needs, not on existing project dependencies. Pin supported releases and lockfiles during the first development milestone; no packages were installed in Phase 0.

| Concern | Recommendation | Rationale / trade-off |
| --- | --- | --- |
| Import and backend language | Supported Python release, standard-library `csv`, `ipaddress`, exact integers | Direct control over this two-stage source grammar; avoids dataframe type inference as an ingestion contract |
| API and contracts | FastAPI with Pydantic | Typed boundary schemas and OpenAPI; keep source extraction outside route handlers |
| Persistent storage | PostgreSQL | Transactions, run publication, typed IPs, exact counters, structured rare fields, concurrent readers |
| Database access/migrations | Psycopg 3 for bulk import; SQLAlchemy Core/query repositories and Alembic for schema lifecycle | Keep one documented connection/transaction boundary per operation; avoid duplicate ORM representations for all 58 source keys |
| Worker | Separate Python command/process with PostgreSQL run leases | Durable retry without adding Redis/Celery initially; lease/retry logic must be tested |
| Raw evidence | Protected local directory outside Git, behind a storage interface | Simple local operation; backups must include both blobs and database metadata; later replace with private object storage if needed |
| Web client, after ingestion | React + TypeScript + Vite | Static dashboard with typed API client; no SSR requirement demonstrated |
| Validation | Pytest, disposable PostgreSQL integration environment; later browser tests for critical flows | Focus on evidence preservation, retries, query reconciliation, and UI interpretation |
| Local development | Documented Python/Node environments and optional Docker Compose for PostgreSQL | Reproducible setup; avoid treating Docker availability as confirmed |
| Observability | Structured logs, run metrics, request IDs, query timing | Operational visibility without logging whole firewall records |

FastAPI's own guidance distinguishes lightweight background tasks from heavier distributed work. Import durability should therefore live in the separate persisted worker lifecycle, not a request-local task that can disappear when the API restarts. [FastAPI background-task guidance](https://fastapi.tiangolo.com/tutorial/background-tasks/)

Vite documents React/TypeScript scaffolding. Alembic provides versioned migration workflows for SQLAlchemy-based applications. These are capability checks, not an approval of any particular future package version. [Vite guide](https://vite.dev/guide/), [Alembic tutorial](https://alembic.sqlalchemy.org/en/latest/tutorial.html)

### ADR-001: PostgreSQL and a modular backend

**Status:** Proposed. **Date:** 2026-11-26. **Decision owner:** Project owner and implementation team; sign-off not yet recorded.

**Context:** There is no existing stack to preserve. The first source has 100,000 events with sparse metadata and distinct ingestion/query concerns. Correct import and interpretation matter before distributed scale.

| Option | Complexity | Cost burden | Scale fit | Familiarity |
| --- | --- | --- | --- | --- |
| Python + PostgreSQL + separate worker | Moderate: one database plus application processes | One database service and file storage | Appropriate starting point; measure future volume | Team familiarity unknown |
| Embedded DuckDB for the application store | Low for local analysis; more coordination for app/worker writes | Low local operational burden | Strong offline analytical option | Team familiarity unknown |
| Distributed queue + column store + several services | High operational and consistency overhead | More services to operate | Could fit a much larger measured workload | Team familiarity unknown |

**Proposed decision:** Use the first option. PostgreSQL keeps transactional publication, durable jobs, and concurrent API access in one persistence layer. Embedded DuckDB remains a useful optional offline analysis tool; its in-process concurrency model needs deliberate coordination when API and worker are separate writers. [DuckDB concurrency documentation](https://duckdb.org/docs/stable/connect/concurrency)

**Consequences:** Migration and worker-state management are required, and very large analytical workloads may eventually warrant a column store. The initial system avoids an unsupported distributed-scale assumption. Revisit when measured ingest throughput, retention, query latency, concurrency, or operational constraints exceed the tested envelope.

**Follow-up actions:** Record deployment/retention requirements, choose supported pinned versions, implement the source contract and reconciliation tests, and benchmark the first complete import/query path before adding storage or queue services.

## Security, reliability, and operations

These are implementation requirements, not claims that controls already exist.

- Treat uploads and all log strings as untrusted data. Bound decoding, field length, batch memory, and error output. Never execute cell values, evaluate templates from messages, or automatically fetch embedded URLs. Encode strings in HTML; make source links inert until deliberately opened.
- Use server-generated file keys, path containment checks, restrictive file permissions, and least-privilege database roles. Application roles must not gain filesystem/program execution permissions through database import. Use parameterized SQL and client COPY.
- Keep raw data, MACs, hostnames, firewall IDs, and repository audit details private. Exclude source data, secrets, local databases, and diagnostic dumps from Git when scaffolding begins. Sample public fixtures must be synthetic or appropriately de-identified without changing parser edge cases.
- Bind unauthenticated development services to loopback only. Before shared/network deployment, add authenticated sessions/OIDC, server-enforced dataset authorization, and roles such as viewer, importer, reviewer, and administrator. Use TLS and protected secrets there. The initial single namespace is not a claim of tenant isolation.
- Escape spreadsheet-formula prefixes when generating user-facing CSV exports while keeping raw evidence unchanged. Audit sensitive raw downloads and label changes. Do not log entire events or credentials in application logs.
- Use bounded worker leases/retries, explicit terminal failure states, and transactional publication. No partial dataset becomes queryable by default. Preserve rejection reasons, parser versions, and request/run IDs.
- Record parse rate, accepted/rejected/warned counts, source finding count, worker lease age, run duration, disk availability, and query latency. Avoid IP-address metric labels with unbounded cardinality.
- Back up database metadata and original blobs together, verify checksums, and test restoration. Retention duration and deletion policy require project requirements; they cannot be inferred from one export. Do not delete the supplied source in Phase 0.

## Development roadmap and completion gates

| Milestone | Scope | Completion evidence |
| --- | --- | --- |
| **M1: Verified ingestion and query foundation** | Pinned backend scaffold, adapter, field contract, PostgreSQL migrations, raw retention, CLI/worker, minimal dataset/event/quality API, source findings | Full-file controls below, idempotent retry, representative malformed-input tests, exact ID/counter round-trip, documented setup |
| M2: Historical investigation dashboard | Upload/progress UI, dataset coverage, event search, protocol/action/service charts, source-annotation review, metadata observations | UI totals match API/database; null/counter/label semantics visible; cursor pagination and access rules verified |
| M3: Session semantics and reviewable heuristics | Confirm source semantics, carefully scoped session/delta derivation, fan-out/rate heuristics, versioned rule runs, review labels | Boundary/reset tests, evidence links, reviewer feedback, no claims of supervised accuracy from unlabeled data |
| M4: Operational rollout | Auth for shared deployment, backups/restore, retention, monitoring, deployment automation, load tests | Defined operating envelope and measured SLOs; restoration and failure/retry exercises |
| M5: Broader detection evaluation | Uncapped multi-period datasets, independently verified benign/attack labels, leakage-resistant evaluation | Dataset/version/label provenance and appropriate precision/recall analysis; train a model only if evidence supports it |

M1 depends on no frontend work. M2 depends on the stable M1 data/API contract. M3 requires source-counter and annotation provenance confirmation. M4 shared deployment requires authentication and operational requirements. M5 requires new evidence, not just more code.

### Recommended first milestone acceptance criteria

1. Import the source matching SHA-256 `997a297369b58d00aa866d7ecf1dc884e1fc4128153e378d1949d92c0be3e4be`, preserve its bytes, and accept **100,000 events** without silently dropping any of the **58 keys**.
2. Reconcile **zero structurally rejected records**, **one missing-`itime` warning** at source record 1,686, **25 export-annotated findings**, and **30 UTM records**, retaining their separate meanings. Required optionality includes 27,447 ICMP port-null pairs and 778 records without traffic counters.
3. Round-trip `loguid=7427452528846963746`, source session ID `4264881224`, and observed counters above signed 32-bit range exactly. Use typed UTC event-time filtering over the measured 2024-10-18 23:34:57Z–2024-10-19 11:46:24Z coverage.
4. Reconcile protocol counts (TCP 66,357; ICMP 27,447; UDP 6,196), all ten action counts, 17 distinct source IPs, and 15,530 distinct destination IPs through the database and API.
5. Reimporting identical bytes, retrying after a simulated worker failure, and repeating source-finding projection leave event and finding counts unchanged. A failed run is not published.
6. Test quoted commas, first-`=` splitting, unknown fields, duplicate keys, missing optional fields, invalid numeric/IP/port values, broken record boundaries, and source/schema-version changes with small meaningful fixtures. Integration tests use PostgreSQL for actual type/transaction behavior.
7. Provide minimal health, dataset, run, event, quality, and finding query paths with stable pagination and documented metric semantics. Do not expose a generic “attack probability” or unverified bandwidth total.
8. Record full import time, peak worker memory, stored size, and representative filtered/aggregate query latency on a documented machine. Establish performance targets from those measurements and deployment needs; Phase 0 provides no performance guarantee.

M1 is the recommended next development step. These documents define its scope but do not implement it.
