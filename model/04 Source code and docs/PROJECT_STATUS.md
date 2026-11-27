# Project status

Updated 2026-11-26 (Asia/Bangkok). Phases 0 through 3 are complete.

## Phase 3 implementation

The primary Network Explorer is a React, TypeScript, and Cytoscape.js workspace backed by a read-only local graph API. The initial map and every expansion use the actual processed firewall records. The explorer supports asset search, recursive neighbor loading, focus, breadcrumbs, group collapse, responsive inspection, and directed accepted path tracing.

| Deliverable | Location |
| --- | --- |
| Interactive map and exploration controls | [Explorer workspace](explorer/src/main.tsx), [Cytoscape canvas](explorer/src/GraphCanvas.tsx) |
| Asset and edge inspection | [Inspector](explorer/src/Inspector.tsx) |
| Graph API and local server | [netscope/explorer.py](netscope/explorer.py) |
| Browser interaction tests | [Explorer tests](explorer/tests/explorer.spec.ts), [synthetic fixture server](tests/run_explorer_fixture.py) |
| Build and run instructions | [README.md](README.md#interactive-network-explorer) |

The initial real-data window contains 7,373 assets, 8,548 accepted observations, and one source-flagged asset. The map starts with 17 assets and 16 edges. The first expansion loads 33 assets and 32 edges. Denied attempts use a separate visual style, retain their evidence, and stay outside path traversal. The actual export lacks authoritative User, Server, IoT, and critical asset assignments. The explorer uses observed scope groups and accepts optional inventory for those assignments.

The production build passed TypeScript checking. Five Chrome interaction tests passed, including a real-data rendering and expansion test and four synthetic-data flows covering recursive navigation, focus, filters, groups, edge evidence, mobile layout, and successful and blocked path queries. The Phase 1 and Phase 2 Python regression tests also passed.

## Phase 2 implementation

NetScope now builds directed NetworkX graphs from the processed Phase 1 SQLite database. Graph nodes carry observed or supplied asset metadata and window-specific behavioral features. Traversable edges represent explicit accepted traffic. Denied attempts retain their own directed pair, metadata, and event IDs outside the graph. The engine supports time windows, directional filters, network zones, disconnected components, isolates, and baseline comparison. Usage is documented in [README.md](README.md#network-graph-engine).

| Deliverable | Location |
| --- | --- |
| Graph construction and time-window querying | [netscope/graph/engine.py](netscope/graph/engine.py), [graph CLI](netscope/graph/__main__.py) |
| Graph query, node, and edge models | [netscope/graph/models.py](netscope/graph/models.py) |
| Degree, PageRank, betweenness, components, and communities | [netscope/graph/analytics.py](netscope/graph/analytics.py) |
| Synthetic fixture and automated tests | [tests/fixtures/synthetic_graph.jsonl](tests/fixtures/synthetic_graph.jsonl), [tests/test_graph.py](tests/test_graph.py) |
| Real processed graph export | `outputs/phase2/windows.jsonl` |

The real run queried 148 five-minute windows, including 54 with observed records. It produced **16,533 directed accepted edges** containing **20,323 accepted observations** and **four denied pairs across windows** containing **seven denied observations**. It recorded 18,760 node memberships across windows, of which 2,196 were isolated, and returned communities for 50 windows. The baseline identified 15,250 accepted edges as new within the available lookback. Zone classification remains unknown in the real export because it lacks authoritative mappings.

An independent SQLite grouping matched each exported accepted edge and denied pair, including direction, observation counts, and snapshot maxima. Every accepted and denied event ID appeared once in its own output. A separate 15-minute query combining destination subnet, port, protocol, and service matched SQLite's 1,838 accepted observations. All 18 automated tests passed, including eight graph tests with synthetic data. The synthetic cases cover isolated assets, denied attempts, filters, zone mappings, analytics, and historical comparison.

Graph analytics use accepted topology. Betweenness is sampled on larger graphs by default, with exact mode available. Communities use an undirected projection of accepted observations. AI models and frontend visualization remain pending.

## Phase 1 implementation

NetScope now has a local firewall log pipeline with byte-for-byte source archives, typed SQLite events, quarantine evidence, accepted and denied traffic views, and windowed node and edge features. The command and data contract are documented in [README.md](README.md).

| Deliverable | Location |
| --- | --- |
| CLI, adapters, and ingestion | [netscope/__main__.py](netscope/__main__.py), [netscope/adapters.py](netscope/adapters.py), [netscope/pipeline.py](netscope/pipeline.py) |
| Normalized model and evidence schema | [netscope/model.py](netscope/model.py), [netscope/storage.py](netscope/storage.py) |
| Asset classification and behavioral features | [netscope/classification.py](netscope/classification.py), [netscope/features.py](netscope/features.py) |
| Real-file quality assessment | [DATA_QUALITY_REPORT.md](DATA_QUALITY_REPORT.md) |
| Synthetic unit and integration tests | [tests/test_pipeline.py](tests/test_pipeline.py) |

The real export produced 100,000 normalized records and 25 source-annotated findings. Explicit forward accepts accounted for 20,323 observations and explicit denies for seven. One row retained a warning for missing `itime`. The JSON adapters and mapped-zone behavior were tested using synthetic data because the attached source is CSV and supplies no authoritative zone mapping.

Phase 1 uses SQLite for a self-contained local batch. PostgreSQL and the query API described in the proposed architecture remain future work. The byte features expose reported snapshot maxima and contributing observation counts. Reliable transferred-byte totals and unique session accounting still depend on confirmed source semantics. Graph AI and dashboard development remain pending.

## Phase 0 baseline

At the start of Phase 0, NetScope was an initialized, empty Git repository. The following sections retain the repository observations, dataset assessment, risks, and initial roadmap from that audit.

## Repository audit

Inspected workspace: `/Users/chalermsak/Documents/ChatGPT/NetScope`.

Initial structure:

```text
NetScope/
└── .git/
```

| Check | Evidence and result |
| --- | --- |
| Visible and hidden workspace entries | `ls -la` showed only `.git` besides directory markers |
| File inventory | `rg --files` found no application, manifest, documentation, or dataset files |
| Git state | `git status --short --branch`: `No commits yet on master` |
| Tracked files | `git ls-files --stage`: no entries |
| Commit history | `git log --all -5 --oneline`: no commits |
| Remote configuration | Zero configured Git remotes |
| Local repository instructions | No `AGENTS.md` found at the workspace or inspected ancestor locations |
| Git hooks | Sample hook files only; no application implementation inferred from Git scaffolding |

The Git metadata includes ordinary configuration, sample hooks, and internal tool capture metadata. Those are not source modules or evidence of an existing product. No branches were created, no commits were made, and no remote was contacted during this phase.

### Frameworks, dependencies, and modules

| Area | Existing state | Implication |
| --- | --- | --- |
| Frontend | Absent | No routes, UI components, state management, styles, or design system to reuse |
| Backend/API | Absent | No server, validation layer, auth, service modules, or endpoint contracts |
| Ingestion | Absent | No dataset discovery, parser, normalization, quality pipeline, or worker |
| Database | Absent | No schema, migrations, data access, indexes, or configured application database |
| Analytics/detection | Absent | No aggregations, session reconstruction, rules, features, models, or evaluation |
| Dependency management | No package/requirements manifests or lockfiles | There is no established language/framework choice or dependency tree to audit |
| Tests/CI | Absent | No tests or existing checks can be run; test status is not a passing application build |
| Infrastructure | Absent | No deployment, container, environment template, backup, monitoring, or secret-management configuration |
| Documentation | Absent at audit start | This phase establishes the initial evidence and proposed design |

No reusable application components and no partial/stub implementations were found. Implementation gaps are whole capabilities to build. There is no basis to report dependency vulnerabilities, code coverage percentages, outdated packages, or runtime compatibility as measured repository findings. The audit runtime's tools are not project dependencies.

### Current architecture

```text
Empty repository                    One external source export
(no application runtime)             (not imported into an application)
```

No application execution path, module dependencies, database integration, data flow, API, or security boundary is implemented. [ARCHITECTURE.md](ARCHITECTURE.md) describes the proposed target and clearly distinguishes it from the current state.

## Dataset audit

One attached file was audited in full at the user-supplied external path. No application data ingestion was performed. Raw data stayed outside the repository. Full measurements, schema, source identity/hash, distributions, evidence locations, limitations, and reproduction steps are in [DATASET_AUDIT.md](DATASET_AUDIT.md).

| Measured control | Result |
| --- | --- |
| Size and records | 96,326,964 bytes; 100,000 data rows |
| Physical vs. logical schema | 61 CSV slots; six named headers; 58 embedded field keys |
| Event-time coverage | 2024-10-18 23:34:57Z to 2024-10-19 11:46:24Z, about 12 hours |
| Filename coverage | Advertises a week; actual observations do not cover that week |
| Source/destination IPs | 17 / 15,530 distinct; all observed values IPv4 |
| Dominant source | `10.1.55.151`: 99,896 records (99.896%) |
| Protocols | TCP 66,357; ICMP 27,447; UDP 6,196 |
| Event classes | 99,970 traffic; 18 UTM anomaly; 12 UTM application-control |
| Threat annotations | 25: 10 `icmp_sweep`, 8 `icmp_src_session`, 7 `Policy Violation` |
| Attack ground truth | No independent analyst verification or explicit benign labels supplied |
| Structural parsing / IP / port / MAC failures | Zero under documented checks |
| Missing optional timestamp | One `itime`, source record 1,686 |
| Counter missingness | 778 events lack packet/byte/duration counters; not equivalent to zero |
| Duplicates | Zero exact, decoded-row, or tested canonical-content duplicates |
| Session observations | Repeated observations and increasing reported counters; row counts are not connection counts |

Primary profiling used strict CSV parsing and exact integer checks. An independent pandas C-parser pass confirmed core totals, all field-presence counts, distributions, timestamp extrema, ID uniqueness, and threat-annotation count. This validates the audit measurements, not an application that has yet to be built.

## Risk and implementation-gap register

Priority describes order of work, not a claim of active exploitation. Effort is a planning estimate (small = focused task, medium = several connected tasks, large = new capability); timelines depend on team and environment. All items below remain open for implementation or evidence gathering.

| ID | Priority | Risk or gap | Technical impact | Next response | Effort |
| --- | --- | --- | --- | --- | --- |
| R1 | P0 | Sparse key/value data under mostly blank headers | Conventional dictionary ingestion can lose most fields | Versioned two-stage adapter and full-field reconciliation in M1 | Medium |
| R2 | P0 | No application/data contract or persistence | No reproducible product foundation | CLI/worker, typed model, PostgreSQL migrations, minimal query API in M1 | Large |
| R3 | P0 | No verified full attack/benign labels | Invalid classifier evaluation or false attack claims | Preserve source annotations separately; keep unlabeled rows unknown; obtain independent reviews | Medium plus external evidence |
| R4 | P0 | Counter snapshots and repeated session observations | Double-counted volume or connections | Preserve events, avoid unverified totals, confirm semantics before M3 session derivation | Medium plus external evidence |
| R5 | P1 | Only ~12 hours and exactly 100,000 rows despite week filename | Incomplete coverage and selection bias | Obtain export query/limit and uncapped broader periods | Small code effort; external dependency |
| R6 | P1 | One source dominates 99.896% of observations | Weak generalization and unstable baselines | Explicit coverage limits; source/time-separated broader evaluation | Medium plus new data |
| R7 | P1 | Large numeric identifiers and byte/session values | Precision loss in JS/float or 32-bit overflow | Text IDs, exact integers, BIGINT counters, explicit API serialization and round-trip tests | Small |
| R8 | P1 | Event-specific nulls and missing `itime` | False zero metrics or dropped valid ICMP/UTM events | Event-aware optionality and quality flags in M1 | Small |
| R9 | P1 | Uncertain host/OS/MAC enrichment | Incorrect inventory, ownership, or vulnerability conclusions | Evidence-based asset observations; obtain CMDB/context | Medium plus external evidence |
| R10 | P1 | No secure upload/access boundaries | Untrusted file/text handling and private-data exposure when an app is built | Resource limits, safe storage, no execution/auto-fetch; auth before shared access | Medium |
| R11 | P1 | No tests, CI, recovery, or backup path | Undetected import regressions or unrecoverable state | Focused parser/integration checks in M1; restore and deployment checks in M4 | Medium |
| R12 | P2 | No retention, workload, hardware, or SLO requirements | Premature storage complexity or unsupported performance promises | Benchmark M1 and document deployment requirements | Small discovery, variable implementation |

The repository has no existing code, dependency, or refactoring debt to score. The register tracks greenfield gaps and evidence risks. Documentation records them but does not close them.

## Proposed implementation roadmap

The stack, module graph, flow, database entities, API routes, security requirements, and detailed completion gates are in [ARCHITECTURE.md](ARCHITECTURE.md).

1. **M1 — Verified ingestion and query foundation.** Establish supported pinned backend dependencies, typed schema/migrations, protected raw retention, a streaming adapter, durable run lifecycle, minimal event/quality/finding queries, and meaningful reconciliation/retry tests.
2. **M2 — Historical investigation dashboard.** Build upload/progress, actual-coverage displays, filtered events, source/protocol/service/action summaries, and source-annotation review against M1's stable contract.
3. **M3 — Confirmed session semantics and reviewable heuristics.** Validate source-counter meaning, derive cautious session/delta views, add versioned evidence-linked rules and separate human review labels.
4. **M4 — Operational rollout.** Resolve shared-deployment auth, backups/restore, retention, monitoring, deployment automation, and measured capacity requirements.
5. **M5 — Detection evaluation using broader verified data.** Collect representative periods and independently reviewed labels before claiming classifier performance or introducing supervised models.

## Phase 0 milestone recommendation

**Build M1: an idempotent, evidence-preserving import and query foundation for the actual attached format.**

Its first end-to-end demonstration should import the checksum-identified file, expose 100,000 events and 25 source-annotated findings, preserve all 58 keys, report one missing-`itime` warning and zero structural rejections, and return matching source/protocol/action counts through the API. An interrupted import and a repeated upload must not create extra events or findings. No partially imported run should become the active dataset.

Before adding dashboards or detectors, demonstrate exact preservation of large IDs/counters, correct ICMP null handling, typed event-time filtering, and explicit treatment of unlabeled data. Record performance on the actual target machine rather than asserting a throughput target from this audit.

M1 can proceed with available evidence. Counter interpretation, authoritative asset mapping, uncapped export coverage, and adjudicated labels are dependencies for later capabilities, not reasons to block development of the import foundation.

## Phase 0 deliverables and change boundary

| Deliverable | Content | Status |
| --- | --- | --- |
| [DATASET_AUDIT.md](DATASET_AUDIT.md) | Full-file schema, quality, distributions, annotation limits, source identity and reproducibility | Complete |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Proposed system, modules, data flow, database, API, stack trade-offs, roadmap and acceptance gates | Complete |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Repository findings, implementation gaps, risk register, milestone recommendation | Complete |

Only these three Markdown files were added to the working directory. No application code was added or changed, dependencies installed, database provisioned, firewall contacted, source data rewritten, or application tests claimed. Temporary profiling tools were kept outside the repository and are not application implementation.

Repository and dataset observations are measured evidence. Future module names, APIs, schema entities, stack choices, limits, and milestone gates are proposals. Outstanding operational and source-semantic questions remain explicit; no missing source facts were invented.
