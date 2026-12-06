# Ikshaka System Architecture

**Status:** Planning Baseline (`2026-12-06`, Zero Application Code)  
**Architectural Style:** Hexagonal (Ports & Adapters) Rust Core with Process/Wire-Isolated Telemetry & AI Sidecars  
**Frontend Constraint:** Strictly Native Rust GUI (`iced 0.14.0`) + TUI (`ratatui 0.30.2`) rendering OpenUI Lang (`openui-lang 0.1.1`) — zero Electron, zero webview, zero HTML/CSS runtime.

---

## 1. Architectural Principles & Hexagonal Boundaries

Ikshaka separates domain truth from volatile external protocols, licenses, and model runtimes:

1. **Pure Domain Core (`ikshaka-core`):** Contains canonical schemas (`EventEnvelope`, `EntityGraph`, `TriageVerdict`, `ApprovalTicket`, `ChatboardPost`), port interface specifications, and state machines with zero network, filesystem, UI, or Python sidecar dependencies.
2. **Process & Wire License Isolation:**
   - **Velociraptor (`AGPL-3.0`)** communicates exclusively across a network protobuf boundary (`api/proto/api.proto` over `tonic 0.14.9` mTLS `:8001`). Zero Go/AGPL source or library linkage enters Rust.
   - **Suricata (`GPL-2.0`)** runs strictly as an external OS process/appliance emitting EVE JSON (`unix_stream`, file, or `redis 1.8.3`). Zero `libsuricata` linkage.
   - **Zeek (`BSD-3-Clause`)** runs as an external sensor process emitting JSON logs, ZeroMQ, or `Cluster::listen_websocket()` (`tokio-tungstenite 0.30.0`), optional on Windows.
   - **Kev (`Apache-2.0`, `Python >=3.12,<3.14`)**, **SemIf-OpenJev (`MIT` code + `Apache-2.0` frozen stock weights, `Python 3.10–3.13`, `torch==2.10.0`, `transformers==5.17.0` behind Ikshaka's HTTP/UDS adapter on `127.0.0.1:8010` or `0600` UDS with `SEMIF_API_KEY` wrapping `semif_phase1`)**, and **Hermes Agent (`MIT`, `Python 3.14`)** run in strictly isolated `uv` virtualenvs/sandboxes (`.venv-kev`, `.venv-semif`, `.venv-hermes`) over HTTP/UDS (`/v1/systemone`) and stdio ACP JSON-RPC (`agent-client-protocol 5.6.1`) respectively.
3. **Failure-Sensitive Durability:** Containment decisions, human approvals, and Stage 1→2 escalations use a persisted `redb 5.0.1` outbox and `rusqlite 0.43.0` (WAL) ledger with idempotency keys and rollback/compensation metadata.
4. **Fail-Closed Autonomy:** No dynamic skill, MCP server, package, or high-blast-radius containment executes without either explicit policy authorization or a signed Stage 3 `ApprovalTicket`.

```mermaid
flowchart LR
    subgraph External["External Sensors & Sidecars (Isolated Processes)"]
        VEL["Velociraptor v0.77.4\n(AGPL-3.0, mTLS gRPC :8001)"]
        SUR["Suricata 8.0.8\n(GPL-2.0, EVE unix_stream/Redis)"]
        ZEEK["Zeek 8.x/9.0\n(JSON / WS / ZeroMQ)"]
        OTEL["OTLP Producers\n(gRPC :4317 / HTTP :4318)"]
        KEV["Stage 1 Local Kev\n(127.0.0.1:8009 /v1/systemone)"]
        SEMIF["Stage 1 Local SemIf-OpenJev\n(127.0.0.1:8010 or 0600 UDS)"]
        JEV["Stage 1 Cloud Jev\n(api.typesafe.ai/v1/systemone)"]
        HERMES["Stage 2 Agent\nHermes v0.23.6 (hermes acp)\nIsolated Python 3.14 Sandbox"]
        RSS["Threat-Intel RSS/Atom\nCISA KEV / NVD / MISP"]
    end

    subgraph Core["Ikshaka Rust Hexagonal Core & Adapters (ikshakad)"]
        ING["ikshaka-ingest\nNormalization & PII Scrub"]
        BUS["ikshaka-bus\nBounded Channels + redb Outbox"]
        GRAPH["ikshaka-graph\npetgraph Sliding EntityGraph"]
        TRIAGE["ikshaka-triage\nDeterministic Filter + System 1 Client"]
        CHAT["ikshaka-chatboard\nfeed-rs + Stage 1-2 Dialogue"]
        INV["ikshaka-investigate\nACP Host + rmcp + Browser Proxy"]
        POL["ikshaka-policy\nApprovalGate + KillSwitch + Autonomy"]
        STOR["ikshaka-storage\nSQLite + redb + DuckDB + LanceDB + Blobs"]
    end

    subgraph Stage3["Stage 3 Native Rust Oversight (ikshaka)"]
        UICORE["ikshaka-ui-core\nopenui-lang + LibrarySpec + Media"]
        GUI["ikshaka-gui\niced 0.14.0 + ashpd/reis + quinn"]
        TUI["ikshaka-tui\nratatui 0.30.2 + ratatui-image"]
    end

    VEL & SUR & ZEEK & OTEL --> ING
    ING --> BUS
    BUS --> GRAPH --> TRIAGE
    TRIAGE <--> KEV
    TRIAGE <--> SEMIF
    TRIAGE <--> JEV
    TRIAGE -->|Escalate| BUS
    BUS --> INV
    RSS --> CHAT
    TRIAGE <--> CHAT
    INV <--> CHAT
    INV <--> HERMES
    INV <--> POL
    TRIAGE --> POL
    BUS & CHAT & POL & INV --> STOR
    BUS & CHAT & POL & INV --> UICORE
    UICORE --> GUI & TUI
    GUI & TUI -->|Approval / Multimodal / Kill-Switch| POL
```

---

## 2. Planned Cargo Workspace & Acyclic Crate DAG

The planned workspace comprises **12 library crates** and **2 binary targets** (**14** workspace crates total: `ikshakad` daemon + `ikshaka` CLI/TUI/GUI client). Dependencies form a strict directed acyclic graph (DAG):

| Crate / Binary | Role & Responsibility | Allowed Internal Dependencies | Primary External Crates (`2026-12-06` Pins) |
|---|---|---|---|
| `ikshaka-core` | Pure domain schemas (`EventEnvelope`, `EntityRef`, `ApprovalTicket`, `ChatboardPost`, `DiagnosticBundleRequest`, `DiagnosticManifest`, `DiagnosticSummary`), **12** port contracts (including `DiagnosticExporter`), error taxonomy | *(none)* | `serde 1.0.229`, `serde_json 1.0.154`, `uuid 1.29.3`, `chrono 0.4.45`, `thiserror 2.0.21` |
| `ikshaka-bus` | Bounded multi-priority `tokio` channels, backpressure shedding, `redb` durable escalation/command outbox | `ikshaka-core` | `tokio 1.54.1`, `redb 5.0.1`, `bytes 1.12.2`, `tracing 0.1.44` |
| `ikshaka-storage` | Tiered persistence: operational SQLite WAL + FTS5, `redb` offsets, DuckDB/Arrow analytics, LanceDB IoC vectors, `zstd`+`sha2` blob vault, OS keyring | `ikshaka-core` | `rusqlite 0.43.0`, `redb 5.0.1`, `duckdb 1.20001.0`, `arrow 60.2.0`, `lancedb 0.42.1`, `zstd 0.14.5`, `sha2 0.11.3`, `keyring 4.2.0` |
| `ikshaka-policy` | Autonomy matrix, `ApprovalGate`, instant `AtomicBool` `KillSwitch`, OpenUI `Effect` filter, domain allowlist & PII scrubber, `DiagnosticScrubber`, `DiagnosticBundleBuilder` (offline `.tar.gz`/`.zip`, byte caps), pre-filled issue URL guard (`<= 2,000` bytes) | `ikshaka-core`, `ikshaka-storage` | `tokio 1.54.1`, `zeroize 1.9.2`, `sha2 0.11.3`, `tracing 0.1.44`, `flate2 1.1.11`, `tar 0.4.46`, `zip 9.9.0` (`default-features = false, features = ["deflate-flate2"]`), `url 2.5.9` |
| `ikshaka-ingest` | Modular adapters for Velociraptor, Suricata, Zeek, OTLP, and custom JSONL/syslog; timestamp skew & `EventEnvelope` v1 normalizer | `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, `ikshaka-storage` | `tonic 0.14.9`, `prost 0.14.6`, `opentelemetry-proto 0.33.1`, `tokio-tungstenite 0.30.0`, `redis 1.8.3`, `notify 9.0.0`, `rustls 0.23.48` |
| `ikshaka-graph` | Sliding-window `EntityGraph` builder (`host`, `ip`, `proc`, `user`, `file`), structural & temporal anomaly scoring | `ikshaka-core` | `petgraph 0.8.3` |
| `ikshaka-triage` | Stage 1 fast triage: deterministic rule/dedup pre-filter, subgraph window serializer, `POST /v1/systemone` client (`Kev`, `SemIf-OpenJev` sidecar, `Jev`) & capability routing (`noul`/`choice<=16` vs `score`/`box`), verdict emitter | `ikshaka-core`, `ikshaka-bus`, `ikshaka-graph`, `ikshaka-policy`, `ikshaka-chatboard` | `reqwest 0.13.5`, `systemone 0.2.0` / `typesafe-systemone 0.2.0`, `tokio 1.54.1` |
| `ikshaka-chatboard` | Shared Stage 1–2 RSS threat-intel hub: feed polling, IoC extraction, cross-agent dialogue channel, human note injection | `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage` | `feed-rs 3.1.0`, `reqwest 0.13.5`, `tokio 1.54.1` |
| `ikshaka-investigate` | Stage 2 deep investigator: `hermes acp` process/sandbox supervisor, ACP `request_permission` bridge, `rmcp` MCP host, gated browser proxy | `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, `ikshaka-chatboard`, `ikshaka-storage` | `agent-client-protocol 5.6.1`, `agent-client-protocol-schema 1.22.0`, `rmcp 3.12.1`, `tokio 1.54.1` |
| `ikshaka-ui-core` | OpenUI Lang streaming parser & `LibrarySpec` prompt generator, `Effect` policy adapter, dynamic `EntityGraph` layout solver, multimodal decoder (image/video/file), `DiagnosticPreview` view-model & pre-filled GitHub Issue URL builder (`url 2.5.9` via `ikshaka-policy` `@OpenUrl` gate) | `ikshaka-core`, `ikshaka-policy`, `ikshaka-storage` | `openui-lang 0.1.1`, `everruns-openui 0.17.26`, `image 0.25.10`, `gstreamer 0.25.4`, `gstreamer-video 0.25.4`, `gstreamer-app 0.25.2`, `petgraph 0.8.3` |
| `ikshaka-gui` | Native desktop workstation (GUI) + Wayland/XDG portal capture + QUIC remote daemon client | `ikshaka-core`, `ikshaka-ui-core`, `ikshaka-policy` | `iced 0.14.0` (`canvas`, `image`, `svg`, `markdown`, `tokio`), `quinn 0.11.12`, `rustls 0.23.48`, `ashpd 0.14.3`, `reis 0.7.1` |
| `ikshaka-tui` | Native SSH-ready terminal workspace (TUI) with Kitty/Sixel/halfblock image/keyframe rendering & vector graph canvas | `ikshaka-core`, `ikshaka-ui-core`, `ikshaka-policy` | `ratatui 0.30.2`, `crossterm 0.29.0`, `ratatui-image 12.0.0` (`default-features = false`), `quinn 0.11.12` |
| `ikshaka-daemon` *(bin: `ikshakad`)* | Headless orchestrator daemon wiring ingestion, Stage 1, Stage 2, Chatboard, Storage, Policy (incl. bounded in-memory `tracing` ring buffer for opt-in diagnostic capture), and QUIC/axum control endpoints | All non-UI library crates + `ikshaka-ui-core` | `tokio 1.54.1`, `quinn 0.11.12`, `axum 0.8.9`, `clap 4.6.10`, `tracing-subscriber 0.3.23` |
| `ikshaka-cli` *(bin: `ikshaka`)* | Unified operator binary launching native GUI (`iced`), TUI (`ratatui`), local attach, headless CLI/status commands, or offline `ikshaka diag export` (works even when `ikshakad` is down) | `ikshaka-core`, `ikshaka-policy`, `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui` | `clap 4.6.10`, `quinn 0.11.12`, `tokio 1.54.1` |

### Port Contracts Matrix

| Port Name (Defined in `ikshaka-core`) | Primary Inputs | Primary Outputs | Invariants | Failure Mode & Handling |
|---|---|---|---|---|
| `TelemetrySource` | Sensor config, mTLS/credentials handle | Stream of raw normalized `EventEnvelope` batches | Non-blocking async pull/push; monotonic ingest cursor persisted in `redb` | Sensor disconnect triggers exponential backoff + `SourceDegraded` status event; never panics daemon |
| `EventBus` | Prioritized `BusMessage` (`CriticalAlert`, `Escalation`, `Telemetry`, `UiDelta`) | Bounded per-consumer channel receivers | High-priority alerts/kill-switch messages never dropped behind low-severity telemetry | Bounded queue full triggers severity-tiered shedding + counter metric |
| `EntityGraphEngine` | `EventEnvelope` stream + query viewport/root entity | Updated `EntityGraph` snapshot + anomaly score vector | Bounded sliding window (time + max nodes/edges) prevents unbounded RAM growth | Window overflow evicts oldest low-degree benign nodes first |
| `System1Classifier` | Condensed incident JSON window (`<=4,000` tokens for `SemIf-OpenJev` fail-closed no-truncation, `<=6k` `Kev<=9B`, `<=48k` `Kev-27B`/`Jev`) + question list (`noul` / `choice<=16` for `SemIf`) | Calibrated `TriageVerdict` (`Benign`, `ImmediateContainment`, `EscalateStage2`) | Enforces model's validated context cap & primitive support before HTTP/UDS dispatch; `SemIf` injects `"insufficient"` option + offline `calibrate.py` scaling + `petgraph` floors; rejects `score`/`box` on `SemIf` (`HTTP 422`) | Timeout / HTTP 5xx / 422 fails safe by escalating ambiguous high-severity clusters to Stage 2 or human queue |
| `DeepAgentSession` | Escalation bundle + RSS context + multimodal artifact refs | Streaming `AgentMessageChunk`, OpenUI chunks, tool calls, permission requests | Always runs inside isolated sandbox with read-only skills/config mounts | Crash or timeout logs forensic checkpoint to SQLite + alerts Stage 3 |
| `ChatboardHub` | Feed items (`feed-rs`), Stage 1 IoC notices, Stage 2 hypotheses, human notes | Deduplicated `ChatboardPost` stream + FTS5 search results | Immutable timestamped append log; provenance tag (`rss`, `stage1`, `stage2`, `human`) mandatory | Feed fetch error degrades individual feed status without halting agent collaboration |
| `ApprovalGate` | `ApprovalRequest` (tool/MCP/skill/containment/egress/OpenUI `Mutation`) | Signed `ApprovalTicket` (`AllowOnce`, `AllowScopedSession`, `Deny`) | Blocks caller synchronously until human decision or timeout/kill-switch | Timeout defaults strictly to **Deny** |
| `KillSwitch` | Human hotkey/UI trigger (`KillTriggerSource`) | Global `AtomicBool` flip + broadcast `HaltSignal` | Lock-free read (`SeqCst`/`Acquire`) on every containment/tool dispatch path | Cannot be cleared by Stage 1 or Stage 2; requires explicit human reset |
| `OpenUiRenderer` | Streaming OpenUI Lang text + `LibrarySpec` + live data queries | Native `iced` or `ratatui` widget tree + filtered `Effect` list | Zero HTML/JS execution; all `Mutation`/`@Run`/`@OpenUrl` pass through `ikshaka-policy` | Malformed OpenUI chunk falls back to safe raw Markdown/JSON text view |
| `MediaAnalyzer` | Raw file path / byte stream (image, video, PCAP, binary, document) | `ArtifactManifest` (MIME/magic, SHA-256, extracted keyframes/metadata, bounded preview) | Bounded decode memory/frame caps; zero arbitrary code execution on untrusted files | Corrupt/unsupported format still yields safe SHA-256 + bounded hex/strings summary |
| `ArtifactVault` | Raw bytes / media blob + retention class | Content-addressed `ArtifactId` (`sha256:...`) + compressed storage handle | Immutable write-once content addressing (`zstd 0.14.5` + `sha2 0.11.3`) | Disk watermark triggers retention policy warning before refusing non-critical raw telemetry |
| `DiagnosticExporter` | `DiagnosticBundleRequest` (per-report `include_verbose_logs: bool` default `false`, format `.tar.gz`/`.zip`, sanitized `system_summary`, optional bounded `tracing` ring buffer) | `DiagnosticPreview` (file list, byte sizes, `redaction_counts`, scrubbed log lines, pre-filled GitHub Issue URL `<= 2,000` bytes) + local archive `ikshaka-diag-<timestamp>.tar.gz`/`.zip` | **Zero** `api.github.com` calls; **zero** GitHub tokens in `keyring`/config/env; `include_verbose_logs` defaults `false` per report (never persisted globally); dual-pass `DiagnosticScrubber` + `ArtifactVault`/`raw_ref` exclusion; caps `<= 2 MiB` uncompressed / `<= 512 KiB` compressed (drop oldest log lines first + `truncated: true`); mandatory user preview before write or `@OpenUrl` | Oversize/unredacted payload fails closed; unreachable `ikshakad` falls back to local `ikshaka` offline export; SSH TUI displays copyable URL + local path fallback |

---

## 3. Canonical Security Event Schema (`EventEnvelope` v1)

Because OpenTelemetry `security-rule` semantic conventions (`v1.45.0`) remain `stability: development`, and Velociraptor/Suricata/Zeek emit incompatible native payloads, `ikshaka-ingest` normalizes every inbound record into a versioned internal **`EventEnvelope` v1**:

| Field | Type / Format | Required | Purpose & Normalization Rule |
|---|---|---|---|
| `event_id` | UUIDv7 string | Yes | Time-ordered unique identifier generated at ingest for deterministic sorting & idempotency |
| `schema_version` | Integer (`1`) | Yes | Explicit schema evolution tag |
| `ingest_ts` | RFC 3339 UTC timestamp | Yes | Daemon clock at normalization |
| `source_ts` | RFC 3339 UTC timestamp | Yes | Sensor timestamp; clock skew >`5s` flagged in `quality_flags` without rejecting event |
| `source_kind` | Enum (`velociraptor \| suricata \| zeek \| otel \| custom`) | Yes | Origin adapter identifier |
| `source_instance` | String | Yes | Sensor host/cluster name (e.g., `zeek-dmz-01`) |
| `host_id` | String | Conditional | Canonical endpoint identifier (`client_id` or `host.id`) |
| `tenant_scope` | String | Yes | Environment/network enclave boundary (`prod-corp`, `dmz`, `lab`) |
| `severity` | Enum (`info \| low \| medium \| high \| critical`) | Yes | Unified 5-tier severity mapped from Suricata priority / Zeek notice / OTel severity |
| `confidence` | Float (`0.0..=1.0`) | Yes | Source reliability / rule fidelity weight |
| `entities` | Array of `EntityRef` (`kind`, `id`, `label`, `attributes`) | Yes | Typed graph vertices (`Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`, `Rule`) |
| `network_tuple` | Optional struct (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `flow_id`) | No | Normalized 5-tuple + flow correlation ID |
| `process_ctx` | Optional struct (`pid`, `ppid`, `exe`, `cmdline`, `uid`, `sha256`) | No | Normalized endpoint process metadata |
| `mitre_tactics` | Array of strings | No | Optional ATT&CK technique/tactic tags |
| `raw_ref` | Optional `ArtifactId` (`sha256:...`) | No | Content-addressed pointer to full raw payload in `ikshaka-storage` |
| `trace_id` / `span_id` | Hex strings | No | OTLP / cross-stage distributed correlation IDs |
| `redaction_state` | Enum (`raw_local \| pii_scrubbed`) | Yes | Indicates whether `ikshaka-policy` PII/secret scrubber ran prior to Hybrid cloud egress |
| `integrity_sha256` | 64-char hex digest | Yes | Digest over canonical serialized envelope for tamper-evident audit trails |

**Normalization & Hybrid Redaction Rules:**
- **Timestamp Skew:** Preserve raw `source_ts` alongside `ingest_ts`; mark skewed events `clock_skew_warn` so Stage 1 graph windows use `ingest_ts` for ordering while retaining `source_ts` for forensics.
- **PII / Secret Scrubbing Hook:** Before any `EventEnvelope` or Stage 1 window leaves an on-prem perimeter in **Hybrid** mode (e.g., to TypeSafe Jev or a cloud LLM), `ikshaka-policy` strips bearer tokens, private keys, password fields, and configurable PII patterns, marking `redaction_state = pii_scrubbed` and recording a local mapping table only on-prem.

---

## 4. Event Bus & Tiered Storage Architecture

### 4.1 Internal Event Bus (`ikshaka-bus`)
- **Bounded Channel Topology:** Uses separate bounded `tokio::sync::mpsc` queues per stage (`ingest -> graph/triage`, `triage -> investigate`, `any -> policy/audit`) and a `tokio::sync::broadcast` bus for Stage 3 live UI subscribers.
- **Priority Backpressure Policy (Never OOM):**
  - **Tier P0 (Never Drop):** Kill-switch signals, `ApprovalRequest`/`ApprovalTicket`, `critical`/`high` alerts, and Stage 1→2 escalations.
  - **Tier P1 (Coalesce/Spill):** `medium` alerts spill to a bounded `redb 5.0.1` WAL queue on disk if RAM channels hit 80% capacity.
  - **Tier P2 (Sample/Drop):** `info`/`low` baseline telemetry (e.g., high-volume `conn.log` or OTel metrics) is deterministically sampled/dropped first under overload, emitting an explicit `TelemetryShed` warning to Stage 3.
- **Durable Outbox (`redb 5.0.1`):** Stage 1→2 escalations and containment commands are written atomically to `redb` before dispatch and acknowledged only upon completion, guaranteeing crash-safe idempotent replay on daemon restart.

### 4.2 Tiered Storage (`ikshaka-storage`)

| Storage Tier | Engine & Crate | Data Stored | Retention & Access Pattern |
|---|---|---|---|
| **Hot Operational & Search** | `rusqlite 0.43.0` (WAL + FTS5) | Active incidents, `ApprovalTicket` audit ledger, `ChatboardPost` history + full-text IoC/CVE search, entity watchlist | Synchronous ACID audit commits; 30–90 day hot window |
| **Embedded Outbox & Cursors** | `redb 5.0.1` | Sensor ingest offsets, Stage 1→2 escalation outbox, deduplication bloom/LRU snapshots | Zero-copy B-tree KV; crash-recovery on startup |
| **Analytical Telemetry Lake** | `duckdb 1.20001.0` + `arrow 60.2.0` | Partitioned Parquet archives of `EventEnvelope` history for long-horizon VQL/SQL hunting & Stage 2 forensics | Columnar batch append every 60s / 64 MB; 90–365+ day retention |
| **Semantic IoC / Incident Memory** | `lancedb 0.42.1` *(optional)* | Embeddings of past incident summaries, playbooks, and Chatboard threat-intel briefs | Local vector similarity lookup during Stage 2 investigation |
| **Multimodal & Raw Blob Vault** | Filesystem + `zstd 0.14.5` + `sha2 0.11.3` | PCAP slices, screenshots, video keyframes, raw Suricata/Velociraptor evidence blobs, Hermes session transcripts | Write-once content-addressed (`sha256` sharded directories) |
| **Secret & Credential Store** | `keyring 4.2.0` | API tokens (`Jev`, `KEV_API_KEY`, `SEMIF_API_KEY`, cloud LLM, RSS auth), mTLS key passphrases, QUIC cluster secret pins *(explicitly excludes any GitHub API/PAT tokens — R3 zero-token invariant)* | OS SecretService (Linux), Keychain (macOS), Credential Manager (Windows) + `zeroize 1.9.2` in RAM |

---

## 5. End-to-End 3-Stage Pipeline Design

### 5.1 Ingestion Plane (`ikshaka-ingest`)
- **Velociraptor Adapter:** Connects via `tonic 0.14.9` mTLS `:8001` (`api/proto/api.proto`). Streams `WatchEvent` (JSONL) for live alerts and runs scoped `Query` (`VQLCollectorArgs`) / `VFSGetBuffer` on demand. Enforces dual client certificates (read-only ingestion vs. policy-gated response).
- **Suricata Adapter:** Tails EVE JSON via `unix_stream` (default Linux/macOS), file watch (`notify 9.0.0`), or `redis 1.8.3` Streams (`XREADGROUP`) from external `suricata-8.0.8` processes (Npcap/WinDivert on Windows).
- **Zeek Adapter:** Ingests JSON logs (`LogAscii::use_json=T`), `Cluster::listen_websocket()` (`tokio-tungstenite 0.30.0`, Zeek 9.0 compliant), or ZeroMQ cluster feeds on Linux/macOS/remote sensors.
- **OpenTelemetry Adapter:** Hosts embedded OTLP gRPC (`:4317`) and OTLP/HTTP (`:4318`) receivers using `opentelemetry-proto 0.33.1`, translating `LogRecord`, `Span`, and `Metric` security signals into `EventEnvelope` v1.
- **Extensible Adapter Contract:** Any custom JSONL, Syslog, or Webhook producer implements `TelemetrySource` and feeds the same normalization + deduplication pipeline.

### 5.2 Stage 1 — Fast Triage (`ikshaka-graph` + `ikshaka-triage`)
1. **Deterministic Pre-Filter:** Deduplicates repetitive benign noise, evaluates local Chatboard hot-IoC watchlists (e.g., known CISA KEV CVE exploits or C2 IPs), and suppresses sub-threshold telemetry bursts.
2. **Graph Anomaly Scoring (`petgraph 0.8.3`):** Maintains a sliding-window directed multi-graph (`EntityGraph`) linking `Host`, `Ip`, `Domain`, `Process`, `User`, and `FileHash` vertices. Computes real-time structural features:
   - Fan-out / degree spikes (port scanning, credential stuffing)
   - Lateral-movement path hops (`User -> Host A -> Host B -> Process`)
   - Periodic edge cadence (C2 beaconing regularity)
   - Rare parent-child process tree anomalies (`winword.exe -> powershell.exe`)
3. **System 1 Classification (`POST /v1/systemone` via `reqwest 0.13.5`):** Only condensed, anomalous subgraph windows (`<=4,000` tokens fail-closed without truncation for `SemIf-OpenJev` on `127.0.0.1:8010` / `0600` UDS; `<=6,000` tokens for `Kev-4B/9B` on `127.0.0.1:8009`; `<=48,000` tokens for `Kev-27B` or `Jev`) are sent to the System 1 endpoint. `Kev`/`Jev` support `noul`/`choice`/`score` (`Jev` adds gated `box`), whereas `SemIf-OpenJev` accepts `noul` and `choice` (`2..16` options, including `"insufficient"`) and rejects `score`/`box` (`HTTP 422`), applying offline `benchmarks/calibrate.py` temperature scaling and `petgraph` deterministic anomaly floors.
4. **Verdict & Immediate Action:**
   - `Benign` (high calibrated confidence): archived to DuckDB, no escalation.
   - `ImmediateContainment` (high confidence + low blast radius + permitted by autonomy policy): executes bounded TTL mitigation (e.g., temporary IP block or rate-limit) and logs reversible state. Uncalibrated/frozen `SemIf-OpenJev` locks Tier 1 `ImmediateContainment` to `Human-Approved` by default until offline `calibrate.py` SOC temperature scaling + `petgraph` floors are verified.
   - `EscalateStage2` (suspicious, uncertain, or high-blast-radius): atomically writes incident + subgraph snapshot to `redb` outbox and notifies Stage 2 + Stage 3.

### 5.3 Stage 2 — Deep Investigation, Sandbox & Shared RSS Chatboard
- **Hermes ACP Supervisor (`ikshaka-investigate`):**
  - Spawns `hermes acp` (`NousResearch/hermes-agent v0.23.6`) over stdio JSON-RPC via `agent-client-protocol 5.6.1` inside an isolated `Python 3.14` `uv` + OS sandbox (`bubblewrap` / rootless Docker with `docker_egress.py` / Windows AppContainer).
  - **Immutable Perimeter:** Mounts `~/.hermes/skills/`, `config.yaml`, and MCP registry **read-only**, directly neutralizing Hermes's `skills.guard_agent_created=False` default and `skills_guard.py` write-API gap.
  - **Capabilities:** Correlates DuckDB/LanceDB historical telemetry, issues read-only Velociraptor VQL forensic queries, validates containment playbooks, and uses a policy-proxied headless browser/HTTP fetcher (domain allowlist, private-RFC1918 SSRF block, full request/response audit log).
  - **Hard Approval Gate:** Intercepts every ACP `request_permission` (`allow_once`, `allow_session`, `deny`) and `rmcp 3.12.1` tool/MCP/skill install request. No new tool, MCP server, skill, or high-impact containment runs until a Stage 3 human signs an `ApprovalTicket`.
- **Shared Stage 1–2 Threat-Intel RSS Chatboard (`ikshaka-chatboard`):**
  - `feed-rs 3.1.0` polls configured RSS 2.0 / Atom / JSON feeds (CISA KEV, NVD, vendor advisories, internal MISP/RSS mirrors) on a bounded schedule (or local mirror in air-gapped On-Prem).
  - Extracts structured IoCs (CVEs, hashes, domains, IPs, YARA/Sigma references) into SQLite FTS5 and publishes `ChatboardPost` entries.
  - **Bidirectional Agent Learning Loop:** Stage 1 subscribes to hot IoC updates to refresh deterministic matchers and graph weights; Stage 2 (Hermes) reads relevant Chatboard threads as investigation context and posts verified attack hypotheses/findings back to the Chatboard, where Stage 3 humans can inspect, pin, or inject analyst guidance.

### 5.4 Stage 3 — Human Oversight, Native OpenUI & Multimodal Interface
- **Strict Native Stack (`ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`):** Zero Electron, zero webview, zero HTML/CSS.
  - **OpenUI Lang Runtime:** `openui-lang 0.1.1` parses streaming OpenUI declarations from Hermes against Ikshaka's security `LibrarySpec` and routes every `Effect::Fetch` / `Mutation` / `@Run` / `@OpenUrl` through `ikshaka-policy`.
  - **Native Desktop GUI (`iced 0.14.0`):** Uses `iced::application`, explicit `canvas`/`image`/`svg`/`markdown`/`tokio` features, `iced::widget::canvas::Canvas` for interactive pan/zoom/inspect `EntityGraph` rendering, `ashpd 0.14.3` + `reis 0.7.1` for Linux XDG Portal file/screencast/input-capture integration, and `quinn 0.11.12` QUIC mTLS (`try_with_platform_verifier`) for remote `ikshakad` attach.
  - **Native Terminal UI (`ratatui 0.30.2`):** Uses `ratatui::widgets::canvas::Canvas` (Braille/Octant/HalfBlock vector graphs) and `ratatui-image 12.0.0` (`default-features = false`, Kitty/Sixel/iTerm2/halfblock graphics) for full SSH-compatible visual oversight.
- **Multimodal Human Inputs:**
  - **Text:** Analyst prompts, Chatboard annotations, natural-language graph queries.
  - **Images (`image 0.25.10`):** Screenshots, alert captures, diagram uploads — validates magic bytes, strips/records EXIF metadata safely, stores content-addressed blob, forwards thumbnails to UI + vision-capable Stage 2 / Jev endpoints (when policy permits).
  - **Video (`gstreamer 0.25.4` + `gstreamer-video` + `gstreamer-app`):** Screen recordings or security camera clips — decodes into bounded keyframe strips + metadata timeline stored in `ArtifactVault`, enabling frame-by-frame TUI/GUI preview and Stage 2 multimodal inspection without loading multi-GB raw video into memory.
  - **Arbitrary Files (PCAP, ELF/PE binaries, archives, logs):** Magic-byte type detection, SHA-256 hashing, bounded hex/strings/entropy inspection, and read-only sandbox mount reference passed to Hermes for forensic analysis (never auto-executed).
- **Dynamic Graph Generation:** Both human queries and Hermes OpenUI `EntityGraph(...)` outputs drive real-time `petgraph` subgraph layouts rendered natively in `iced::widget::canvas` and `ratatui::widgets::canvas` with node inspection and one-click containment/escalation actions.
- **Instant Human Kill-Switch & Override:** Always-bound global shortcut (`Ctrl+Shift+K`) and top-bar emergency button flip an `AtomicBool` + broadcast `HaltSignal`, immediately aborting pending Stage 1/2 containment, revoking active ACP permission grants, halting Hermes turns, and locking the system into `HumanReviewOnly` until explicitly cleared by the operator.

```mermaid
sequenceDiagram
    autonumber
    actor Human as Stage 3 Operator (iced / ratatui)
    participant Policy as ikshaka-policy (ApprovalGate + KillSwitch)
    participant Triage as Stage 1 (petgraph + Kev / SemIf / Jev)
    participant Chat as Shared RSS Chatboard
    participant Inv as Stage 2 (Hermes ACP Sandbox)

    Chat-->>Triage: Hot IoC / CVE feed update
    Triage->>Triage: Cluster anomalous subgraph (petgraph)
    Triage->>Triage: POST /v1/systemone (<=4k SemIf, <=6k Kev<=9B, or <=48k Kev-27B/Jev)
    Triage->>Chat: Post Stage 1 triage summary
    Triage->>Inv: Durable redb escalation + subgraph snapshot
    Inv->>Chat: Read recent RSS + Stage 1 context
    Inv->>Human: Stream OpenUI Lang investigation view
    Inv->>Policy: request_permission(install MCP / active containment)
    Policy->>Human: Present signed ApprovalPrompt (diff, source, hash)
    alt Human Approves
        Human-->>Policy: Sign ApprovalTicket (AllowOnce / Scoped)
        Policy-->>Inv: Grant scoped execution
    else Human Triggers Kill-Switch (Ctrl+Shift+K)
        Human->>Policy: Assert AtomicBool KillSwitch
        Policy-->>Triage: Pause autonomous containment
        Policy-->>Inv: Abort Hermes turn & revoke ACP grants
    end
```

### 5.5 In-App Diagnostics & Issue Reporting Pipeline (Offline Bundle + Pre-Filled GitHub Issue URL)

1. **Strict Zero-API / Zero-Token Boundary:** Ikshaka never calls `api.github.com` and never stores, reads, or embeds GitHub tokens (`keyring`, config, env, or binary). Issue reporting is strictly an offline local export plus an operator-confirmed pre-filled GitHub Issue URL.
2. **Archive Format & Schema (`ikshaka-diag-<timestamp>.tar.gz` or `.zip`):**
   - `manifest.json`: `app_version`, `os_arch`, `deployment_profile`, `stage1_backend`, `verbose_logs_included` (`bool`, default `false`), `redaction_counts`, `truncated` (`bool`), `total_bytes`, `sha256_entries`.
   - `system_summary.json`: sanitized OS/hardware/profile/connector health summary (zero secrets, PII, or internal hostnames).
   - `verbose_logs.jsonl` *(included **only** when the user opts in per report; defaults `false` and is never persisted globally)*: scrubbed `tracing` JSON lines from the bounded in-memory ring buffer.
3. **Dual-Pass Scrubbing & Blob Exclusion (`DiagnosticScrubber` in `ikshaka-policy`):** Reuses §3/`threat-model.md` §6.1 prefix + delimiter-aware Shannon entropy scrubber (stripping `sk-`, `ghp_`, `gho_`, `ghs_`, `glpat-`, `AIza`, `pypi-`, `npm_`, `AKIA`, `ASIA`, `xoxb-`, `eyJ`, `Bearer `, `Basic `, `user:pass@`, PEM keys, `KEV_API_KEY`, `SEMIF_API_KEY`, `TYPESAFE_API_KEY`) and pseudonymizes/strips internal RFC1918/ULA IPs, internal hostnames/FQDNs, and usernames/SIDs. Unconditionally excludes `ArtifactVault` blobs, `raw_ref` payloads, PCAPs, binaries, media, and raw `process_ctx.cmdline`.
4. **Explicit Size Caps & Archive Hygiene:** Enforces strict caps of **`<= 2 MiB` (`2,097,152` B) uncompressed** and **`<= 512 KiB` (`524,288` B) compressed** (`flate2 1.1.11` + `tar 0.4.46`, or `zip 9.9.0` with `default-features = false, features = ["deflate-flate2"]`). If logs exceed either cap, oldest `verbose_logs.jsonl` lines are dropped first and `manifest.json` sets `truncated: true` with an explicit truncation marker. Entries use flat normalized relative paths (`0644`, no `..`, no symlinks) written locally with `O_NOFOLLOW` / `0600` permissions.
5. **Mandatory Preview & Pre-Filled GitHub Issue URL:** Before writing to disk (`ashpd` FileChooser or CLI `ikshaka diag export --out`) or triggering `@OpenUrl`, `ikshaka-ui-core` renders `DiagnosticPreview` (file list, byte sizes, `redaction_counts`, full scrubbed log lines, exact target URL). The URL is built via `url 2.5.9` as `https://github.com/aka-0x4C3DD/ikshaka/issues/new?template=bug_report.yml&title=...&app_version=...&os_arch=...&deployment_profile=...&stage1_backend=...&summary=...&bundle_manifest=...` (**`<= 2,000` bytes**, zero verbose log lines or raw telemetry in query params). In `OnPremAirGapped` or SSH TUI sessions, Ikshaka suppresses browser launch and displays the copyable full URL alongside the exported local bundle path.

---

## 6. On-Prem vs. Hybrid Deployment Topologies & Hardware Sizing

### 6.1 Topology Comparison

| Dimension | Topology A: Air-Gapped On-Prem | Topology B: Hybrid Edge + Cloud |
|---|---|---|
| **Telemetry & Raw Data Residency** | 100% local (`ikshakad`, DuckDB, SQLite, Blob Vault inside enclave) | Raw telemetry & blobs stay on-prem; only PII-scrubbed (`redaction_state = pii_scrubbed`) summary windows leave |
| **Stage 1 System 1 Model** | Local `jaredpalmer/kev` (`.venv-kev`, `Python >=3.12,<3.14` GPU sidecar on `127.0.0.1:8009`) or `TheoLeeCJ/SemIf-OpenJev` HTTP/UDS adapter (`.venv-semif`, `Python 3.10–3.13` on `127.0.0.1:8010` / `0600` UDS, CPU GGUF `llamacpp` / Apple `mlx` / CUDA `shared` & `27B-exl3`, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`) | Local `Kev-4B` or `SemIf-OpenJev` fast path with optional cascade to TypeSafe `Jev` (`$0.042/1M` in, `64k` context, `box` image support) |
| **Stage 2 Hermes LLM Backend** | Local OpenAI-compatible inference server (`vLLM` / `llama.cpp` inside LAN) | Frontier cloud reasoning API (with domain allowlist & scrubbed prompts) or local fallback on WAN loss |
| **RSS Threat-Intel Chatboard** | Internal MISP / offline mirrored Atom/RSS bundle | Live CISA KEV / NVD / vendor RSS + internal feeds via egress proxy |
| **Degraded / Offline Mode** | Native steady-state; zero external dependency | Automatically falls back to local `petgraph` rules + local `Kev` or `SemIf-OpenJev` (if provisioned) + local audit queue |

```mermaid
flowchart TB
    subgraph OnPrem["Topology A: Air-Gapped On-Prem Enclave"]
        S_A["Velociraptor / Suricata / Zeek / OTLP"] --> D_A["ikshakad (Rust Core + Storage)"]
        D_A --> K_A["Local Kev (.venv-kev) / SemIf-OpenJev (.venv-semif, --model local + HF_HUB_OFFLINE=1)"]
        D_A --> H_A["Sandboxed Hermes ACP (Python 3.14)"]
        H_A --> L_A["Local LLM (vLLM / llama.cpp)"]
        M_A["Internal RSS / MISP Mirror"] --> D_A
        UI_A["Stage 3 GUI/TUI (QUIC mTLS)"] <--> D_A
    end

    subgraph Hybrid["Topology B: Hybrid Edge + Cloud"]
        S_B["On-Prem Sensors"] --> D_B["ikshakad + PII Redaction Gate"]
        D_B -->|Local Fast Path| K_B["Optional Local Kev-4B / SemIf-OpenJev"]
        D_B -->|Scrubbed Window Only| J_B["TypeSafe Jev Cloud (/v1/systemone)"]
        D_B --> H_B["Sandboxed Hermes ACP (On-Prem)"]
        H_B -->|Allowlisted Egress Proxy| C_B["Cloud Reasoning LLM + Live RSS"]
        UI_B["Stage 3 GUI/TUI (QUIC mTLS)"] <--> D_B
    end
```

### 6.2 Concrete Hardware Sizing Matrix

| Profile | Target Workload | CPU / RAM | Storage | GPU / Accelerator (Stage 1 + Local Stage 2) |
|---|---|---|---|---|
| **Dev / Edge Lab** | Single host + lab PCAPs (`<=1k` events/sec) | 8 vCPU, 32 GB RAM | 256 GB NVMe | CPU-only GGUF (`SemIf` `Qwen3.5-4B-Q4_K_M` `~3.01 GB` or `MiniCPM5-2B-Q4_K_M` `~1.56 GB`), Apple Silicon 24–32 GB MLX (`SemIf` `~8.6–12.3 GB` / `Kev-4B` `11.9 GB`), or 16–24 GB VRAM (`Kev-4B` = `14.3 GB` CUDA) |
| **Mid-Size SOC** | 50–250 endpoints (`5k–20k` events/sec) | 16 vCPU, 64 GB RAM | 1–2 TB NVMe SSD | 24–48 GB VRAM (`SemIf` `Qwen3.8-27B-exl3` `<=22.5 GB` VRAM, `SemIf` `Qwen3.5-4B` `shared` `10.81 GiB` VRAM, or `Kev-9B` ~`22 GB` resident on L40S) + separate node/GPU if local Stage 2 LLM |
| **Production High-Volume SOC** | 500–5,000+ endpoints (`50k+` events/sec) | 32–64 vCPU, 128+ GB RAM | 4+ TB NVMe RAID (DuckDB/Parquet + Blob Vault) | `>=80 GB` H100/H200 (`Kev-27B` = `65.5 GB` resident, `87.1 GB` peak @ 64k on H200) or multi-node `SemIf`/`Kev` pools |
