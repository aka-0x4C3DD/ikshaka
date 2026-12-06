# Ikshaka System Architecture

**Status:** Verified Planning Baseline (`M7`, `2026-12-06`, Zero Application Code)
**Architectural Style:** Hexagonal (Ports & Adapters) 2-Binary Pure-Rust Core with 100% BYO Telemetry, System-1 Inference & Agent Runtimes
**Operator Surface:** Headless `ikshakad` daemon + `ikshaka` CLI & `ratatui 0.30.2` / `crossterm 0.29.0` TUI with modular OpenUI rendering (`OpenUI definitions → Parser → IR → Component Registry → Ratatui Renderer`) — **zero Iced, zero GTK, zero Electron, zero webview, zero HTML/CSS, zero desktop graphics dependencies**.

---

## 1. Architectural Principles & Hexagonal Boundaries

Ikshaka separates domain truth, security governance, and auditing from volatile external sensors, AI runtimes, licenses, and model weights:

1. **Pure Domain Core (`ikshaka-core`):** Contains canonical schemas (`EventEnvelope`, `EntityGraph`, `TriageVerdict`, `ApprovalTicket`, `SecurityProfile`, `ExtensionManifest`, `ChatboardPost`, `DiagnosticBundleRequest`, `DiagnosticManifest`, `DiagnosticSummary`), **15** port contracts, and state machines with zero network, filesystem, UI, or Python dependencies.
2. **2-Binary Headless + Terminal Split:**
   - **`ikshakad` (`ikshaka-daemon`):** Headless Rust backend for security operations, ingestion, orchestration, storage, `/v1/system` APIs, IPC/QUIC, and policy enforcement. Zero GUI, desktop graphics, Wayland, X11, GTK, Iced, Vulkan, or rendering dependencies.
   - **`ikshaka` (`ikshaka-cli`):** Unified CLI + SSH-compatible `ratatui 0.30.2` / `crossterm 0.29.0` TUI binary. Conventional CLI commands (`status`, `diag export`, `kill`, `profile`, `approve`) operate independently of OpenUI, while interactive TUI embeds the native OpenUI pipeline (`OpenUI definitions → Parser (openui-lang 0.1.1) → Intermediate Representation (IR) → Component Registry → Ratatui Renderer → Native TUI`).
3. **100% BYO AI & Wire-Isolated Sensors (Zero Bundled Python Envs or Model Weights):**
   - **Telemetry Sensors:** `Velociraptor` (`AGPL-3.0`) communicates exclusively over mTLS gRPC `:8001` (`api.proto`); `Suricata` (`GPL-2.0`) runs externally via EVE `unix_stream`/file/`redis 1.8.3`; `Zeek` (`BSD-3-Clause`) runs externally via JSON/WS/ZeroMQ; `OTLP` (`:4317`/`:4318`) runs in Rust; plus declarative TOML JSONL/TLS-Syslog/Webhook/OCSF-ECS & `0600` UDS/mTLS collector ingestion.
   - **Stage 1 (Strictly System-1 Models Only):** `ikshaka-triage` uses a single pure-Rust `POST /v1/systemone` (+ `GET /v1/models`) client (`systemone` / `reqwest`). Operators deploy whichever System-1 endpoint fits on-prem or cloud: TypeSafe **Jev AI**, self-hosted/Hugging Face/custom **Kev** (`kev.serve`), or an external `/v1/systemone`-wrapped **SemIf-OpenJev** / custom System-1 server. Zero chat/autoregressive LLMs in Stage 1; zero bundled Python venvs or weights.
   - **Stage 2 (Plug-and-Play BYO Hermes Agent Across 3 Transports):** `Hermes Agent` (or future pluggable ACP/MCP agent runtimes) owns its agent runtime and capabilities; Ikshaka owns the security boundary, authorization, governance, and `ikshaka-mcp` integrations across **Local (OS-sandboxed)**, **Container (hardened Docker/Podman)**, and **Remote (authenticated SSH / mTLS ACP)** without modifying or forking Hermes.
4. **Failure-Sensitive Durability & Fail-Closed Autonomy:** Containment decisions, risk-based approvals (`Strict` / `Balanced` / `Flexible`), dynamic extension installs, and Stage 1→2 escalations use a persisted `redb 5.0.1` outbox and hash-chained `rusqlite 0.43.0` (WAL) audit ledger with rollback/compensation metadata.

```mermaid
flowchart LR
    subgraph External["External Sensors & 100% BYO AI Runtimes"]
        VEL["Velociraptor v0.77.4\n(AGPL-3.0, mTLS gRPC :8001)"]
        SUR["Suricata 8.0.8\n(GPL-2.0, EVE unix_stream / Redis)"]
        ZEEK["Zeek 8.x / 9.0\n(JSON / WS / ZeroMQ)"]
        OTEL["OTLP & Declarative Collectors\n(:4317 / :4318 / JSONL / Syslog / UDS)"]
        SYS1["BYO Stage 1 System-1 Endpoint\n(POST /v1/systemone: Kev / SemIf-OpenJev / Jev AI)"]
        HERMES["BYO Stage 2 Hermes Agent (v0.23.6+)\nLocal Sandbox / Hardened Container / Remote SSH+mTLS"]
        RSS["Threat-Intel RSS / Atom\n(CISA KEV / NVD / MISP)"]
    end

    subgraph Daemon["ikshakad — Headless Rust Core & Governance (Zero GUI/TUI Deps)"]
        ING["ikshaka-ingest\nEventEnvelope v1 & PII Scrub"]
        BUS["ikshaka-bus\nP0/P1/P2 Channels + redb Outbox"]
        GRAPH["ikshaka-graph\npetgraph Sliding EntityGraph"]
        TRIAGE["ikshaka-triage\nPre-Filter + /v1/systemone Client"]
        CHAT["ikshaka-chatboard\nfeed-rs + Stage 1-2 Dialogue"]
        INV["ikshaka-investigate\n3-Transport ACP Host + ikshaka-mcp"]
        SBX["ikshaka-sandbox\nbubblewrap / Seatbelt / AppContainer / OCI"]
        EXT["ikshaka-extensions\nQuarantine, Pin, Audit & Rollback"]
        POL["ikshaka-policy\nStrict/Balanced/Flexible + ApprovalGate + KillSwitch"]
        STOR["ikshaka-storage\nSQLite WAL/FTS5 + redb + zstd Vault + Keyring"]
    end

    subgraph Operator["ikshaka — Single CLI + Ratatui/OpenUI Binary"]
        CLI["ikshaka-cli (CLI & Automation)\nIndependent of OpenUI"]
        OPENUI["ikshaka-openui\nOpenUI -> Parser -> IR -> Registry"]
        TUI["ikshaka-tui\nratatui 0.30.2 + crossterm + quinn mTLS"]
    end

    VEL & SUR & ZEEK & OTEL --> ING --> BUS --> GRAPH --> TRIAGE
    TRIAGE <-->|"POST /v1/systemone"| SYS1
    TRIAGE -->|"Durable Escalation"| BUS --> INV
    RSS --> CHAT
    TRIAGE <--> CHAT
    INV <--> CHAT
    INV <-->|"Local / Container / Remote ACP + ikshaka-mcp"| HERMES
    SBX -.->|"OS / Container Perimeter"| HERMES
    INV <--> EXT
    TRIAGE & INV & EXT --> POL
    BUS & CHAT & POL & INV & EXT --> STOR
    POL & BUS & CHAT & INV -->|"/v1/system + QUIC mTLS / 0600 UDS"| CLI
    CLI --> OPENUI --> TUI
    TUI & CLI -->|"Risk-Based Approval / Multimodal / KillSwitch"| POL
```

---

## 2. Planned Cargo Workspace & Acyclic Crate DAG (`15` Crates)

The planned Rust workspace comprises **13 library crates** and **2 binary targets** (**15** workspace crates total: `ikshakad` headless daemon + `ikshaka` CLI/TUI client). Dependencies form a strict directed acyclic graph (DAG):

| Crate / Binary | Role & Responsibility | Allowed Internal Dependencies | Primary External Crates (`2026-12-06` Pins) |
|---|---|---|---|
| `ikshaka-core` | Pure domain schemas (`EventEnvelope`, `EntityRef`, `ApprovalTicket`, `SecurityProfile`, `ExtensionManifest`, `ChatboardPost`, `DiagnosticBundleRequest`, `DiagnosticManifest`, `DiagnosticSummary`), **15** port contracts, error taxonomy | *(none)* | `serde 1.0.229`, `serde_json 1.0.154`, `uuid 1.29.3`, `chrono 0.4.45`, `thiserror 2.0.21` |
| `ikshaka-bus` | Bounded multi-priority `tokio` channels, backpressure shedding, `redb` durable escalation/command outbox | `ikshaka-core` | `tokio 1.54.1`, `redb 5.0.1`, `bytes 1.12.2`, `tracing 0.1.44` |
| `ikshaka-storage` | Lean default core: operational SQLite WAL + FTS5, `redb` offsets, `zstd`+`sha2` `ArtifactVault`, OS `keyring`, BYO external sink exporters (Parquet/OTLP/ClickHouse/S3); optional Cargo features `analytics-duckdb` (`duckdb`/`arrow`) & `vector-lancedb` (`lancedb`) | `ikshaka-core` | `rusqlite 0.43.0`, `redb 5.0.1`, `zstd 0.14.5`, `sha2 0.11.3`, `keyring 4.2.0`; optional: `duckdb 1.20001.0`, `arrow 60.2.0`, `lancedb 0.42.1` |
| `ikshaka-policy` | `Strict` / `Balanced` / `Flexible` security profiles, risk-based `ApprovalGate` bound to `(operation, args_digest, target, session_id)` + revocation, instant `AtomicBool` `KillSwitch`, OpenUI `Effect` filter, SSRF/domain allowlist & PII scrubber, `DiagnosticScrubber`, `DiagnosticBundleBuilder` (`.tar.gz`/`.zip`, `<= 2 MiB`/`<= 512 KiB`), `<= 2,000`-byte pre-filled URL guard | `ikshaka-core`, `ikshaka-storage` | `tokio 1.54.1`, `zeroize 1.9.2`, `sha2 0.11.3`, `tracing 0.1.44`, `flate2 1.1.11`, `tar 0.4.46`, `zip 9.9.0` (`default-features = false, features = ["deflate-flate2"]`), `url 2.5.9` |
| `ikshaka-sandbox` | OS & container isolation enforcement for Stage 2 & media sub-tools: Linux `bubblewrap`/namespaces, macOS Seatbelt, Windows AppContainer/Job Objects, hardened non-root Docker/Podman runner (`--cap-drop=ALL`, `no-new-privileges`, cgroups) | `ikshaka-core`, `ikshaka-policy` | `tokio 1.54.1`, `tracing 0.1.44` |
| `ikshaka-extensions` | Isolated dynamic tool, MCP server & skill lifecycle (`Discovery -> Preview -> O_NOFOLLOW Quarantine -> Security Inspect -> Dependency/Lockfile Validation -> Permission Review -> Approval -> Isolated Version-Pinned Install -> Audit -> Rollback`), zero core mutation | `ikshaka-core`, `ikshaka-policy`, `ikshaka-storage` | `sha2 0.11.3`, `tokio 1.54.1`, `serde_json 1.0.154` |
| `ikshaka-ingest` | Modular adapters (`Velociraptor` mTLS, `Suricata` EVE, `Zeek` JSON/WS/ZMQ, `OTLP` `:4317`/`:4318`) + universal JSONL / TLS Syslog / Webhook / OCSF-ECS receivers with declarative `connectors/*.toml` mapping profiles & `0600` UDS/mTLS BYO collector socket | `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, `ikshaka-storage` | `tonic 0.14.9`, `prost 0.14.6`, `opentelemetry-proto 0.33.1`, `tokio-tungstenite 0.30.0`, `redis 1.8.3`, `notify 9.0.0`, `rustls 0.23.48`, `toml 0.9.8` |
| `ikshaka-graph` | Sliding-window `EntityGraph` builder (`Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`), structural & temporal anomaly scoring | `ikshaka-core` | `petgraph 0.8.3` |
| `ikshaka-triage` | Stage 1 fast triage: deterministic rule/dedup pre-filter, subgraph window serializer, single pure-Rust `POST /v1/systemone` BYO client (System-1 models only) & capability/context routing | `ikshaka-core`, `ikshaka-bus`, `ikshaka-graph`, `ikshaka-policy`, `ikshaka-chatboard` | `reqwest 0.13.5`, `systemone 0.2.0` / `typesafe-systemone 0.2.0`, `tokio 1.54.1` |
| `ikshaka-chatboard` | Shared Stage 1–2 RSS threat-intel hub: feed polling, IoC extraction, cross-agent dialogue channel, human note injection | `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage` | `feed-rs 3.1.0`, `reqwest 0.13.5`, `tokio 1.54.1` |
| `ikshaka-investigate` | Pluggable `AgentTransport` host (Local OS sandbox, Container hardened, Remote SSH/mTLS ACP), `hermes acp` JSON-RPC bridge, embedded `ikshaka-mcp` gateway (`rmcp`), gated outbound browser/HTTP proxy | `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`, `ikshaka-storage` | `agent-client-protocol 5.6.1`, `agent-client-protocol-schema 1.22.0`, `rmcp 3.12.1`, `tokio 1.54.1` |
| `ikshaka-openui` | Modular OpenUI pipeline (`OpenUI definitions -> openui-lang 0.1.1 Parser -> IR -> Component Registry`), `Effect` policy adapter, dynamic `EntityGraph` layout solver, pure-Rust `MediaAnalyzer` (`image 0.25.10`, magic-bytes/PCAP/ELF + sandboxed external `ffmpeg`/`ffprobe`, optional `video-gstreamer`), `DiagnosticPreview` view-model | `ikshaka-core`, `ikshaka-policy`, `ikshaka-storage` | `openui-lang 0.1.1`, `image 0.25.10`, `petgraph 0.8.3`, `url 2.5.9`; optional: `gstreamer 0.25.4` |
| `ikshaka-tui` | `Ratatui Renderer` consuming `ikshaka-openui` IR (`ratatui 0.30.2`, `crossterm 0.29.0`, `ratatui-image 12.0.0` Kitty/Sixel/halfblock, Braille/Octant `EntityGraph`), 14 UI states, `DiagnosticPreview` SSH/copyable-URL fallback, `quinn` mTLS daemon client | `ikshaka-core`, `ikshaka-openui`, `ikshaka-policy` | `ratatui 0.30.2`, `crossterm 0.29.0`, `ratatui-image 12.0.0` (`default-features = false`), `quinn 0.11.12`, `rustls 0.23.48` |
| `ikshaka-daemon` *(bin: `ikshakad`)* | Headless backend orchestrator: ingestion, Stage 1, Stage 2, Chatboard, Storage, Policy, Extensions, Sandbox, `/v1/system` control/status API (`axum`), `0600` UDS & `quinn` QUIC mTLS — **zero GUI, desktop graphics, Iced, GTK, Wayland, Vulkan, or TUI deps** | All backend library crates (`core`..`investigate` + `policy`/`sandbox`/`extensions`) | `tokio 1.54.1`, `quinn 0.11.12`, `rustls 0.23.48`, `axum 0.8.9`, `clap 4.6.10`, `tracing-subscriber 0.3.23` |
| `ikshaka-cli` *(bin: `ikshaka`)* | Single operator binary: independent conventional CLI commands/automation (`status`, `diag export`, `kill`, `profile`, `approve`) + interactive `ratatui`/OpenUI TUI (`ikshaka-tui` + `ikshaka-openui`) attaching via local `0600` UDS or remote `quinn` QUIC mTLS | `ikshaka-core`, `ikshaka-policy`, `ikshaka-openui`, `ikshaka-tui` | `clap 4.6.10`, `quinn 0.11.12`, `rustls 0.23.48`, `tokio 1.54.1` |

### Port Contracts Matrix (`15` Ports Defined in `ikshaka-core`)

| Port Name | Primary Inputs | Primary Outputs | Invariants | Failure Mode & Handling |
|---|---|---|---|---|
| `TelemetrySource` | Sensor config / TOML mapper, mTLS/credentials handle | Stream of normalized `EventEnvelope` batches | Non-blocking async pull/push; monotonic ingest cursor persisted in `redb` | Disconnect triggers exponential backoff + `SourceDegraded` status; never panics daemon |
| `EventBus` | Prioritized `BusMessage` (`CriticalAlert`, `Escalation`, `Telemetry`, `UiDelta`) | Bounded per-consumer channel receivers | High-priority alerts/kill-switch messages never dropped behind low-severity telemetry | Bounded queue full triggers severity-tiered shedding + `TelemetryShed` counter |
| `EntityGraphEngine` | `EventEnvelope` stream + query viewport/root entity | Updated `EntityGraph` snapshot + anomaly score vector | Bounded sliding window (time + max nodes/edges) prevents unbounded RAM growth | Window overflow evicts oldest low-degree benign nodes first |
| `System1Classifier` | Condensed incident JSON window sized to BYO endpoint (`<=4k` SemIf, `<=6k` `Kev<=9B`, `<=48k` `Kev-27B`/`Jev`) + System-1 questions | Calibrated `TriageVerdict` (`Benign`, `ImmediateContainment`, `EscalateStage2`) | Pure-Rust `POST /v1/systemone` only (strictly non-autoregressive System-1 models); enforces capability & context bounds pre-dispatch | Timeout / HTTP 5xx / 422 trips circuit breaker -> `System1Degraded` + `HumanReviewBacklog` |
| `AgentTransport` | BYO runtime config (`LocalSandbox`, `HardenedContainer`, `RemoteSshMtls`) + session limits | Authenticated bidirectional stdio/stream channel + environment/mount attestation | Pluggable transport abstraction; enforces sandbox on Local/Container and strict gateway auth on Remote | Launch/auth/sandbox violation fails closed before any agent turn runs |
| `DeepAgentSession` | Escalation bundle + RSS context + multimodal artifact refs + `ikshaka-mcp` tools | Streaming `AgentMessageChunk`, OpenUI declarations, tool calls, permission requests | Runtime-agnostic session trait (`hermes acp` initial implementation); zero fork/edit of user's Hermes code | Crash/timeout logs forensic checkpoint to SQLite + alerts Stage 3 |
| `ExtensionManager` | Discovery manifest (MCP server, skill, tool package) + target risk tier | Quarantined artifact, inspection report, pinned version install, or rollback state | Isolated off-sandbox `O_NOFOLLOW` quarantine, hash/dependency validation, non-core install dir, human approval mandatory | Inspection/validation/approval failure purges quarantine cleanly and logs audit event |
| `ContainmentActuator` | Policy-cleared containment intent (`target`, `ttl`, `rollback_token`, `actuator_kind`) | Structured execution receipt + persisted rollback metadata (`dry_run_healthcheck`, `apply`, `rollback_or_compensate`) | Built-in core (`Velociraptor` RW mTLS, `suricatasc`, host `nftables`/firewall) + pluggable external firewalls/EDRs/signed webhooks; zero bypass of `ApprovalGate`, `ProtectedAssets`, or `KillSwitch` | Failed `dry_run_healthcheck` or `KillSwitch` assertion aborts/compensates immediately via `rollback_or_compensate` |
| `ChatboardHub` | Feed items (`feed-rs`), Stage 1 verdicts & co-score cards, Stage 2 hypotheses & IoC proposals, human notes | Deduplicated `ChatboardPost` stream + FTS5 search results + asymmetric watchlist updates | Immutable timestamped append log; provenance tag (`rss`, `stage1`, `stage2`, `human`) mandatory; tightening TTL IoCs auto-apply while suppression/whitelisting requires Stage 3 `ApprovalTicket` | Feed fetch error degrades individual feed status without halting collaboration; unapproved suppression fails closed |
| `ApprovalGate` | `ApprovalRequest` + active `SecurityProfile` (`Strict`/`Balanced`/`Flexible`) | Signed `ApprovalTicket` bound to `(op, args_digest, target, session_id)` or `Revocation` | Risk-based evaluation; low-risk reads skip friction, sensitive writes/tools/egress enforce explicit policy; timeout = `Deny` | Timeout, mismatch, revocation, or `KillSwitch` strictly rejects execution |
| `KillSwitch` | Human hotkey/CLI/UI trigger (`KillTriggerSource`) | Global `AtomicBool` flip + broadcast `HaltSignal` | Lock-free `SeqCst`/`Acquire` check before every containment/tool/extension dispatch | Cannot be cleared by Stage 1 or Stage 2; requires explicit human reset |
| `OpenUiPipeline` | Streaming OpenUI Lang text + `ComponentRegistry` + live queries | Platform-neutral `OpenUiIr` node tree + `Effect` list for `Ratatui` renderer | Zero HTML/JS/desktop GUI; strictly modular so conventional CLI never initializes it | Malformed OpenUI chunk falls back to safe plain Markdown/JSON text view |
| `MediaAnalyzer` | Raw file path / byte stream (image, video, PCAP, ELF/PE, document) | `ArtifactManifest` (MIME/magic, SHA-256, extracted keyframes/metadata, bounded preview) | Pure-Rust default decode; video keyframes via sandboxed external `ffmpeg`/`ffprobe` (optional `video-gstreamer`), graceful fallback if absent | Corrupt/unsupported/no-ffmpeg still yields safe SHA-256 + bounded hex/strings summary |
| `ArtifactVault` | Raw bytes / media blob + retention class | Content-addressed `ArtifactId` (`sha256:...`) + compressed handle | Immutable write-once content addressing (`zstd 0.14.5` + `sha2 0.11.3`), `0400`/`0600` non-exec | Disk watermark warns operator before shedding oldest `P2` raw telemetry |
| `DiagnosticExporter` | `DiagnosticBundleRequest` (per-report `include_verbose_logs` default `false`, `.tar.gz`/`.zip`, `system_summary`) | `DiagnosticPreview` + `<= 2 MiB`/`<= 512 KiB` scrubbed archive + `<= 2,000`-byte pre-filled GitHub Issue URL | **Zero** `api.github.com` calls or GitHub tokens; dual-pass scrub; `ArtifactVault`/`raw_ref` excluded; mandatory preview before export | Oversize/unredacted payload fails closed; works offline in `ikshaka diag export` even when `ikshakad` is down |

---

## 3. Canonical Security Event Schema (`EventEnvelope` v1)

Because OpenTelemetry `security-rule` semantic conventions (`v1.45.0`) remain `stability: development`, and Velociraptor/Suricata/Zeek/Falco/Wazuh emit incompatible native payloads, `ikshaka-ingest` normalizes every inbound record into a versioned internal **`EventEnvelope` v1**:

| Field | Type / Format | Required | Purpose & Normalization Rule |
|---|---|---|---|
| `event_id` | UUIDv7 string | Yes | Time-ordered unique identifier generated at ingest for deterministic sorting & idempotency |
| `schema_version` | Integer (`1`) | Yes | Explicit schema evolution tag |
| `ingest_ts` | RFC 3339 UTC timestamp | Yes | Daemon clock at normalization |
| `source_ts` | RFC 3339 UTC timestamp | Yes | Sensor timestamp; clock skew >`5s` flagged in `quality_flags` without rejecting event |
| `source_kind` | Enum (`velociraptor \| suricata \| zeek \| otel \| syslog \| jsonl \| webhook \| ocsf \| custom`) | Yes | Origin adapter / declarative profile identifier |
| `source_instance` | String | Yes | Sensor host/cluster name (e.g., `zeek-dmz-01`) |
| `host_id` | String | Conditional | Canonical endpoint identifier (`client_id` or `host.id`) |
| `tenant_scope` | String | Yes | Environment/network enclave boundary (`prod-corp`, `dmz`, `lab`) |
| `severity` | Enum (`info \| low \| medium \| high \| critical`) | Yes | Unified 5-tier severity mapped from source priority |
| `confidence` | Float (`0.0..=1.0`) | Yes | Source reliability / rule fidelity weight |
| `entities` | Array of `EntityRef` (`kind`, `id`, `label`, `attributes`) | Yes | Typed graph vertices (`Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`, `Rule`) |
| `network_tuple` | Optional struct (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `flow_id`) | No | Normalized 5-tuple + flow correlation ID |
| `process_ctx` | Optional struct (`pid`, `ppid`, `exe`, `cmdline`, `uid`, `sha256`) | No | Normalized endpoint process metadata |
| `mitre_tactics` | Array of strings | No | Optional ATT&CK technique/tactic tags |
| `raw_ref` | Optional `ArtifactId` (`sha256:...`) | No | Content-addressed pointer to full raw payload in `ikshaka-storage` |
| `trace_id` / `span_id` | Hex strings | No | OTLP / cross-stage distributed correlation IDs |
| `redaction_state` | Enum (`raw_local \| pii_scrubbed`) | Yes | Indicates whether `ikshaka-policy` PII/secret scrubber ran prior to Hybrid cloud egress |
| `integrity_sha256` | 64-char hex digest | Yes | Digest over canonical serialized envelope for tamper-evident audit trails |

---

## 4. Event Bus & Lean Tiered Storage Architecture

### 4.1 Internal Event Bus (`ikshaka-bus`)
- **Bounded Channel Topology:** Uses separate bounded `tokio::sync::mpsc` queues per stage (`ingest -> graph/triage`, `triage -> investigate`, `any -> policy/audit`) and an un-sheddable `P0` control watch/broadcast path for `KillSwitch` and `ApprovalGate` alongside a `tokio::sync::broadcast` stream for Stage 3 TUI subscribers.
- **Priority Backpressure Policy (Never OOM):**
  - **Tier P0 (Never Drop):** Kill-switch signals, `ApprovalRequest`/`ApprovalTicket`, `critical`/`high` alerts, and Stage 1→2 escalations.
  - **Tier P1 (Coalesce/Spill):** `medium` alerts spill to a bounded `redb 5.0.1` WAL queue on disk if RAM channels hit 80% capacity.
  - **Tier P2 (Sample/Drop):** `info`/`low` baseline telemetry is deterministically sampled/dropped first under overload, emitting an explicit `TelemetryShed` counter warning to Stage 3.
- **Durable Outbox (`redb 5.0.1`):** Stage 1→2 escalations and containment commands are written atomically to `redb` before dispatch and acknowledged only upon completion.

### 4.2 Lean Default Core + Pluggable Analytical Sinks (`ikshaka-storage`)

To keep default builds fast, dependency-light, and well within `8 GB` OBS build constraints, `ikshaka-storage` ships a **lean pure-Rust/SQLite default core** and routes heavy long-horizon hunting to **BYO external analytical sinks** (or strictly opt-in Cargo features):

| Storage Tier | Default / Feature | Engine & Crate | Data Stored |
|---|---|---|---|
| **Hot Operational, Audit & FTS5** | **Default** | `rusqlite 0.43.0` (WAL + FTS5) | Active incidents, hash-chained `ApprovalTicket` & `ExtensionManifest` audit ledger, `ChatboardPost` history + FTS5 IoC search, entity watchlist |
| **Embedded Outbox & Cursors** | **Default** | `redb 5.0.1` | Sensor ingest offsets, Stage 1→2 escalation outbox, deduplication LRU snapshots |
| **Multimodal & Raw Blob Vault** | **Default** | Filesystem + `zstd 0.14.5` + `sha2 0.11.3` | Content-addressed (`sha256`, `0400`/`0600`) PCAP slices, screenshots, keyframes, raw telemetry payloads, session transcripts |
| **Secret & Credential Store** | **Default** | `keyring 4.2.0` + `zeroize 1.9.2` | BYO Stage 1 keys, Velociraptor mTLS pins, QUIC/SSH/ACP short-lived credentials, RSS auth *(explicitly zero GitHub tokens)* |
| **BYO External Analytical Sinks** | **Default (Pluggable)** | Pure-Rust NDJSON / OTLP / HTTP exporters | Streams aged `EventEnvelope` batches to operator-managed Parquet/S3 object storage, ClickHouse, or external OTLP collectors without C++ bloat |
| **Optional Embedded Analytics / Vector** | Optional features (`analytics-duckdb`, `vector-lancedb`) | `duckdb 1.20001.0` + `arrow 60.2.0`, `lancedb 0.42.1` | Off by default; compiled only when operators explicitly enable embedded single-node Parquet/vector hunting |

---

## 5. End-to-End 3-Stage Pipeline Design

### 5.1 Modular & Declarative Ingestion Plane (`ikshaka-ingest`)
- **Core Modular Adapters (Cargo-feature selectable):**
  - **Velociraptor (`v0.77.4`):** `tonic 0.14.9` mTLS `:8001` (`api.proto`), dual RO (`DISABLE_DANGEROUS_API_CALLS`) vs. policy-gated RW client certs.
  - **Suricata (`8.0.8`):** External OS process/appliance emitting EVE JSON via `unix_stream`, file (`notify 9.0.0`), or `redis 1.8.3` Streams (`XREADGROUP`).
  - **Zeek (`v9.0.2` / `v8.0.12`):** JSON logs, `Cluster::listen_websocket()` (`tokio-tungstenite 0.30.0`), or ZeroMQ (first-class on Linux/macOS/remote sensors; remote WS/JSON on Windows).
  - **OpenTelemetry (`0.33.1`):** Embedded Rust OTLP gRPC (`:4317`) and OTLP/HTTP (`:4318`) collector.
- **Extensible Zero-Recompile Collector Layer ("Many More" Open-Source Tools):**
  - Universal **JSONL tailer**, **TLS Syslog (`RFC 5424`) receiver**, **authenticated HTTP Webhook / OCSF-ECS receiver**, and a **`0600` UDS / mTLS `EventEnvelope` BYO socket**.
  - **Declarative TOML Field-Mapping Profiles (`connectors/*.toml`):** Operators add profiles for **Falco**, **Wazuh**, **osquery**, **Sysmon**, **Tetragon**, **Auditd**, or custom JSON/OCSF streams without recompiling Rust crates.

### 5.2 Stage 1 — Fast Triage (`ikshaka-graph` + `ikshaka-triage`, System-1 Only)
1. **Deterministic Pre-Filter:** Deduplicates repetitive benign noise, evaluates Chatboard hot-IoC watchlists, and suppresses sub-threshold telemetry bursts.
2. **Graph Anomaly Scoring (`petgraph 0.8.3`):** Sliding-window `EntityGraph` computes fan-out degree spikes, lateral-movement path hops, periodic C2 beaconing cadence, and rare parent-child process edges.
3. **Pure-Rust BYO `POST /v1/systemone` Wire Client:** Targets **strictly non-autoregressive System-1 models only** (`noul`, `choice`, `score`, `box` per configured endpoint capability profile — zero chat/completions LLMs in Stage 1, zero bundled Python runtimes). Condensed subgraph windows honor the target BYO endpoint's validated ceiling (`<=4,000` tokens fail-closed for `SemIf-OpenJev`, `<=6,000` for `Kev-4B/9B`, `<=48,000` for `Kev-27B`/`Jev`).
4. **Verdict & Policy Routing:**
   - `Benign` (calibrated confidence): logged/archived, no escalation.
   - `ImmediateContainment`: permitted only within active `SecurityProfile` (`Strict`/`Balanced`/`Flexible`) when calibrated confidence meets threshold, blast radius is low, and `ProtectedAssets` + `KillSwitch` pass; defaults to `Human-Approved` when Stage 1 weights are uncalibrated.
   - `EscalateStage2`: atomically persists incident + subgraph snapshot to `redb` outbox and notifies Stage 2 + Stage 3.

### 5.3 Stage 2 — 3-Transport BYO Hermes, Governance Core & Shared RSS Chatboard
- **Pluggable Runtime & 3-Transport `AgentTransport` (`ikshaka-investigate`, `ikshaka-sandbox`):**
  - Hermes owns its agent runtime and capabilities (zero bundled `.venv-hermes` or code forks); Ikshaka owns the security boundary, authorization, governance, and embedded Rust **`ikshaka-mcp`** gateway across three plug-and-play connection modes:
    1. **Local Binary/Process:** Spawned inside `ikshaka-sandbox` (Linux `bubblewrap`/namespaces, macOS Seatbelt, Windows AppContainer/Job Objects) with read-only `~/.hermes/` & sibling mounts, isolated credentials, stripped `HERMES_YOLO_MODE`, and controlled egress proxy.
    2. **Containerised (Docker/Podman):** Hardened OCI isolation (non-root UID, `--cap-drop=ALL`, `no-new-privileges`, cgroup CPU/RAM/PID limits, explicit read-only vs. scratch volume mounts, and isolated network policy).
    3. **Remote (SSH and Authenticated mTLS ACP):** Connects over SSH tunnel or mTLS ACP using short-lived scoped credentials, per-session isolation, and Ikshaka's capability/`ikshaka-mcp` gateway. *Architecture invariant: Ikshaka enforces session/tool governance at the gateway and explicitly does NOT claim to sandbox the remote host OS itself.*
  - **Future Runtime Extensibility:** `AgentTransport` + `DeepAgentSession` traits keep `ikshaka-policy` and `ikshaka-extensions` independent of Hermes specifics so alternative ACP/MCP agents can be plugged in later without redesigning the security core.
- **Dynamic Tool, MCP & Skill Lifecycle (`ikshaka-extensions`):**
  - Supports full lifecycle outside the Ikshaka core: **Discovery → Preview → Off-sandbox `O_NOFOLLOW` Quarantine → Security Inspection → Dependency & Lockfile Validation → Permission Review → Risk-Based Human Approval → Isolated Version-Pinned Installation → Hash-Chained Audit Log → One-Command Rollback**.
- **Risk-Based Authorization & Security Profiles (`Strict`, `Balanced`, `Flexible`):**
  - Harmless read-only enrichment runs autonomously within policy caps; sensitive writes, containment, remediation, external data transmission, tool/MCP/skill installs, and permission escalation require explicit authorization bound to `(operation, arguments_digest, target, session_id)`, with live revocation, session termination, and `KillSwitch` overriding Hermes's internal mechanisms.
- **Shared Stage 1–2 Threat-Intel RSS Chatboard & Asymmetric Learning Loop (`ikshaka-chatboard`):**
  - `feed-rs 3.1.0` polls CISA KEV, NVD, MISP, and local/air-gapped RSS/Atom feeds, extracting IoCs into SQLite FTS5 with immutable provenance tags (`rss`, `stage1`, `stage2`, `human`).
  - **Bidirectional Collaboration with Asymmetric Safety:** Stage 2 (BYO Hermes) can invoke **`score_with_stage1`** via `ikshaka-mcp` to batch-score candidate entities/subgraphs over Stage 1's pure-Rust `POST /v1/systemone` client in milliseconds (posting both query and calibrated probability card onto the Chatboard). Tightening proposals (**`propose_ioc_watchlist`**) apply immediately with bounded TTL + rate/cardinality caps so Stage 1 catches sibling compromised hosts; **any alert suppression or whitelisting strictly requires a Stage 3 human `ApprovalTicket`** so a prompt-injected agent or poisoned RSS item can never silence Stage 1.
- **Pluggable Containment Execution (`ContainmentActuator`):**
  - Built-in actuators (`Velociraptor` RW mTLS `:8001`, `suricatasc` JSON socket, host `nftables`/firewall) plus pluggable external firewalls, EDRs, or signed webhooks implement **`ContainmentActuator`** (`dry_run_healthcheck`, `apply`, `rollback_or_compensate`), persisting rollback tokens to `redb` + SQLite WAL before execution behind `SecurityProfile`, `ProtectedAssets`, `ApprovalTicket`, and `KillSwitch` (`[u] Undo` and instant `KillSwitch` compensation).

### 5.4 Stage 3 — CLI, Ratatui TUI, Modular OpenUI Pipeline & Multimodal Inputs
- **2-Binary Operator Surface (`ikshaka` binary = `ikshaka-cli` + `ikshaka-openui` + `ikshaka-tui`):**
  - Conventional CLI commands (`ikshaka status`, `ikshaka triage list`, `ikshaka approve`, `ikshaka diag export`, `ikshaka kill`) bypass OpenUI completely for scriptable SOC automation.
  - Interactive TUI connects to `ikshakad` over `0600` UDS or `quinn 0.11.12` QUIC mTLS and runs the modular terminal OpenUI pipeline:
    `OpenUI definitions → Parser (openui-lang 0.1.1) → Intermediate Representation (IR) → Component Registry (13 components) → Ratatui Renderer (ratatui 0.30.2 + crossterm 0.29.0) → Native TUI`.
  - **Dynamic Graph Rendering:** `EntityGraph` renders `petgraph` subgraphs (`<=250` nodes) via built-in `ratatui::widgets::canvas::Canvas` (Braille/Octant vector graphs over SSH) with interactive node inspection and action triggers.
- **Multimodal Human Inputs (`MediaAnalyzer` + `ArtifactVault`):**
  - **Text & Arbitrary Files (PCAP, ELF/PE, archives, logs):** Magic-byte inspection, SHA-256 hashing, bounded hex/strings/entropy analysis, and read-only `0400` vault staging passed to Hermes (never executed).
  - **Images (`image 0.25.10`):** Safe decoding, EXIF stripping/recording, rendered natively in terminal via `ratatui-image 12.0.0` (`default-features = false`, Kitty/Sixel/iTerm2/halfblock).
  - **Video:** Extracted into bounded keyframe strips via a **sandboxed external `ffmpeg`/`ffprobe` subprocess** if installed on `PATH` (or optional off-by-default `video-gstreamer` feature), gracefully falling back to SHA-256 + container metadata if no decoder is present — keeping `ikshakad` and default `ikshaka` free of mandatory C multimedia libraries.
- **Instant Human Override & `KillSwitch`:** Always-bound `Ctrl+Shift+K` (Kitty protocol `CSI 107;6u` + SSH/legacy-PTY `F12` / `Ctrl+X Ctrl+K`) flips lock-free `AtomicBool`, cancels active BYO Hermes sessions, revokes scoped tickets, triggers compensating cancellations, and locks the system into `HumanReviewOnly`.

```mermaid
sequenceDiagram
    autonumber
    actor Human as Stage 3 Operator (ikshaka CLI / Ratatui + OpenUI)
    participant Policy as ikshaka-policy + Sandbox + Extensions
    participant Triage as Stage 1 (petgraph + BYO /v1/systemone)
    participant Chat as Shared RSS Chatboard (feed-rs)
    participant Inv as Stage 2 (BYO Hermes Local/Container/Remote ACP)

    Chat-->>Triage: Hot IoC / CVE feed update
    Triage->>Triage: Cluster anomalous subgraph (petgraph)
    Triage->>Triage: POST /v1/systemone to BYO System-1 endpoint
    Triage->>Chat: Post Stage 1 triage summary
    Triage->>Inv: Durable redb escalation + subgraph snapshot
    Inv->>Chat: Read RSS + Stage 1 context & call score_with_stage1 via ikshaka-mcp
    Chat->>Triage: Fast batch /v1/systemone co-score + bounded TTL IoC watchlist
    Triage-->>Chat: Return calibrated probability card (suppression locked to Human)
    Inv->>Human: Stream OpenUI -> Parser -> IR -> Ratatui view
    Inv->>Policy: Request extension install or ContainmentActuator action
    Policy->>Policy: Quarantine, SHA-256, dry_run_healthcheck & risk-profile check
    Policy->>Human: Present Rust-grounded ApprovalPrompt (op, args, target)
    alt Human Approves
        Human-->>Policy: Sign scoped ApprovalTicket
        Policy-->>Inv: Execute isolated extension / ContainmentActuator apply
    else Human Triggers Kill-Switch (Ctrl+Shift+K / F12)
        Human->>Policy: Assert AtomicBool KillSwitch
        Policy-->>Triage: Pause autonomous containment
        Policy-->>Inv: Terminate session, revoke tickets & rollback_or_compensate
    end
```

### 5.5 In-App Diagnostics & Issue Reporting Pipeline (Offline Bundle + Pre-Filled GitHub Issue URL)

1. **Strict Zero-API / Zero-Token Boundary:** Ikshaka never calls `api.github.com` and never stores, reads, or embeds GitHub tokens (`keyring`, config, env, or binary).
2. **Archive Format & Schema (`ikshaka-diag-<timestamp>.tar.gz` or `.zip`):**
   - `manifest.json`: `app_version`, `os_arch`, `deployment_profile`, `stage1_backend`, `verbose_logs_included` (`bool`, default `false`), `redaction_counts`, `truncated` (`bool`), `total_bytes`, `sha256_entries`.
   - `system_summary.json`: sanitized OS/hardware/profile/connector health summary.
   - `verbose_logs.jsonl` *(included **only** when opted in per report; defaults `false` and never persisted globally)*: scrubbed `tracing` JSON lines from the bounded in-memory ring buffer.
3. **Dual-Pass Scrubbing & Blob Exclusion (`DiagnosticScrubber`):** Prefix + delimiter-aware Shannon entropy scrubber + RFC1918/ULA/FQDN/username pseudonymizer; unconditionally excludes `ArtifactVault` blobs, `raw_ref` payloads, and raw `process_ctx.cmdline`.
4. **Explicit Size Caps & Symlink-Safe Export:** **`<= 2 MiB` uncompressed / `<= 512 KiB` compressed** (dropping oldest log lines first with `truncated: true`), flat `0644` archive paths, written via `O_NOFOLLOW` / `0600` (works offline via `ikshaka diag export --out` even when `ikshakad` is down).
5. **Mandatory Preview & Pre-Filled GitHub Issue URL (`<= 2,000` bytes):** `ikshaka-openui` / `ikshaka-tui` renders `DiagnosticPreview` before any file write or `@OpenUrl` (`https://github.com/aka-0x4C3DD/ikshaka/issues/new?template=bug_report.yml&...`). TUI/SSH and `OnPremAirGapped` modes suppress browser launch and display the copyable URL + local archive path.

---

## 6. Deployment Profiles, On-Prem vs. Hybrid Topologies & Hardware Sizing

### 6.1 Five Supported Deployment Profiles (`2` Binaries, `3` Linux Packages)

| Deployment Profile | Packages / Binaries Installed | How It Connects & Operates |
|---|---|---|
| **1. Production SOC Server** | `ikshaka-daemon` (`ikshakad`, CLI optional) | Headless backend on dedicated Linux server; zero GUI/X11/Wayland/GStreamer deps; controlled via `/v1/system` UDS/mTLS API. |
| **2. Remote SSH Administration** | `ikshaka-daemon` + `ikshaka-cli` (`ikshaka` meta-package) | Admin SSHes onto the SOC box and runs CLI automation or `ikshaka` Ratatui/OpenUI TUI over local `0600` UDS. |
| **3. Analyst Workstation** | `ikshaka-daemon` + `ikshaka-cli` (`ikshaka` meta-package) | Full local daemon + terminal OpenUI/Ratatui workbench (Kitty/Sixel/halfblock image preview + local `ikshaka-sandbox`). |
| **4. Remote Analyst Console** | `ikshaka-cli` (`ikshaka` only) | Lightweight client binary connecting over authenticated `quinn` QUIC mTLS to a remote `ikshakad` cluster. |
| **5. Air-Gapped vs. Hybrid Enclave** | Topology A (`OnPremAirGapped`) or B (`HybridEdgeCloud`) | Applied to Profiles 1–4 via policy: On-Prem blocks internet egress (local BYO System-1 + local LLM + local RSS mirror); Hybrid allows PII-scrubbed egress to cloud Jev / LLMs / live feeds. |

```mermaid
flowchart TB
    subgraph OnPrem["Topology A: Air-Gapped On-Prem Enclave"]
        S_A["Sensors: Velociraptor / Suricata / Zeek / OTLP / TOML"] --> D_A["ikshakad (Headless Rust Daemon)"]
        D_A -->|"POST /v1/systemone"| K_A["BYO Local System-1 (Kev / SemIf-OpenJev --offline)"]
        D_A <-->|"Local Sandbox / Container ACP"| H_A["BYO Hermes Agent + Local LLM (vLLM/llama.cpp)"]
        M_A["Internal RSS / MISP Mirror"] --> D_A
        UI_A["ikshaka CLI + Ratatui/OpenUI TUI (0600 UDS / QUIC mTLS)"] <--> D_A
    end

    subgraph Hybrid["Topology B: Hybrid Edge + Cloud"]
        S_B["On-Prem Sensors"] --> D_B["ikshakad + PII Redaction Gate"]
        D_B -->|"Local Fast Path"| K_B["Optional Local BYO Kev / SemIf-OpenJev"]
        D_B -->|"Scrubbed Window Only"| J_B["BYO Cloud Jev (api.typesafe.ai/v1/systemone)"]
        D_B <-->|"Sandbox / Container / Remote ACP"| H_B["BYO Hermes Agent"]
        H_B -->|"Allowlisted Egress Proxy"| C_B["Cloud Reasoning LLM + Live RSS"]
        UI_B["ikshaka CLI + Ratatui/OpenUI TUI (QUIC mTLS)"] <--> D_B
    end
```

### 6.2 Hardware Sizing Reference (Operator-Managed BYO Models)

*Note: Hardware below reflects the operator's external BYO Stage 1 / Stage 2 model deployment; `ikshakad` + `ikshaka` themselves require minimal CPU/RAM.*

| Profile | Target Telemetry Rate | Ikshaka Host (`ikshakad`) | External BYO Stage 1 / Stage 2 Sizing |
|---|---|---|---|
| **Dev / Edge Lab** | Single host + lab PCAPs (`<=1k` EPS) | 2–4 vCPU, 2–4 GB RAM | Operator CPU-only `SemIf` GGUF (`~1.5–3 GB`), Apple M-series MLX (`~9–12 GB`), or 16–24 GB GPU (`Kev-4B`), plus local/cloud Hermes |
| **Mid-Size SOC** | 50–250 endpoints (`5k–20k` EPS) | 8–16 vCPU, 16–32 GB RAM, NVMe | 24–48 GB GPU for external `SemIf` `27B-exl3` / `Kev-9B` + separate LLM host or cloud API |
| **Production High-Volume SOC** | 500–5,000+ endpoints (`50k+` EPS) | 16–32+ vCPU, 64+ GB RAM, NVMe RAID + BYO Parquet/ClickHouse sink | `>=80 GB` H100/H200 for `Kev-27B` or pooled `/v1/systemone` + dedicated Stage 2 cluster |
