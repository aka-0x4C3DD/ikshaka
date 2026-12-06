# Ikshaka Security Threat Model, Autonomy Boundaries & Governance Controls

**Status:** Verified Security Architecture Baseline (`M7`, `2026-12-06`, Zero Application Code)
**Scope:** End-to-end STRIDE threat model, trust boundaries (`TB-1`–`TB-8`), 3-transport BYO Hermes perimeter (`Local` OS sandbox, `Container` hardened, `Remote` SSH/mTLS gateway), `ikshaka-extensions` dynamic tool/MCP/skill lifecycle, `ContainmentActuator` rollback/compensation contract, asymmetric Stage 1–2 Chatboard learning, `Strict`/`Balanced`/`Flexible` security profiles, risk-based `ApprovalGate`, instant `KillSwitch`, browser/network/OpenUI/license boundaries, and M1–M7 normative advisories.
**Baseline Alignment:** [`docs/architecture/system-architecture.md`](../architecture/system-architecture.md), [`docs/feasibility/grill-me-analysis.md`](../feasibility/grill-me-analysis.md), [`docs/IMPLEMENTATION_PLAN.md`](../IMPLEMENTATION_PLAN.md), [`design/README.md`](../../design/README.md), and [`GEMINI.md`](../../GEMINI.md).

---

## 1. System Scope, High-Value Assets & Trust Boundaries

Ikshaka operates as a 2-binary pure-Rust 3-stage security monitoring, analysis, and response platform spanning untrusted network/endpoint telemetry, 100% BYO Stage 1 System-1 endpoints (`POST /v1/systemone`), 100% BYO Stage 2 agent runtimes (`Hermes Agent` across Local, Container, or Remote transports with `ikshaka-mcp` and isolated extensions), and a headless CLI + `ratatui` / OpenUI Stage 3 human oversight plane (`ikshaka`, zero desktop GUI/Iced/GTK/Wayland/Electron).

### 1.1 High-Value Assets (`A1`–`A6`)

| Asset ID | Asset Name | Location / Crates | Security Objective |
|---|---|---|---|
| **A1** | **Fleet `root`/`SYSTEM` Execution Plane** | Velociraptor endpoint agents (`:8001` mTLS), `suricatasc`, host firewall/process containment hooks (`ikshaka-policy`, `ikshaka-ingest`) | Integrity & strict authorization: prevent unauthorized remote code execution, lateral remediation, or self-DoS on `ProtectedAssets`. |
| **A2** | **`ApprovalGate`, `SecurityProfile` & `KillSwitch` Integrity** | `ikshaka-policy`, `ikshaka-openui`, `ikshaka-tui`, `ikshaka-cli`, `rusqlite` audit ledger | Non-bypassable human authority: Stage 1/2 agents cannot forge/reuse `ApprovalTicket`s, hide true op/args diffs, weaken active profile floors, or clear `KillSwitch`. |
| **A3** | **Stage 2 BYO Hermes Perimeter & Isolated Extensions** | `ikshaka-investigate`, `ikshaka-sandbox`, `ikshaka-extensions`, `~/.hermes/` (`skills/`, `memories/`, `cron/`, `plugins/`, `config.yaml`), isolated extension store | Integrity & containment: prevent prompt-injected or unapproved installation/escalation of tools, MCP servers, packages, skills, or sibling state, and prevent third-party extensions from mutating Ikshaka core. |
| **A4** | **Cryptographic Keys & API Secrets** | `keyring 4.2.0` + `zeroize 1.9.2` (BYO System-1 keys, cloud LLM keys, Velociraptor RO/RW mTLS certs, QUIC/SSH/ACP short-lived creds, Zeek CURVE keys) | Confidentiality: zero plaintext secrets on disk configs, logs, core dumps, or swapped RAM; **zero GitHub API/PAT tokens** are ever stored in `keyring`, configs, env, or binaries (R3 zero-token invariant). |
| **A5** | **Raw Telemetry, PII & Forensic Artifacts** | `ikshaka-storage` (`ArtifactVault`, `rusqlite`, `redb`), `EventEnvelope` v1 (`raw_ref`, `process_ctx.cmdline`), `DiagnosticBundle` exports | Confidentiality & tamper-evidence: raw artifacts never leave on-prem in Hybrid mode or via `DiagnosticBundle` exports; tamper-evident `integrity_sha256` & `sha256` blobs. |
| **A6** | **Stage 1/2 Classification & Threat-Intel Integrity** | `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard` (`EntityGraph`, `ChatboardPost`, `TriageVerdict`) | Availability & integrity: resist telemetry floods, prompt injection via RSS/logs, and silent System 1 degradation. |

### 1.2 Canonical Component & Port Pin Reference

This threat model binds strictly to the **15 workspace crates** (**13 library crates** + **2 binary targets**) and **15 `ikshaka-core` port contracts**:

- **13 Library Crates:** `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`, `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-ingest`, `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard`, `ikshaka-investigate`, `ikshaka-openui`, `ikshaka-tui`.
- **2 Binary Targets:** `ikshaka-daemon` *(binary: `ikshakad` — headless backend, zero GUI/TUI dependencies)*, `ikshaka-cli` *(binary: `ikshaka` — independent CLI + `ratatui`/`crossterm` TUI with modular OpenUI rendering)*.
- **15 `ikshaka-core` Port Contracts:** `TelemetrySource`, `EventBus`, `EntityGraphEngine`, `System1Classifier`, `AgentTransport`, `DeepAgentSession`, `ExtensionManager`, `ContainmentActuator`, `ChatboardHub`, `ApprovalGate`, `KillSwitch`, `OpenUiPipeline`, `MediaAnalyzer`, `ArtifactVault`, `DiagnosticExporter`.
- **Canonical `EventEnvelope` v1 Security Fields:** `event_id` (UUIDv7), `schema_version` (`1`), `ingest_ts`, `source_ts` (`>5s` skew -> `clock_skew_warn` in `quality_flags`), `source_kind` (`velociraptor | suricata | zeek | otel | syslog | jsonl | webhook | ocsf | custom`), `source_instance`, `host_id`, `tenant_scope`, `severity` (`info | low | medium | high | critical`), `confidence` (`0.0..=1.0`), `entities` (`Vec<EntityRef>` covering `Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`, `Rule`), `network_tuple`, `process_ctx` (`pid`, `ppid`, `exe`, `cmdline`, `uid`, `sha256`), `mitre_tactics`, `raw_ref` (`Option<ArtifactId>`), `trace_id`, `span_id`, `redaction_state` (`raw_local | pii_scrubbed`), and `integrity_sha256`.
- **External Wire & BYO Runtime Pins:**
  - **Velociraptor `v0.77.4` (`AGPL-3.0`):** mTLS gRPC on `:8001` (`api/proto/api.proto`, `tonic 0.14.9`).
  - **Suricata `8.0.8` (`GPL-2.0`):** External OS process emitting EVE JSON via `unix_stream`, `unix_dgram`, `eve.json`, `redis 1.8.3` Streams (`XREADGROUP`/`xadd`), or `syslog`, controlled only via `suricatasc` `unix-command` socket.
  - **Zeek `v9.0.2` / `v8.0.12` (`BSD-3-Clause`):** JSON logs (`LogAscii::use_json = T`), Zeek 9.0 `Cluster::listen_websocket()` (`v1/messages/json`, `tokio-tungstenite 0.30.0`), or ZeroMQ (`zeek_cluster_zeromq_log_push_drops_total`).
  - **OpenTelemetry (`opentelemetry-proto 0.33.1`) & Declarative Collectors:** Embedded Rust OTLP gRPC `:4317` / HTTP `:4318` + JSONL / TLS Syslog / Webhook / OCSF-ECS receivers + `0600` UDS/mTLS `EventEnvelope` socket.
  - **Stage 1 BYO System-1 (`POST /v1/systemone` + `GET /v1/models`):** Strictly System-1 non-autoregressive models only (zero bundled Python venvs or weights). Supports operator-supplied `Kev` (`kev.serve` / HF weights, `8k` `<=9B` / `65k` `27B`), external `/v1/systemone`-wrapped `SemIf-OpenJev` (`noul`/`choice<=16` only, `<=4,000`-token fail-closed cap, `trust_remote_code=False`, `allow_nan=False`, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`), or TypeSafe cloud `Jev` (`api.typesafe.ai/v1/systemone`, `64k`/`262k`, gated `box`).
  - **Stage 2 BYO Hermes Agent (`NousResearch/hermes-agent v0.23.6`+ or future ACP agents):** Plug-and-play via `agent-client-protocol 5.6.1` across Local OS sandbox, hardened Container, or Remote SSH/mTLS ACP gateway, plus embedded Rust `ikshaka-mcp` (`rmcp 3.12.1`) and isolated `ikshaka-extensions`.
  - **Stage 3 QUIC & TUI (`quinn 0.11.12` + `rustls 0.23.48`, `ratatui 0.30.2`, `crossterm 0.29.0`, `openui-lang 0.1.1`):** Headless CLI + native terminal OpenUI rendering; local `0600` UDS or QUIC mTLS attach to `ikshakad`.
  - **In-App Diagnostics & Issue URL (`flate2 1.1.11`, `tar 0.4.46`, `zip 9.9.0`, `url 2.5.9`):** Strictly offline local bundle export (`<= 2 MiB` uncompressed / `<= 512 KiB` compressed) + pre-filled GitHub Issue URL (`<= 2,000` bytes). **Zero** `api.github.com` calls and **zero** GitHub tokens.

### 1.3 Data-Flow & Trust Boundaries (`TB-1` through `TB-8`)

```mermaid
flowchart LR
    subgraph UntrustedEdge["TB-1: Untrusted Telemetry Edge"]
        VEL["Velociraptor :8001 mTLS"]
        SUR["Suricata unix_stream / Redis / EVE"]
        ZEEK["Zeek JSON / WS / ZMQ"]
        OTEL["OTLP & TOML/Syslog/Webhook/UDS"]
    end

    subgraph Daemon["Ikshaka Trusted Rust Core (ikshakad)"]
        ING["ikshaka-ingest -> EventEnvelope v1"]
        BUS["ikshaka-bus (P0/P1/P2 + redb)"]
        GRAPH["ikshaka-graph (petgraph)"]
        TRIAGE["ikshaka-triage (/v1/systemone Client)"]
        CHAT["ikshaka-chatboard (feed-rs)"]
        INV["ikshaka-investigate (3-Transport ACP + ikshaka-mcp)"]
        SBX["ikshaka-sandbox (Local OS / Hardened OCI)"]
        EXT["ikshaka-extensions (Quarantine / Pin / Rollback)"]
        POL["ikshaka-policy (Profiles + ApprovalGate + KillSwitch + Scrub)"]
        STOR["ikshaka-storage + keyring (TB-7)"]
    end

    subgraph TB2["TB-2: BYO System-1 (/v1/systemone)"]
        SYS1_L["On-Prem BYO Kev / SemIf-OpenJev"]
        JEV["Cloud BYO Jev (api.typesafe.ai)"]
    end

    subgraph TB3["TB-3: Untrusted Feeds"]
        RSS["CISA KEV / NVD / MISP RSS"]
    end

    subgraph TB4["TB-4: BYO Stage 2 Agent"]
        HERMES["BYO Hermes (Local Sandbox / Hardened Container / Remote SSH+mTLS)"]
    end

    subgraph TB5["TB-5: Egress & Response"]
        PROXY["Allowlisted Browser/HTTP Proxy"]
        ACT["Velociraptor RW / suricatasc / Host Firewall"]
    end

    subgraph TB6["TB-6: Stage 3 Terminal Oversight (UDS / quinn mTLS)"]
        CLI["ikshaka CLI + ikshaka-openui -> ratatui TUI"]
    end

    subgraph TB8["TB-8: Local Diagnostic Export & Pre-Filled URL"]
        DIAG["Local Bundle (.tar.gz / .zip) + Pre-Filled Issue URL"]
    end

    UntrustedEdge -->|TB-1| ING --> BUS --> GRAPH --> TRIAGE
    TRIAGE <-->|TB-2| SYS1_L
    TRIAGE <-->|TB-2 PII-Scrubbed| JEV
    RSS -->|TB-3 untrusted_rss| CHAT
    TRIAGE <--> CHAT
    INV <--> CHAT
    INV <-->|TB-4 Local/Container/Remote + RO/Policy| HERMES
    SBX -.->|TB-4 OS/OCI Perimeter| HERMES
    INV <--> EXT --> POL
    HERMES -->|TB-5| PROXY
    POL -->|TB-5 RW certs + KillSwitch check| ACT
    INV --> POL
    TRIAGE --> POL
    BUS & CHAT & POL & INV & EXT --> STOR
    POL <-->|TB-6 ApprovalPrompt + KillSwitch| CLI
    INV & CHAT & BUS <-->|TB-6 /v1/system + QUIC| CLI
    POL -->|TB-8 Scrubbed| DIAG
    CLI -->|TB-8 Previewed| DIAG
```

| Boundary | Crossing Entities | Primary Security Invariant |
|---|---|---|
| **TB-1** | External sensors (`Velociraptor`, `Suricata`, `Zeek`, `OTLP`, TOML/Syslog/Webhook/UDS) -> `ikshaka-ingest` | Authenticated sensor identity (mTLS / `0600` Unix socket), schema validation, `integrity_sha256` & `ingest_ts` stamping, strict payload size/rate caps. |
| **TB-2** | `ikshaka-triage` -> BYO `/v1/systemone` (`Kev`, external `SemIf-OpenJev`, or `Jev`) | System-1 endpoints only; endpoint token caps (`<=4k` SemIf fail-closed, `<=6k` `Kev<=9B`, `<=48k` `Kev-27B`/`Jev`), `<untrusted_telemetry>` framing, bearer token in `keyring`, deterministic PII/secret scrubbing + raw-blob block before cloud `Jev`. |
| **TB-3** | External RSS/Atom feeds (`feed-rs`) -> `ikshaka-chatboard` <-> Stage 1 & Stage 2 | Immutable Rust-enforced provenance tags (`rss`, `stage1`, `stage2`, `human`), `<untrusted_rss>` delimiter escaping, zero direct execution from feed content. |
| **TB-4** | `ikshaka-investigate` + `ikshaka-sandbox` + `ikshaka-extensions` <-> 3-Transport BYO Hermes (`Local` / `Container` / `Remote`) | Local: Ikshaka OS sandbox RO mounts & isolated creds; Container: non-root `--cap-drop=ALL` & cgroups; Remote: mTLS/SSH short-lived creds & `ikshaka-mcp` gateway (**explicit zero claim of remote host sandboxing**); isolated extension lifecycle outside Ikshaka core; zero Hermes code modification. |
| **TB-5** | Stage 2 / `ikshaka-policy` -> Browser/HTTP egress & Containment targets | Connect-time DNS-rebinding/SSRF/IMDS block (`to_ipv4_mapped()`, redirect hop re-validation, `SocketAddr` pinning); On-Prem default-deny egress; dual Velociraptor RO/RW certs; `ProtectedAssets` lock; `KillSwitch` pre-flight check. |
| **TB-6** | `ikshakad` (`/v1/system`, `0600` UDS, `quinn` mTLS) <-> `ikshaka` (`ikshaka-cli` + `ikshaka-openui` + `ikshaka-tui`) | Authenticated local UDS (`SO_PEERCRED`) or QUIC mTLS, OpenUI `Effect` Policy Filter, Rust ground-truth `ApprovalPrompt` `(op, args_digest, target, session_id)`, bounded media decode, `Ctrl+Shift+K` / `F12` `KillSwitch`. |
| **TB-7** | Host Storage, OS Keyring & License Perimeter (`ikshaka-storage`, `Cargo.toml`) | `keyring 4.2.0` + `zeroize 1.9.2`, `0700`/`0600` vault ACLs, `PR_SET_DUMPABLE=0`, process/wire-only `AGPL-3.0`/`GPL-2.0` isolation enforced by `cargo-deny`. |
| **TB-8** | `ikshaka-policy` / `ikshaka-openui` / `ikshaka-cli` -> Local archive + Browser `@OpenUrl` | Dual-pass `DiagnosticScrubber`, `ArtifactVault`/`raw_ref` exclusion, per-report default-OFF opt-in verbose logs, `<= 2 MiB`/`<= 512 KiB` caps, flat archive paths + `O_NOFOLLOW`/`0600` write, zero GitHub API/tokens, mandatory preview + TUI copyable-URL fallback. |

---

## 2. Full STRIDE Threat Matrix (7 Domains)

### 2.1 Domain A — Telemetry Ingestion (`ikshaka-ingest`, `ikshaka-bus`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ING-S1** | **S**poofing | Rogue endpoint or LAN attacker pushes forged OTLP (`:4317/:4318`), Zeek WS, Webhook/Syslog, or Velociraptor events. | `ikshaka-ingest`, `EventEnvelope` | Mandatory mTLS (`rustls 0.23.48`) with pinned client CA for Velociraptor `:8001`, OTLP, TLS Syslog, and BYO collector sockets; `0600` Unix socket DAC + `SO_PEERCRED` for Suricata/local collectors. |
| **ING-T1** | **T**ampering | In-flight or post-ingest tampering with `severity`, `source_ts`, or raw event bodies to conceal lateral movement. | `ikshaka-ingest`, `ikshaka-storage` | Compute `integrity_sha256` at normalization edge; store raw payloads write-once in `ArtifactVault` (`sha256:...`); preserve `source_ts` alongside authoritative daemon `ingest_ts` (skew `>5s` sets `clock_skew_warn` without dropping). |
| **ING-R1** | **R**epudiation | Compromised sensor claims an alert was never emitted or was altered after ingestion. | `ikshaka-ingest`, `rusqlite` | Record append-only UUIDv7 `event_id`, `source_instance`, `raw_ref` (`ArtifactId`), and `integrity_sha256` in SQLite WAL. |
| **ING-I1** | **I**nfo Disclosure | Raw `process_ctx.cmdline`, OTLP attributes, or HTTP auth headers leak credentials into daemon logs or Hybrid payloads. | `ikshaka-ingest`, `tracing` | Structured `tracing` redaction forbids logging raw `cmdline`/headers; `ArtifactVault` restricted to `0700`/`0600`; `redaction_state` (`raw_local \| pii_scrubbed`) enforced on every `EventEnvelope`. |
| **ING-D1** | **D**enial of Service | Telemetry flood (`>50k` EPS), malformed TOML-mapped JSON, or `critical` alert spam starves `KillSwitch` or approvals. | `ikshaka-bus`, `ikshaka-ingest` | Strict frame byte caps; dedicated un-sheddable internal control channels for `KillSwitch` & `ApprovalGate`; bounded `tokio::sync::mpsc` telemetry queues with per-sensor rate caps and 3-tier `P0`/`P1`/`P2` shedding (`TelemetryShed`). |
| **ING-E1** | **E**levation of Privilege | Path traversal in Velociraptor VFS filename, OTLP parser bug, or Suricata packet-parser exploit escalates to `ikshakad`. | `ikshaka-ingest`, `ArtifactVault` | Strictly typed `prost`/`serde` parsers; content-addressed `sha256` paths ignore sensor-supplied filenames; external Suricata owns `CAP_NET_RAW` while `ikshakad` drops capture capabilities. |

### 2.2 Domain B — Stage 1 Fast Triage (`ikshaka-graph`, `ikshaka-triage`, BYO `/v1/systemone`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST1-S1** | **S**poofing | Rogue local/network service spoofs BYO `/v1/systemone` (`Kev`, `SemIf-OpenJev`, `Jev`), or operator's external deployment serves unverified weights. | `ikshaka-triage` | Authenticate `/v1/systemone` via TLS/UDS `SO_PEERCRED` + bearer key from `keyring 4.2.0`; validate `x-typesafe-request-id` and calibrated probability ranges (`0.0..=1.0`, `allow_nan=False`). |
| **ST1-T1** | **T**ampering | Prompt injection in `process_ctx.cmdline` / HTTP `User-Agent`, poisoned Chatboard watchlist suppression, or `SemIf-OpenJev` `10/36` option-order flips forces `Benign`. | `ikshaka-triage`, `ikshaka-chatboard`, `System1Classifier` | Wrap serialized subgraph text inside `<untrusted_telemetry>` framing (§6.2); inject `"insufficient"` option and deterministic `petgraph` anomaly floors (high-severity/lateral-movement rules **cannot** be downgraded to `Benign` by System 1 alone); **asymmetric Chatboard rule:** Stage 2 `propose_ioc_watchlist` additions are bounded by TTL/cardinality and cannot suppress rules, while any whitelisting or alert suppression requires an explicit Stage 3 `ApprovalTicket`. |
| **ST1-R1** | **R**epudiation | Stage 1 issues autonomous `ImmediateContainment` without verifiable evidence of why it fired. | `ikshaka-triage`, `ikshaka-policy` | Persist `prompt_sha256`, `model` identifier, rule IDs, raw logits + calibrated probabilities, active `SecurityProfile`, `TriageVerdict`, and rollback metadata atomically to `redb` + SQLite before dispatch. |
| **ST1-I1** | **I**nfo Disclosure | Cloud `Jev` (`api.typesafe.ai`) or remote BYO `/v1/systemone` receives internal IPs, hostnames, usernames, or secrets. | `ikshaka-triage`, `ikshaka-policy` | Mandatory `ikshaka-policy` pseudonymizer + secret scrubber (`redaction_state = pii_scrubbed`) before any non-local `/v1/systemone` dispatch (§6.1); bearer tokens kept in `zeroize::Zeroizing`; air-gap profile blocks non-LAN endpoints. |
| **ST1-D1** | **D**enial of Service | High-cardinality synthetic IPs exhaust `petgraph` RAM, exceed configured `/v1/systemone` token ceilings (`<=4k`/`<=8k`/`<=64k`), or send unsupported `score`/`box`. | `ikshaka-graph`, `ikshaka-triage` | Bounded sliding-window `EntityGraph`; pre-dispatch token/primitive capability guard; circuit breaker transitions cleanly to `System1Degraded` + `HumanReviewBacklog` (§6.3). |
| **ST1-E1** | **E**levation of Privilege | Uncalibrated System-1 weights or permissive config triggers broad containment. | `ikshaka-triage`, `ikshaka-policy` | `ikshaka-triage` holds **zero** direct containment capability; all actions route through `ikshaka-policy` (`Strict`/`Balanced`/`Flexible`), `ProtectedAssets` blocklist, and `KillSwitch`; uncalibrated endpoints default Tier 1 containment to `Human-Approved`. |

### 2.3 Domain C — Stage 2 BYO Hermes, Isolated Extensions & Chatboard (`ikshaka-investigate`, `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST2-S1** | **S**poofing | Malicious RSS item, rogue MCP tool, or unauthenticated remote ACP peer impersonates `Stage 1` or `Human` authority. | `ikshaka-chatboard`, `ikshaka-investigate`, `ikshaka-mcp` | Immutable Rust-assigned provenance tag (`rss`, `stage1`, `stage2`, `human`) on `ChatboardPost`; Remote ACP mandates mTLS / SSH host+key pinning with short-lived scoped tokens; `ikshaka-extensions` verifies SHA-256 + manifest signature. |
| **ST2-T1** | **T**ampering | Prompt injection in RSS (`feed-rs`) or forensic file coerces Hermes (`guard_agent_created=False`, `skills_guard.py` write-API blind spot) to rewrite `~/.hermes/`, drop `PYTHONPATH` hijack scripts, flood `score_with_stage1`, suppress Stage 1 alerts, or mutate Ikshaka core. | `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-investigate`, `ikshaka-chatboard` | **Transport-Specific Isolation + Non-Core Extension Perimeter** (§3): Local OS sandbox mounts `~/.hermes/` + sibling dirs `ro` and locks env vars; Container runs non-root `--cap-drop=ALL`; extensions install only into an isolated non-core directory after quarantine & approval; `<untrusted_rss>`/`<untrusted_telemetry>` full XML escaping; `score_with_stage1` is rate/batch capped and asymmetric Chatboard rules forbid unapproved alert suppression/whitelisting. |
| **ST2-R1** | **R**epudiation | BYO Hermes summarizes `terminal()` / VQL / browser / MCP calls deceptively in prose, or remote session acts outside scope. | `ikshaka-investigate`, `rusqlite` | Every ACP JSON-RPC call, `ikshaka-mcp` gateway invocation, proxy HTTP fetch, and bound `ApprovalTicket` SHA-256 is logged to hash-chained SQLite WAL; `ApprovalPrompt` renders Rust ground truth (§6.2). |
| **ST2-I1** | **I**nfo Disclosure | Prompt-injected Hermes pivots via `browser_*` / `web_search` / `curl` to IMDS (`169.254.169.254` / `::ffff:169.254.169.254` / `fd00:ec2::254`) or exfiltrates host credentials across Local/Container/Remote session boundaries. | `ikshaka-investigate`, `ikshaka-policy` | Rust connect-time SSRF proxy (§5.1) + sandbox netns; On-Prem default-deny egress; zero host/daemon master credentials passed into Local sandbox, Container env, or Remote ACP sessions (short-lived scoped session tokens only). |
| **ST2-D1** | **D**enial of Service | Alert storm, runaway `delegate_task` recursion, or unpinned extension build exhausts host CPU/RAM/disk. | `ikshaka-investigate`, `ikshaka-sandbox` | Bounded `tokio::sync::Semaphore` sessions (`2–4`) + `petgraph` priority queue (§6.3); container cgroup CPU/RAM/PID limits (`--pids-limit`, memory cap); per-turn wall-clock caps; `cronjob` auto-spawning disabled without approval. |
| **ST2-E1** | **E**levation of Privilege | Hermes silently installs an unapproved MCP server/skill/package, escalates permissions across `Strict`/`Balanced`/`Flexible`, or invokes Velociraptor RW `CreateHunt` via `ikshaka-mcp`. | `ikshaka-extensions`, `ikshaka-policy` | Independent Rust `ApprovalGate` enforces risk-based authorization (`AllowOnce` / scoped to exact `(op, args_digest, target, session_id)` — `allow_always` forbidden for installs/high-blast actions); quarantine->inspect->pin->rollback mandatory; Velociraptor RW cert unlocked only inside `ikshaka-policy`. |

### 2.4 Domain D — Stage 3 Terminal Oversight, Modular OpenUI & Multimodal (`ikshaka-openui`, `ikshaka-tui`, `ikshaka-cli`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST3-S1** | **S**poofing | Unauthorized workstation attaches to `ikshakad` `/v1/system` or QUIC endpoint to sign approvals, switch security profiles, or clear `KillSwitch`. | `ikshakad`, `quinn`, `axum` | Local access requires `0600` UDS (`SO_PEERCRED` UID verification); remote attach enforces QUIC mTLS (`quinn 0.11.12` + `rustls 0.23.48` pinned client CA); operator identity recorded on every ticket, profile change, and `KillSwitch` reset. |
| **ST3-T1** | **T**ampering | Compromised agent streams crafted OpenUI text to fake an `ApprovalPrompt`, inject terminal ANSI escape sequences, or trigger silent `Mutation`/`@Run`/`@OpenUrl`. | `ikshaka-openui`, `ikshaka-policy` | **Rust `Effect` Policy Filter** (§5.2) strips ANSI/control escapes in `OpenUiIr`, gates `Mutation`/`@Run`/`@OpenUrl`, and binds `ApprovalPrompt` exclusively to Rust `ApprovalRequest` ground truth (§6.2). |
| **ST3-R1** | **R**epudiation | Operator disputes approving an action, rolling back an extension, or toggling `KillSwitch`. | `ikshaka-policy`, `rusqlite` | Record operator identity, UTC timestamp, `ApprovalRequest` SHA-256, exact bound `(op, args_digest, target, session_id)`, active `SecurityProfile`, and `KillTriggerSource` in hash-chained SQLite WAL. |
| **ST3-I1** | **I**nfo Disclosure | `MarkdownBlock` external URLs or `@OpenUrl` leak incident fields via query parameters; uploaded images leak EXIF GPS. | `ikshaka-openui`, `image` | External URL auto-loading disabled in `MarkdownBlock`; `@OpenUrl` restricted to `https://` with confirmation (suppressed to copyable URL in SSH TUI); `image 0.25.10` safely decodes & strips EXIF unless retained locally for forensics. |
| **ST3-D1** | **D**enial of Service | Decompression-bomb image, malformed video/PCAP, or 100k-node `EntityGraph` freezes `ratatui` or blocks `KillSwitch`. | `ikshaka-openui`, `ikshaka-tui` | Bounded worker media decode (`image` pixel/RAM caps; sandboxed external `ffmpeg` time/frame limits); `EntityGraph` capped at `<=250` nodes; OpenUI nesting `<=32`; `<=30 Hz` coalesced redraw; lock-free `Ctrl+Shift+K` / `F12` `KillSwitch` outside render loop. |
| **ST3-E1** | **E**levation of Privilege | Malicious uploaded binary/video exploits parser or runs on host; OpenUI crashes conventional CLI automation. | `MediaAnalyzer`, `ikshaka-cli` | Arbitrary files stored write-once `0400` in `ArtifactVault` and never executed; external `ffmpeg`/`ffprobe` runs inside `ikshaka-sandbox`; conventional CLI subcommands never initialize OpenUI or TUI. |

### 2.5 Domain E — OS Keyring, Lean Storage, IPC & License Perimeter (`ikshaka-storage`, `ikshaka-policy`, `ikshakad`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **STO-S1** | **S**poofing | Local unprivileged user queries `ikshakad` `/v1/system` control endpoint to extract state or reset `KillSwitch`. | `ikshakad`, `axum` | Local control plane binds strictly to `0600` owner-only UDS (`SO_PEERCRED`) or authenticated loopback mTLS — never unauthenticated `0.0.0.0` HTTP. |
| **STO-T1** | **T**ampering | Local attacker alters `rusqlite` ledger, `redb` outbox, installed extensions, or `ArtifactVault` blobs. | `ikshaka-storage`, `ikshaka-extensions` | Dedicated service user (`0700` dir, `0600` files); `sha256` verification on every `ArtifactVault` and pinned extension load; `integrity_sha256` check on `EventEnvelope` & `ApprovalTicket`. |
| **STO-R1** | **R**epudiation | Deletion of local SQLite audit rows conceals profile weakening or extension tampering. | `rusqlite`, `ikshaka-policy` | Append-only audit semantics + monotonic sequence IDs + SHA-256 hash chaining across `ApprovalTicket`, `ExtensionManifest`, and profile-change rows; optional remote WORM/OTLP syslog sink. |
| **STO-I1** | **I**nfo Disclosure | Plaintext API keys (`Jev`, LLM, BYO `/v1/systemone`, Velociraptor RW cert, short-lived ACP creds) leak via disk, env, swap, or core dumps. | `ikshaka-storage`, `keyring`, `zeroize` | Exclusive OS `keyring 4.2.0` storage + **zero** GitHub API/PAT tokens anywhere; `zeroize::Zeroizing` in RAM; disable core dumps (`PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`). |
| **STO-D1** | **D**enial of Service | `ArtifactVault` or optional Parquet lake growth exhausts disk, halting `redb` outbox commits. | `ikshaka-storage` | Disk watermark retention policy warns Stage 3 at 80% and sheds oldest low-priority `P2` raw blobs before starving `redb` / `rusqlite` audit stores. |
| **STO-E1** | **E**levation of Privilege | `AGPL-3.0` (`Velociraptor`), `GPL-2.0` (`Suricata`), or `WTFPL` (`ffmpeg-next`) code links into Rust binaries, or GUI/C libs enter `ikshakad`. | Build / OBS Packaging | Process & wire isolation only; `cargo-deny 0.22.3` bans `AGPL-*`/`GPL-*`/`WTFPL`; CI asserts zero Iced/GTK/Wayland/GStreamer deps in default `ikshakad` / `ikshaka` OBS packages. |

### 2.6 Domain F — Hybrid Cloud Egress (`ikshaka-policy` -> BYO Cloud System-1 / LLM / Live RSS)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **HYB-S1** | **S**poofing | DNS poisoning or TLS MITM intercepts outbound cloud `Jev` or Stage 2 LLM traffic. | `ikshaka-triage`, `ikshaka-investigate` | Enforce TLS 1.3 via `rustls 0.23.48` with `webpki-roots` / `try_with_platform_verifier`; reject plaintext HTTP for all cloud endpoints. |
| **HYB-T1** | **T**ampering | Compromised cloud response injects OpenUI `Mutation` or forged `ImmediateContainment`. | `ikshaka-openui`, `ikshaka-policy` | Cloud verdicts and OpenUI outputs pass through the identical local Rust `Effect` Policy Filter, `ProtectedAssets` check, and `ApprovalGate`; cloud has zero autonomous Tier 2/3 authority. |
| **HYB-R1** | **R**epudiation | Operator cannot audit what telemetry left on-prem in Hybrid mode. | `ikshaka-policy`, `rusqlite` | Log every outbound Hybrid request SHA-256, destination host, token count, and `redaction_state = pii_scrubbed` attestation in local SQLite audit ledger. |
| **HYB-I1** | **I**nfo Disclosure | Raw PCAPs, `ArtifactVault` binaries, unredacted screenshots, internal FQDNs/IPs, or credentials leave on-prem to cloud endpoints. | `ikshaka-policy` | **M1 Advisory #1 controls** (§6.1): deterministic 48–64-bit per-session pseudonymization + delimiter-aware entropy/prefix secret scrubbing + hard raw-blob & default image/thumbnail egress block. |
| **HYB-D1** | **D**enial of Service | WAN drop or cloud `Jev` HTTP `429`/`529`/`5xx` stalls SOC triage. | `ikshaka-triage`, `ikshaka-investigate` | Automatic fallback to configured local BYO System-1 endpoint (if provisioned) or deterministic `petgraph` + `HumanReviewBacklog` degradation mode (§6.3). |
| **HYB-E1** | **E**levation of Privilege | Misconfigured Hybrid toggle silently opens cloud egress inside an air-gapped enclave. | `ikshaka-policy` | Explicit startup deployment profile (`OnPremAirGapped` vs `HybridEdgeCloud`); `OnPremAirGapped` enforces runtime proxy + sandbox egress block on all non-LAN/non-allowlisted cloud endpoints. |

### 2.7 Domain G — In-App Diagnostics & Issue Reporting (`DiagnosticExporter`, `DiagnosticScrubber`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **DIAG-S1** | **S**poofing | Compromised OpenUI text alters the GitHub Issue destination URL to a lookalike phishing domain. | `ikshaka-policy`, `ikshaka-openui` | Pin exact target URL prefix `https://github.com/aka-0x4C3DD/ikshaka/issues/new` via `url 2.5.9` inside `ikshaka-policy` and validate scheme/host before `@OpenUrl` preview. |
| **DIAG-T1** | **T**ampering | Zip-Slip / Tar-Slip archive entry (`../`, leading `/`, symlink) or mismatch between previewed bytes and written archive. | `DiagnosticBundleBuilder` | Enforce flat normalized relative names (`manifest.json`, `system_summary.json`, optional `verbose_logs.jsonl`), `0644` mode, zero symlinks, and `sha256_entries` digests over exact previewed buffers. |
| **DIAG-R1** | **R**epudiation | Silent verbose log capture or export without explicit per-report user opt-in and inspection. | `ikshaka-openui`, `rusqlite` | Per-report opt-in toggle (`include_verbose_logs`) defaults strictly `false` (never persisted globally); mandatory `DiagnosticPreview` gate; SQLite audit logs export timestamp, archive SHA-256, and `verbose_logs_included`. |
| **DIAG-I1** | **I**nfo Disclosure | Diagnostic bundle or GitHub Issue URL leaks API keys (`ghp_`, `sk-`, `AKIA`, BYO keys), RFC1918 IPs, hostnames, `ArtifactVault` blobs, or verbose logs, or embeds GitHub PATs. | `DiagnosticScrubber`, `ikshaka-cli`, `ikshaka-tui` | Zero `api.github.com` calls and zero GitHub tokens anywhere; dual-pass `DiagnosticScrubber`; unconditionally exclude `ArtifactVault`/`raw_ref` blobs and raw `process_ctx.cmdline`; zero log lines or telemetry in `@OpenUrl` query params. |
| **DIAG-D1** | **D**enial of Service | Verbose `tracing` flood creates multi-GB bundles or exceeds browser/GitHub URL caps (`HTTP 414`). | `ikshakad`, `ikshaka-policy` | Bounded in-memory `tracing` ring buffer; strict archive caps **`<= 2 MiB` uncompressed / `<= 512 KiB` compressed** (oldest `verbose_logs.jsonl` lines dropped first with `truncated: true`); strict **`<= 2,000`-byte** GitHub Issue URL cap. |
| **DIAG-E1** | **E**levation of Privilege | Symlink overwrite on local export (`ln -s /etc/passwd out.tar.gz`) or shell-injected browser launch. | `ikshaka-policy`, `ikshaka-cli`, `ikshaka-tui` | Local writes enforce `O_NOFOLLOW` / canonical parent validation with `0600` mode; `@OpenUrl` uses OS argument-vector APIs (zero shell) with mandatory preview and SSH TUI copyable-URL + path fallback. |

---

## 3. BYO Hermes 3-Transport Perimeter & Dynamic Extension Lifecycle

Upstream `NousResearch/hermes-agent` (`v0.23.6` / `main`) defaults (`skills.guard_agent_created=False`, `skills_guard.py` write-API blind spot, and `HERMES_YOLO_MODE`) demonstrate why Ikshaka **never relies on an external agent's internal flags** and **never forks or modifies Hermes's source code**. Hermes owns its reasoning runtime; Ikshaka owns the transport boundary, security perimeter, `ikshaka-mcp` gateway, and extension lifecycle across three deployment modes:

### 3.1 Three Supported BYO Hermes Transports (`AgentTransport`)

| Transport Mode | Isolation & Credential Boundary | Explicit Boundary Guarantee & Honesty Invariant |
|---|---|---|
| **1. Local Binary/Process** (`ikshaka-sandbox`) | Runs by default inside an Ikshaka-managed OS sandbox (Linux `bubblewrap`/mount+net+pid+user namespaces, macOS Seatbelt, Windows AppContainer/Job Objects). Entire `~/.hermes/` (`skills/`, `memories/`, `cron/`, `plugins/`, `config.yaml`) mounted **read-only**; `HERMES_YOLO_MODE` stripped; `HERMES_HOME`/`PYTHONPATH`/`PYTHONUSERBASE`/`NODE_OPTIONS`/`LD_PRELOAD` locked; ephemeral `/scratch` `rw,nosuid,nodev,noexec`; isolated credentials; SSRF/registry-blocking egress proxy. | Full kernel/OS enforcement by `ikshakad` on the local host (`EROFS`/`EACCES` on config/skill tamper, netns egress control). |
| **2. Containerised (Docker/Podman)** | Launched with hardened OCI spec: non-root UID (`--user`), `--cap-drop=ALL`, `--security-opt=no-new-privileges`, read-only rootfs + explicit RO vs. scoped scratch volume mounts, cgroup CPU/RAM/PID limits (`--pids-limit`), and explicit isolated container network / egress proxy (`docker_egress.py` aligned). | Container runtime enforces capability, resource, FS, and network isolation without touching Hermes code inside the image. |
| **3. Remote (SSH & Authenticated mTLS ACP)** | Connects over SSH tunnel (pinned host key + dedicated short-lived key) or mutually authenticated TLS ACP (`rustls 0.23.48`) using **short-lived scoped session credentials**, strict session isolation, and Ikshaka's **`ikshaka-mcp`** capability gateway as the sole path to SOC tools, storage, and containment. | **Honesty Invariant:** Ikshaka enforces session authentication, scoping, `ikshaka-mcp` authorization, and auditability at the gateway, and **explicitly does NOT claim to sandbox the remote host OS itself**. |

### 3.2 Dynamic Tool, MCP & Skill Lifecycle (`ikshaka-extensions`)

```mermaid
flowchart TB
    DISC["1. Discovery & Preview\n(BYO Agent or Operator proposes tool / MCP / skill)"] --> QUAR["2. Off-Sandbox Quarantine\n(O_NOFOLLOW fetch outside Ikshaka core & ~/.hermes/)"]
    QUAR --> INSP["3. Security Inspection & Validation\n(SHA-256, lockfiles, dependencies, declared perms/domains)"]
    INSP --> REV["4. Risk-Based Human Review\n(Rust ApprovalPrompt: diff, hash, deps, target dir)"]
    REV -->|Approved & Ticket Bound| PIN["5. Isolated Version-Pinned Install\n(Separate extensions dir, never inside Ikshaka core)"]
    REV -->|Denied / Timeout / KillSwitch| PURGE["Purge Quarantine & Log Audit"]
    PIN --> AUDIT["6. Hash-Chained Audit & Runtime Use\n(ikshaka-mcp scoped mount / capability grant)"]
    AUDIT -->|Regression / Compromise / Request| ROLL["7. Instant Rollback & Revocation\n(Restore prior pinned version or disable cleanly)"]
```

- **Zero Silent Permission Gain:** Unverified tools, MCP servers, or skills cannot silently inherit permissions or write to Ikshaka core binaries/crates.
- **Full Lifecycle:** Every third-party extension passes **Discovery → Preview → Off-sandbox `O_NOFOLLOW` Quarantine → Security Inspection (static scan + capability manifest) → Dependency & Lockfile Validation → Permission Review → Human `ApprovalTicket` (`allow_always` disabled) → Isolated Version-Pinned Install → Hash-Chained Audit Log → Instant Rollback**.

---

## 4. Security Profiles (`Strict`, `Balanced`, `Flexible`), Risk-Based Approvals & `KillSwitch`

### 4.1 Configurable Security Profiles (`ikshaka-policy`)

Ikshaka separates risk assessment from UX friction across three operator-selectable profiles. **No profile may bypass mandatory isolation (`TB-4`), authentication (`TB-1`/`TB-6`), hash-chained auditability, or the `ikshaka-policy` security gateway.**

| Profile | Harmless Read-Only Ops (`VQL read`, `DuckDB/SQLite`, `Graph`, `Chatboard`) | Low-Blast Reversible Containment (TTL `<=15m` external IP block, non-`ProtectedAssets`) | Sensitive Writes, High-Impact Containment, External Egress, Tool/MCP/Skill Installs & Escalation |
|---|---|---|---|
| **`Strict`** | Autonomous within read-only cert & rate caps (logged) | **Human-Approved Only** (`ApprovalTicket`) | **Human-Approved Only** (`AllowOnce` bound to exact op/args/target/session) |
| **`Balanced`** *(Default)* | Autonomous within read-only cert & rate caps (logged) | Autonomous **only** if Stage 1 calibrated confidence `>=0.92`, TTL `<=15m`, `[Undo]` registered, and `System1Degraded == false`; otherwise Human-Approved | **Human-Approved Only** (`ApprovalTicket`, `allow_always` disabled) |
| **`Flexible`** | Autonomous within read-only cert & rate caps (logged) | Autonomous in `canary`/`lab` `tenant_scope` or calibrated confidence `>=0.85` with mandatory rollback metadata | Sensitive writes/Tier 2 in non-critical scopes may use bounded scoped session tickets (`AllowScopedSession` w/ TTL), while **Tier 3 Fleet-Wide, `ProtectedAssets`, External Data Egress & Extension Installs remain Human-Approved Only** |

### 4.2 Exact-Bound Approvals, `ContainmentActuator` Contract, Revocation & Instant `KillSwitch`

- **Exact Parameter Binding:** Every `ApprovalTicket` binds cryptographically via SHA-256 to `(operation_kind, canonical_arguments_digest, target_entity_or_extension, session_id, expiry_utc, operator_id)`. Any argument/target drift or expired/revoked ticket fails closed (`Deny`).
- **Independent Enforcement & Pluggable `ContainmentActuator` Contract:** `ikshaka-policy` enforces every check **independently of Hermes's own approval flags**, supports mid-session ticket revocation and instant session termination, and executes all containment strictly through `ContainmentActuator` implementations (`dry_run_healthcheck`, `apply`, `rollback_or_compensate`, persisting rollback tokens to `redb` + SQLite WAL before dispatch):
  - *Built-in Core Actuators:* Dual Velociraptor RO/RW certs (`DISABLE_DANGEROUS_API_CALLS` on RO; RW unwrapped only inside `ikshaka-policy`), shell-free `suricatasc` JSON commands, and parameterized host `nftables`/firewall sets.
  - *Pluggable External Actuators (Firewalls / EDRs / Signed Webhooks):* External enforcement integrations implement `ContainmentActuator` (never bypassing `SecurityProfile`, `ProtectedAssets`, `ApprovalTicket`, or `KillSwitch`; TLS/HMAC-signed webhook transport + SSRF/allowlist validation).
- **Instant `KillSwitch` (`Ctrl+Shift+K` / `F12` / `Ctrl+X Ctrl+K` / `ikshaka kill`):** Lock-free `AtomicBool` (`SeqCst`) + un-sheddable `P0` `HaltSignal` halts new dispatches, cancels active BYO Hermes sessions, revokes scoped tickets, marks queued `redb` actions `AbortedByKillSwitch`, invokes `ContainmentActuator::rollback_or_compensate` (`CancelHunt` / `StopFlow` / rule revert) on in-flight dispatches, transitions Stage 3 to `#14 kill-switch-active`, and stays locked until explicit authenticated human reset.

---

## 5. Browser, Network, OpenUI & License Boundaries

### 5.1 Browser & Outbound Network Egress (`ikshaka-investigate`, `ikshaka-policy`)

- **Connect-Time DNS-Rebinding, IPv4-Mapped IPv6, Redirect & Socket-Pinning SSRF Defense:**
  - Unwrap `Ipv6Addr::to_ipv4_mapped()` (`::ffff:0:0/96`) *before* IPv4 CIDR filtering.
  - Block non-`http(s)://` schemes and destinations resolving to `0.0.0.0/8`, `::/128`, `127.0.0.0/8`, `::1/128`, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), ULA (`fc00::/7`, `fd00:ec2::254`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), `192.0.0.0/24`, and multicast/reserved ranges (`224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`).
  - Disable automatic HTTP redirects or re-validate every `301`/`302`/`307`/`308` hop and **pin the validated `SocketAddr`** on `connect()`.
- **Topology A (`OnPremAirGapped`):** Default-deny all internet egress; permits only explicit internal LAN allowlist (local BYO `/v1/systemone`, local LLM, local MISP/RSS mirror).
- **Topology B (`HybridEdgeCloud`):** Explicit domain allowlist (`api.typesafe.ai`, configured cloud LLM, CISA KEV, NVD); blocks package registries (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io`, raw GitHub downloads) inside agent sandboxes (quarantine fetch runs off-sandbox via `ikshaka-extensions`); HTTP `GET` only for web research; every fetch + SHA-256 logged to SQLite WAL.

### 5.2 Native Terminal OpenUI `Effect` Policy Gate (`ikshaka-openui`, `ikshaka-policy`)

Every component parsed through `OpenUI -> openui-lang 0.1.1 -> IR -> Component Registry (13 components) -> Ratatui Renderer` passes through the Rust **Effect Policy Filter**:
- **Zero Web / Zero Desktop Surface:** Zero Electron, zero webview, zero HTML/CSS/JS, zero Iced/GTK; ANSI/control escapes stripped from rendered strings; OpenUI nesting capped at `32`; `EntityGraph` capped at `<=250` nodes; `Table` virtualized.
- **`Query(...)` / `Effect::Fetch`:** Permitted only against allowlisted read-only local `ikshakad` view queries.
- **`Mutation(...)` / `@Run` / `ActionButton`:** Converted strictly into a typed, parameter-bound `ApprovalRequest` routed through `ApprovalGate` + `KillSwitch`.
- **`@OpenUrl` / `Effect::Event("open_url")`:** Restricted to `https://` scheme, warns on query strings, requires explicit confirmation, and in SSH TUI / `OnPremAirGapped` surfaces a copyable URL instead of launching a browser. For pre-filled GitHub Issue URLs (`§6.4`), enforces pinned `https://github.com/aka-0x4C3DD/ikshaka/issues/new?...`, `<= 2,000` bytes, zero verbose logs in query params, and mandatory `DiagnosticPreview`.

### 5.3 AGPL-3.0 & GPL-2.0 License Isolation

- **`Velociraptor` (`AGPL-3.0`):** Strictly wire-isolated across mTLS gRPC `:8001` (`api.proto`). Zero Go/AGPL source or library linkage.
- **`Suricata` (`GPL-2.0`):** Strictly process-isolated as an external OS process/container via EVE JSON and `suricatasc`. Zero `libsuricata` linkage.
- **Automated Enforcement:** `cargo-deny 0.22.3` (`deny.toml`) enforces license allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC0-1.0`, `Unicode-3.0`) and fails CI on any `AGPL-*`, `GPL-*`, or `WTFPL` crate.

---

## 6. Normative Security & Resilience Advisories

### 6.1 Advisory 1 — Hybrid Cloud Egress Redaction, Raw-Blob Block & Image/Thumbnail Gate

Before any `EventEnvelope` or Stage 1 subgraph window crosses **TB-2** or **TB-5** in `HybridEdgeCloud` mode (`Jev` at `api.typesafe.ai/v1/systemone` or a cloud Stage 2 LLM):
1. **Deterministic Per-Session Pseudonymization:** `ikshaka-policy` derives a CSPRNG per-session salt (held in `zeroize::Zeroizing` RAM) and computes keyed HMAC/BLAKE2/SHA-256 pseudonyms with **48–64-bit tags** (`IP-INT-<12..16hex>`, `HOST-<12..16hex>`, `USER-<12..16hex>`) enforcing local bijection collision checks; reversible lookup stays strictly on-prem.
2. **Delimiter-Aware Entropy + Prefix Secret Scrubbing:** Prefix pass (`sk-`, `ghp_`, `gho_`, `ghs_`, `glpat-`, `AIza`, `pypi-`, `npm_`, `AKIA`, `ASIA`, `xoxb-`, `eyJ`, `Bearer `, `Basic `, `user:pass@`, PEM keys, `password=`/`secret=`/`token=`/`api_key=`) + delimiter sub-tokenization (`=`, `&`, `?`, `/`, `:`, `;`, `,`, quotes) with Shannon entropy thresholds (`H >= 3.8` for length `>=16` auth tokens; `H >= 4.5` for length `>=20` general tokens) and strict `^[0-9a-fA-F]{32,128}$` `FileHash` hex exemption.
3. **Hard Raw-Blob & Image Gate:** Unconditionally rejects `ArtifactId` (`raw_ref`) payloads, PCAP/binary/video blobs, and `redaction_state == raw_local`. Images/thumbnails are blocked from Hybrid egress by default and permitted only after on-prem OCR/redaction/EXIF-strip **plus** a per-artifact `AllowOnce` `ApprovalTicket`.

### 6.2 Advisory 2 — Untrusted-Data Framing & Rust Ground-Truth `ApprovalPrompt`

1. **Untrusted-Data Delimiter Framing (Full XML Entity Escaping):** Telemetry strings, RSS/Atom items, and forensic excerpts undergo `&`/`<`/`>` entity escaping before wrapping in `<untrusted_telemetry source="..." event_id="...">` / `<untrusted_rss feed="..." post_id="...">`.
2. **Rust Ground-Truth `ApprovalPrompt`:** `ikshaka-openui` and `ikshaka-tui` bind `ApprovalPrompt` exclusively to immutable Rust `ApprovalRequest` fields (`action_kind`, `target_entity` / `package_source`, `exact_command_or_vql`, `canonical_args_digest`, `artifact_sha256`, `session_id`, `blast_radius_tier`, `rollback_plan`, `active_profile`); LLM prose is quarantined under **`Agent Rationale (Untrusted Narrative)`**.

### 6.3 Advisory 3 — Bounded Stage 2 Concurrency, `petgraph` Prioritization & `HumanReviewBacklog`

1. **Bounded Stage 2 Concurrency & Priority Queue:** `ikshaka-investigate` caps concurrent agent sessions (`tokio::sync::Semaphore`, default `2–4`) over a `redb`-backed priority queue scored by severity, `petgraph` centrality, lateral-movement hops, and wait age.
2. **System-1 Outage Degradation (`HumanReviewBacklog`):** Circuit breaker failure transitions Stage 1 to `System1Degraded`, suspends autonomous Tier 1 containment **fail-closed**, pins `high`/`critical` clusters to `HumanReviewBacklog` while spilling `medium` bursts to `redb`, and drains idempotently upon recovery.

### 6.4 Advisory 4 — Offline Diagnostic Bundle Scrubbing, Size Caps & Zero-Token Issue Reporting

Every diagnostic export and issue-reporting path across `ikshaka-core`, `ikshaka-policy`, `ikshaka-openui`, `ikshaka-tui`, and `ikshaka-cli` (`ikshaka diag export`) enforces:
1. **Strict Zero-GitHub-API / Zero-Token Invariant:** Zero `api.github.com` calls and zero GitHub tokens stored anywhere.
2. **Per-Report Opt-In Verbose Logs (Default OFF):** `include_verbose_logs` defaults `false` per modal/CLI invocation and is never persisted globally.
3. **Dual-Pass Scrubbing & Raw-Blob Exclusion:** Reuses §6.1 scrubber; removes RFC1918/ULA IPs, internal hostnames, usernames/SIDs, `ArtifactVault`/`raw_ref` blobs, and raw `process_ctx.cmdline`.
4. **Explicit Size Caps (`<= 2 MiB` / `<= 512 KiB`) & Path Hygiene:** `flate2`/`tar` and `zip` enforce `<= 2 MiB` uncompressed / `<= 512 KiB` compressed (dropping oldest `verbose_logs.jsonl` lines first with `truncated: true`), flat `0644` paths, `sha256_entries`, and `O_NOFOLLOW` / `0600` writes.
5. **Mandatory Inspection Preview & `<= 2,000`-Byte URL Gate:** File export and `@OpenUrl` stay locked until `DiagnosticPreview` displays exact file sizes, `redaction_counts`, scrubbed log lines, and the `<= 2,000`-byte `bug_report.yml` URL (zero verbose log lines in query params; copyable URL + path fallback in SSH TUI).

---

## 7. Attack Trees for Critical Compromise Paths

### 7.1 Attack Tree 1 — Rogue Extension / Persistence via Prompt Injection

- **Goal:** Compromised BYO agent installs an unapproved MCP/skill/package or mutates Ikshaka core.
  - **Path 1 (OR — Local):** Agent calls `skill_manage` or `terminal()` Python `open(..., 'w')` / symlink `/scratch/note.txt -> /proc/self/environ`.
    - *Blocked by:* `ikshaka-sandbox` kernel `ro` mount on `~/.hermes/` (`EROFS`), locked `HERMES_HOME`/`PYTHONPATH`, `O_NOFOLLOW` canonical-root host reads, and independent `ApprovalGate` (`allow_always` disabled).
  - **Path 2 (OR — Container/Remote):** Agent drops malicious skill or attempts package registry fetch or deceives operator in `ApprovalPrompt`.
    - *Blocked by:* Container `--cap-drop=ALL` + non-root + egress proxy registry block; `ikshaka-extensions` off-sandbox quarantine + dependency/SHA-256 validation + isolated non-core install dir; Rust ground-truth `ApprovalPrompt` + Remote `ikshaka-mcp` capability gateway.

### 7.2 Attack Tree 2 — Unauthorized Fleet Containment / `ProtectedAssets` DoS

- **Goal:** Attacker forces Velociraptor `CreateHunt` or host quarantine against domain controllers or `ikshakad`.
  - **Path 1 (OR):** Spoof BYO `/v1/systemone` or poison `EventEnvelope` to force Tier 1 auto-containment.
    - *Blocked by:* `keyring` token + mTLS/UDS auth, `Strict`/`Balanced` profile ceilings, `ProtectedAssets` blocklist, Stage 1 lacks RW Velociraptor cert.
  - **Path 2 (OR):** Stage 2 invokes `CreateHunt` via RO cert or replays a stale `ApprovalTicket`.
    - *Blocked by:* Velociraptor `DISABLE_DANGEROUS_API_CALLS` on RO cert; RW cert unlocked only in `ikshaka-policy` after verifying exact-bound `(op, args_digest, target, session_id)` ticket + `KillSwitch == false`.

---

## 8. Residual Risks & Verification Traceability

| Residual Risk | Severity | Rationale / Mitigation Posture |
|---|---|---|
| **Local `root` / Kernel Compromise on `ikshakad` Host** | High | Mitigate via dedicated hardened SOC bastion host, HSM/remote WORM audit mirror, and headless minimal OS footprint (`ikshaka-daemon`). |
| **Remote Host OS Compromise on Unsandboxed Remote BYO Hermes Host** | Medium–High | **Explicitly acknowledged:** Ikshaka cannot sandbox a remote OS it does not host; mitigated via short-lived scoped credentials, session isolation, strict `ikshaka-mcp` policy enforcement, and `Strict`/`Balanced` approval gates at the Ikshaka boundary. |
| **Unfinetuned External System-1 Weights (`Kev-1.0` / Frozen `SemIf`)** | Medium | Mitigated by keeping Tier 1 `Human-Approved` by default until operator attests calibrated SOC weights + `petgraph` deterministic floors. |
| **Zero-Day Sensor Exploit (`Suricata`/`Zeek`/`Velociraptor`)** | Medium | Isolated in separate OS processes/containers (`ikshakad` drops `CAP_NET_RAW`). |
| **Manual Out-of-Band Attachment of Exported Diagnostic Bundle** | Low | Mitigated by default-OFF per-report logs, dual-pass scrub, raw-blob exclusion, `<= 2 MiB`/`<= 512 KiB` caps, and mandatory `DiagnosticPreview`. |

**Verification Cross-Reference:** Every control in §2–§7 maps directly to zero-mock real-world verification scenarios in [`docs/testing/real-world-testing-strategy.md`](../testing/real-world-testing-strategy.md).
