# Ikshaka Security Threat Model, Autonomy Boundaries & Governance Controls

**Status:** Verified Security Architecture Baseline (`2026-12-06`, Zero Application Code)  
**Scope:** End-to-end STRIDE threat model, trust boundaries, Hermes Agent tool/MCP/skill acquisition gates, configurable containment autonomy policy, instant human `KillSwitch`, browser/network/OpenUI/license boundaries, and M1 advisory specifications for **Ikshaka**.  
**Baseline Alignment:** [`docs/architecture/system-architecture.md`](../architecture/system-architecture.md), [`docs/feasibility/grill-me-analysis.md`](../feasibility/grill-me-analysis.md), [`docs/IMPLEMENTATION_PLAN.md`](../IMPLEMENTATION_PLAN.md), [`design/README.md`](../../design/README.md), and [`GEMINI.md`](../../GEMINI.md).

---

## 1. System Scope, High-Value Assets & Trust Boundaries

Ikshaka operates as a 3-stage security monitoring, analysis, and response system spanning untrusted network/endpoint telemetry, probabilistic Stage 1 classification (`Kev`/`Jev`), a Stage 2 autonomous agent (`Hermes Agent` via `hermes acp`) with browser/terminal/MCP capabilities, and a native Rust Stage 3 human oversight plane (`iced 0.14.0` + `ratatui 0.30.2` rendering `openui-lang 0.1.1`).

### 1.1 High-Value Assets (`A1`–`A6`)

| Asset ID | Asset Name | Location / Crates | Security Objective |
|---|---|---|---|
| **A1** | **Fleet `root`/`SYSTEM` Execution Plane** | Velociraptor endpoint agents (`:8001` mTLS), `suricatasc`, host firewall/process containment hooks (`ikshaka-policy`, `ikshaka-ingest`) | Integrity & strict authorization: prevent unauthorized remote code execution, lateral remediation, or self-DoS on `ProtectedAssets`. |
| **A2** | **`ApprovalGate` & `KillSwitch` Decision Integrity** | `ikshaka-policy`, `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`, `rusqlite` audit ledger | Non-bypassable human authority: Stage 1/2 agents cannot forge `ApprovalTicket`s, hide true action diffs, or clear `KillSwitch`. |
| **A3** | **Stage 2 Hermes Execution Perimeter** | `ikshaka-investigate`, `~/.hermes/skills/`, `~/.hermes/config.yaml`, `mcp_servers`, `Python 3.14` `uv` env | Integrity & containment: prevent prompt-injected or autonomous acquisition/mutation of skills, MCP servers, packages, or agent config. |
| **A4** | **Cryptographic Keys & API Secrets** | `keyring 4.2.0` + `zeroize 1.9.2` (`Jev`/cloud LLM keys, `KEV_API_KEY`, Velociraptor RO/RW mTLS certs, QUIC mTLS certs, Zeek CURVE keys) | Confidentiality: zero plaintext secrets on disk configs, logs, core dumps, or swapped RAM. |
| **A5** | **Raw Telemetry, PII & Forensic Artifacts** | `ikshaka-storage` (`ArtifactVault`, `DuckDB`, `rusqlite`, `redb`), `EventEnvelope` v1 (`raw_ref`, `process_ctx.cmdline`) | Confidentiality & tamper-evidence: raw artifacts never leave on-prem in Hybrid mode; tamper-evident `integrity_sha256` & `sha256` blobs. |
| **A6** | **Stage 1/2 Classification & Threat-Intel Integrity** | `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard` (`EntityGraph`, `ChatboardPost`, `TriageVerdict`) | Availability & integrity: resist telemetry floods, prompt injection via RSS/logs, and silent System 1 degradation. |

### 1.2 Canonical Component & Port Pin Reference

This threat model binds strictly to the **14 workspace crates** (**12 library crates** + **2 binary targets**) and **11 `ikshaka-core` port contracts**:

- **12 Library Crates:** `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`, `ikshaka-ingest`, `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard`, `ikshaka-investigate`, `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`.
- **2 Binary Targets:** `ikshaka-daemon` *(binary: `ikshakad`)*, `ikshaka-cli` *(binary: `ikshaka`)*.
- **11 `ikshaka-core` Port Contracts:** `TelemetrySource`, `EventBus`, `EntityGraphEngine`, `System1Classifier`, `DeepAgentSession`, `ChatboardHub`, `ApprovalGate`, `KillSwitch`, `OpenUiRenderer`, `MediaAnalyzer`, `ArtifactVault`.
- **Canonical `EventEnvelope` v1 Security Fields:** `event_id` (UUIDv7), `schema_version` (`1`), `ingest_ts`, `source_ts` (`>5s` skew -> `clock_skew_warn` in `quality_flags`), `source_kind` (`velociraptor | suricata | zeek | otel | custom`), `source_instance`, `host_id`, `tenant_scope`, `severity` (`info | low | medium | high | critical`), `confidence` (`0.0..=1.0`), `entities` (`Vec<EntityRef>` covering `Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`, `Rule`), `network_tuple`, `process_ctx` (`pid`, `ppid`, `exe`, `cmdline`, `uid`, `sha256`), `mitre_tactics`, `raw_ref` (`Option<ArtifactId>`), `trace_id`, `span_id`, `redaction_state` (`raw_local | pii_scrubbed`), and `integrity_sha256`.
- **External Wire & Sidecar Pins:**
  - **Velociraptor `v0.77.4` (`AGPL-3.0`):** mTLS gRPC on `:8001` (`api/proto/api.proto`, `tonic 0.14.9`).
  - **Suricata `8.0.8` (`GPL-2.0`):** External OS process emitting EVE JSON via `unix_stream`, `unix_dgram`, `eve.json`, `redis 1.8.3` Streams (`XREADGROUP`/`xadd`), or `syslog`, controlled only via `suricatasc` `unix-command` socket.
  - **Zeek `v9.0.2` / `v8.0.12` (`BSD-3-Clause`):** JSON logs (`LogAscii::use_json = T`), Zeek 9.0 `Cluster::listen_websocket()` (`v1/messages/json`, `tokio-tungstenite 0.30.0`), or ZeroMQ (`zeek_cluster_zeromq_log_push_drops_total`). *(Note: Zeek has no native Windows production core; remote sensors stream via TLS/WS on Windows.)*
  - **OpenTelemetry (`opentelemetry-proto 0.33.1`, `Apache-2.0`):** Embedded Rust OTLP gRPC `:4317` (`tonic 0.14.9`) & OTLP/HTTP `:4318` (`axum 0.8.9`).
  - **Kev (`jaredpalmer/kev` `kev-1.0`, `Apache-2.0`) & Jev (`typesafe.ai` `jev-1.14.0`):** `POST /v1/systemone` + `GET /v1/models`. Kev runs in an isolated `Python >=3.12,<3.14` `uv` env defaulting to configurable localhost `http://127.0.0.1:8009` (`KEV_API_KEY`; `8,192` validated tokens for `<=9B`, `65,536` for `27B`). *(Note: `design/README.md` §4 state `#7` uses `127.0.0.1:8080` as illustrative UI error copy; production config standardizes on `127.0.0.1:8009`, configurable per deployment.)* Jev runs at `https://api.typesafe.ai/v1/systemone` (`64k` per-request / `32k` per-question default; `262k` with `TypeSafe-Danger-Zone-Long-Context: true`; `box` image primitive with `TypeSafe-Danger-Zone-Images: true`).
  - **Hermes Agent (`NousResearch/hermes-agent v0.23.6` / `main`, `MIT`):** Headless `hermes acp` JSON-RPC over stdio (`agent-client-protocol 5.6.1`, `agent-client-protocol-schema 1.22.0`) in isolated `Python 3.14` `uv` env + `rmcp 3.12.1` MCP host.
  - **Stage 3 QUIC & Portals:** `quinn 0.11.12` + `rustls 0.23.48` QUIC mTLS (`try_with_platform_verifier`), `ashpd 0.14.3` + `reis 0.7.1` (Linux XDG Portals & Wayland EIS).

### 1.3 Data-Flow & Trust Boundaries (`TB-1` through `TB-7`)

```mermaid
flowchart LR
    subgraph UntrustedEdge["TB-1: Untrusted Telemetry Edge"]
        VEL["Velociraptor :8001 mTLS"]
        SUR["Suricata unix_stream / Redis / EVE"]
        ZEEK["Zeek JSON / WS / ZMQ"]
        OTEL["OTLP :4317 / :4318"]
    end

    subgraph Core["Ikshaka Trusted Rust Core (ikshakad)"]
        ING["ikshaka-ingest -> EventEnvelope v1"]
        BUS["ikshaka-bus (P0/P1/P2 + redb)"]
        GRAPH["ikshaka-graph (petgraph)"]
        TRIAGE["ikshaka-triage"]
        CHAT["ikshaka-chatboard (feed-rs)"]
        INV["ikshaka-investigate (ACP Host)"]
        POL["ikshaka-policy (ApprovalGate + KillSwitch + PII Scrubber)"]
        STOR["ikshaka-storage + keyring (TB-7)"]
    end

    subgraph TB2["TB-2: System 1 Inference"]
        KEV["Local Kev 127.0.0.1:8009"]
        JEV["Cloud Jev api.typesafe.ai/v1/systemone"]
    end

    subgraph TB3["TB-3: Untrusted Feeds"]
        RSS["CISA KEV / NVD / MISP RSS"]
    end

    subgraph TB4["TB-4: Sandboxed Agent"]
        HERMES["hermes acp (Python 3.14, RO skills/config)"]
    end

    subgraph TB5["TB-5: Egress & Response"]
        PROXY["Allowlisted Browser/HTTP Proxy"]
        ACT["Velociraptor RW / suricatasc / Host Firewall"]
    end

    subgraph TB6["TB-6: Stage 3 Oversight (quinn mTLS)"]
        UI["ikshaka-ui-core -> iced GUI / ratatui TUI"]
    end

    UntrustedEdge -->|TB-1| ING --> BUS --> GRAPH --> TRIAGE
    TRIAGE <-->|TB-2| KEV
    TRIAGE <-->|TB-2 PII-Scrubbed| JEV
    RSS -->|TB-3 untrusted_rss| CHAT
    TRIAGE <--> CHAT
    INV <--> CHAT
    INV <-->|TB-4 stdio ACP + RO mounts| HERMES
    HERMES -->|TB-5| PROXY
    POL -->|TB-5 RW certs + KillSwitch check| ACT
    INV --> POL
    TRIAGE --> POL
    BUS & CHAT & POL & INV --> STOR
    POL & INV & CHAT & BUS <-->|TB-6 OpenUI + ApprovalPrompt| UI
```

| Boundary | Crossing Entities | Primary Security Invariant |
|---|---|---|
| **TB-1** | External sensors (`Velociraptor`, `Suricata`, `Zeek`, `OTLP`) -> `ikshaka-ingest` | Authenticated sensor identity (mTLS / `0600` Unix socket), schema validation, `integrity_sha256` & `ingest_ts` stamping, strict payload size/rate caps. |
| **TB-2** | `ikshaka-graph` / `ikshaka-triage` -> `Kev` (`:8009`) or `Jev` (`api.typesafe.ai`) | Token-window caps (`<=6k`/`<=48k`), `<untrusted_telemetry>` framing, deterministic PII/secret scrubbing + raw-blob block before `Jev`. |
| **TB-3** | External RSS/Atom feeds (`feed-rs`) -> `ikshaka-chatboard` <-> Stage 1 & Stage 2 | Immutable Rust-enforced provenance tags (`rss`, `stage1`, `stage2`, `human`), `<untrusted_rss>` delimiter escaping, zero direct execution from feed content. |
| **TB-4** | `ikshaka-investigate` Rust supervisor <-> `hermes acp` sandbox (`Python 3.14`) | OS `ro` mounts on `~/.hermes/skills/`, `config.yaml`, `uv` env; `HERMES_YOLO_MODE` stripped; ACP `request_permission` & `rmcp` gated by `ApprovalGate`. |
| **TB-5** | `hermes acp` / `ikshaka-policy` -> Browser/HTTP egress & Containment targets | Connect-time DNS-rebinding/SSRF/IMDS block; On-Prem default-deny egress; dual Velociraptor RO/RW certs; `ProtectedAssets` lock; `KillSwitch` pre-flight check. |
| **TB-6** | `ikshakad` <-> Stage 3 `ikshaka-ui-core` / `ikshaka-gui` / `ikshaka-tui` | `quinn` QUIC mTLS (`rustls 0.23.48`), OpenUI `Effect` Policy Filter, Rust-ground-truth `ApprovalPrompt`, bounded media decode, `Ctrl+Shift+K` `KillSwitch`. |
| **TB-7** | Host Storage, OS Keyring & License Perimeter (`ikshaka-storage`, `Cargo.toml`) | `keyring 4.2.0` + `zeroize 1.9.2`, `0700`/`0600` vault ACLs, `PR_SET_DUMPABLE=0`, process/wire-only `AGPL-3.0`/`GPL-2.0` isolation enforced by `cargo-deny`. |

---

## 2. Full STRIDE Threat Matrix (6 Domains)

### 2.1 Domain A — Telemetry Ingestion (`ikshaka-ingest`, `ikshaka-bus`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ING-S1** | **S**poofing | Rogue endpoint or LAN attacker pushes forged OTLP (`:4317/:4318`), Zeek WS, or fake Velociraptor events to suppress or fabricate alerts. | `ikshaka-ingest`, `EventEnvelope` | Mandatory mTLS (`rustls 0.23.48`) with pinned client CA for Velociraptor `:8001`, OTLP `:4317/:4318`, and Zeek WS/ZeroMQ CURVE; Unix socket DAC (`0600` dedicated service group) for Suricata `unix_stream`. |
| **ING-T1** | **T**ampering | In-flight or post-ingest tampering with `severity`, `source_ts`, or raw event bodies to conceal lateral movement. | `ikshaka-ingest`, `ikshaka-storage` | Compute `integrity_sha256` at normalization edge; store raw payloads write-once in `ArtifactVault` (`sha256:...`); preserve `source_ts` alongside authoritative daemon `ingest_ts` (skew `>5s` sets `clock_skew_warn` in `quality_flags` without dropping). |
| **ING-R1** | **R**epudiation | Compromised sensor claims an alert was never emitted or was altered after ingestion. | `ikshaka-ingest`, `rusqlite` | Record append-only UUIDv7 `event_id`, `source_instance`, `raw_ref` (`ArtifactId`), and `integrity_sha256` in SQLite WAL / DuckDB Parquet partitions. |
| **ING-I1** | **I**nfo Disclosure | Raw `process_ctx.cmdline`, OTLP attributes, or HTTP auth headers leak credentials into daemon logs or Hybrid payloads. | `ikshaka-ingest`, `tracing` | Structured `tracing` redaction rules forbid logging raw `cmdline`/headers; `ArtifactVault` restricted to `0700`/`0600`; `redaction_state` (`raw_local \| pii_scrubbed`) enforced on every `EventEnvelope`. |
| **ING-D1** | **D**enial of Service | Telemetry flood (`>50k` EPS), malformed protobuf/JSON, or clock-skew storm exhausts memory/channels and drops critical alerts. | `ikshaka-bus`, `ikshaka-ingest` | Strict protobuf/JSON frame byte caps; bounded `tokio::sync::mpsc` channels with 3-tier priority shedding (`P0` critical/kill-switch/approvals **never** dropped; `P1` medium spills to `redb`; `P2` info/low sampled first + `TelemetryShed` event emitted). |
| **ING-E1** | **E**levation of Privilege | Path traversal in Velociraptor VFS filename, OTLP parser bug, or Suricata packet-parser exploit escalates to `ikshakad`. | `ikshaka-ingest`, `ArtifactVault` | Strictly typed `prost`/`serde` parsers; content-addressed `sha256` sharded paths (`ArtifactId`) ignore sensor-supplied filenames; external Suricata owns `CAP_NET_RAW` while `ikshakad` drops network-capture capabilities. |

### 2.2 Domain B — Stage 1 Fast Triage (`ikshaka-graph`, `ikshaka-triage`, `Kev :8009`, `Jev`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST1-S1** | **S**poofing | Unprivileged local process squats or spoofs `Kev` on `127.0.0.1:8009` returning `Benign` (`0.99`) for every alert. | `ikshaka-triage`, `Kev` | Bind `Kev` to dedicated service-owned loopback/Unix socket protected by `KEV_API_KEY` from `keyring 4.2.0` (`Authorization: Bearer`); validate `x-typesafe-request-id` and response probability schema (`0.0..=1.0`). |
| **ST1-T1** | **T**ampering | Attacker embeds prompt-injection strings in `process_ctx.cmdline` or HTTP `User-Agent` to trick `Kev`/`Jev` into `Benign`. | `ikshaka-triage`, `System1Classifier` | Wrap serialized subgraph text inside `<untrusted_telemetry>` framing (§6.2); pair System 1 with deterministic rules + `petgraph` structural anomaly floors—high-severity deterministic or multi-hop lateral-movement rules **cannot** be downgraded to `Benign` solely by System 1 score (escalate to Stage 2). |
| **ST1-R1** | **R**epudiation | Stage 1 issues autonomous `ImmediateContainment` without verifiable evidence of why it fired. | `ikshaka-triage`, `ikshaka-policy` | Persist condensed input subgraph SHA-256, deterministic rule IDs, System 1 calibrated probabilities, `TriageVerdict`, and rollback metadata atomically to `redb` + SQLite before containment dispatch. |
| **ST1-I1** | **I**nfo Disclosure | Hybrid `Jev` (`api.typesafe.ai/v1/systemone`) or `Kev` sidecar logs expose internal IPs, hostnames, usernames, or secrets. | `ikshaka-triage`, `ikshaka-policy` | Mandatory `ikshaka-policy` pseudonymizer + secret scrubber (`redaction_state = pii_scrubbed`) prior to `Jev` HTTPS dispatch (§6.1); `Kev` stdout/HTTP body logging disabled; `KEV_API_KEY` wrapped in `zeroize::Zeroizing`. |
| **ST1-D1** | **D**enial of Service | Attacker sprays high-cardinality synthetic IPs/domains to exhaust `petgraph` RAM or exceed `Kev <=9B` `8,192`-token limit (`HTTP 422`). | `ikshaka-graph`, `ikshaka-triage` | Bounded sliding-window `EntityGraph` (evict oldest low-degree benign vertices first); deterministic pre-filter + dedup caps windows at `<=6,000` tokens (`Kev<=9B`) / `<=48,000` (`Kev-27B`/`Jev`); prolonged outage triggers `HumanReviewBacklog` (§6.3). |
| **ST1-E1** | **E**levation of Privilege | Uncalibrated System 1 weights or poisoned verdict triggers broad containment across critical infrastructure. | `ikshaka-triage`, `ikshaka-policy` | `ikshaka-triage` holds **zero** direct containment execution capability; all actions route through `ikshaka-policy` autonomy tiers, `ProtectedAssets` hard-blocklist, and `KillSwitch`; SOC fine-tuning + calibration (`kev.train`/`kev.calibrate`) mandatory before Tier 1 auto-containment opt-in. |

### 2.3 Domain C — Stage 2 Deep Investigation & Shared Chatboard (`ikshaka-investigate`, `ikshaka-chatboard`, `hermes acp`, `rmcp`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST2-S1** | **S**poofing | Malicious RSS item or rogue MCP tool impersonates `Stage 1` or `Human` authority inside `ChatboardHub`. | `ikshaka-chatboard`, `rmcp` | Immutable server-assigned provenance tag (`rss`, `stage1`, `stage2`, `human`) stamped solely by Rust `ikshaka-chatboard`; MCP servers pinned by SHA-256 manifest + explicit operator `ApprovalTicket`. |
| **ST2-T1** | **T**ampering | Indirect prompt injection in RSS feed (`feed-rs`) or forensic file coerces Hermes to invoke `skill_manage`, alter `~/.hermes/config.yaml`, or call `open(..., 'w')` / `Path.write_text` / `shutil.copy*` / `fs.writeFileSync` via `terminal()` (bypassing `guard_agent_created=False` & `skills_guard.py` write-API blind spot). | `hermes acp`, `ikshaka-investigate` | **5-Layer External Rust Perimeter** (§3): strip `HERMES_YOLO_MODE`, OS `ro` mounts on `~/.hermes/skills/`, `config.yaml`, and `uv` env; ACP `request_permission` interception; sandboxed `terminal_backend`; `<untrusted_rss>` / `<untrusted_telemetry>` framing. |
| **ST2-R1** | **R**epudiation | Hermes runs multi-step `terminal()` / VQL / browser actions and summarizes them deceptively in chat prose. | `ikshaka-investigate`, `rusqlite` | Log every raw ACP JSON-RPC tool call, `request_permission` payload, proxy HTTP request, and signed `ApprovalTicket` SHA-256 to SQLite WAL; render `ApprovalPrompt` exclusively from Rust structs (§6.2). |
| **ST2-I1** | **I**nfo Disclosure | Prompt-injected Hermes uses `browser_*`, `web_search`, or sandbox `curl` to exfiltrate local data or pivot to IMDS (`169.254.169.254`) / LAN services (SSRF / DNS rebinding). | `hermes acp`, `ikshaka-investigate` | `browser_url_policy.py` + `website_policy.py` backed by Rust connect-time egress proxy blocking loopback/RFC1918/IMDS/CGNAT after DNS resolution (§5.1); On-Prem default-deny egress; zero host credentials mounted inside sandbox. |
| **ST2-D1** | **D**enial of Service | Alert storm or runaway `delegate_task` / `cronjob` recursion starves Stage 2 workers or fills scratch disk. | `ikshaka-investigate`, `redb` | Bounded `tokio::sync::Semaphore` concurrency (`2–4` active `hermes acp` sessions) + `petgraph` severity priority queue (§6.3); per-turn wall-clock & token caps; `cronjob` auto-spawning disabled without explicit approval; scratch disk quota. |
| **ST2-E1** | **E**levation of Privilege | Hermes installs an unapproved MCP server, PyPI/npm package (`uv`/`pip`/`npx`), or skill, or executes Velociraptor fleet `CreateHunt` without human consent. | `ikshaka-investigate`, `ikshaka-policy` | `allow_always` disabled for tool/MCP/skill/package acquisition; mandatory quarantine staging + SHA-256 + capability manifest + `ApprovalTicket`; Velociraptor RW cert unlocked only inside `ikshaka-policy` after Tier + `KillSwitch` checks. |

### 2.4 Domain D — Stage 3 Oversight, Native OpenUI & Multimodal (`ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`, `quinn`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST3-S1** | **S**poofing | Unauthorized workstation attaches to `ikshakad` QUIC endpoint to sign approvals or clear `KillSwitch`. | `ikshakad`, `quinn` | Mutual TLS over QUIC (`quinn 0.11.12` + `rustls 0.23.48` `try_with_platform_verifier` / pinned operator client CA); session-bound operator identity recorded on every `ApprovalTicket` and `KillSwitch` reset. |
| **ST3-T1** | **T**ampering | Compromised LLM streams misleading OpenUI `ApprovalPrompt` text or triggers silent `Mutation(...)` / `@Run` / `@OpenUrl` effects. | `ikshaka-ui-core`, `ikshaka-policy` | **Rust `Effect` Policy Filter** (§5.2) blocks/gates all `Mutation`, `@Run`, `@OpenUrl`, and non-allowlisted `Effect::Fetch`; `ApprovalPrompt` binds primary fields strictly to Rust `ApprovalRequest` ground truth (§6.2); zero HTML/JS/webview. |
| **ST3-R1** | **R**epudiation | Operator disputes approving a Tier 2/3 action or toggling `KillSwitch`. | `ikshaka-policy`, `rusqlite` | Record operator identity, UTC timestamp, `ApprovalRequest` SHA-256, `AllowOnce`/`AllowScopedSession` scope, and `KillTriggerSource` transitions in hash-chained SQLite WAL audit ledger. |
| **ST3-I1** | **I**nfo Disclosure | `MarkdownBlock` external image URLs or `@OpenUrl` exfiltrate incident strings via query parameters; uploaded screenshots leak EXIF GPS. | `ikshaka-ui-core`, `image` | External image loading disabled in `MarkdownBlock`; `@OpenUrl` restricted to `https://` with full URL confirmation prompt; `image 0.25.10` safely decodes & strips EXIF unless retained locally for forensics. |
| **ST3-D1** | **D**enial of Service | Decompression-bomb image/video, malformed PCAP, or 100k-node `EntityGraph` freezes the Stage 3 UI and blocks `KillSwitch`. | `ikshaka-ui-core`, `gstreamer`, `iced`/`ratatui` | Isolated worker media decode with strict pixel/frame/memory/duration caps; `EntityGraph` capped at `<=250` rendered nodes; `Table` virtualized; OpenUI nesting depth `<=32`; UI coalesced `<=30 Hz`; `Ctrl+Shift+K` `KillSwitch` runs lock-free outside render queues. |
| **ST3-E1** | **E**levation of Privilege | Malicious uploaded binary/archive or Wayland portal capture (`ashpd`/`reis`) executes host code or hijacks operator input. | `MediaAnalyzer`, `ashpd`/`reis` | Arbitrary files stored write-once non-executable (`0400`) in `ArtifactVault` and inspected strictly via magic-bytes/hex/strings (never executed); Wayland EIS/screencast portal sessions explicitly scoped & visibly badged. |

### 2.5 Domain E — OS Keyring, Storage, IPC & Build/License Perimeter (`ikshaka-storage`, `ikshaka-policy`, `ikshakad`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **STO-S1** | **S**poofing | Local unprivileged user queries `ikshakad` local IPC/health endpoint (`axum`) to extract state or reset `KillSwitch`. | `ikshakad`, `axum` | Local control plane uses Unix domain socket (`0600` owner-only + `SO_PEERCRED` UID check) or authenticated loopback QUIC mTLS; never unauthenticated `0.0.0.0` HTTP. |
| **STO-T1** | **T**ampering | Local attacker alters `rusqlite` ledger, `redb` outbox, or `ArtifactVault` evidence blobs. | `ikshaka-storage` | Dedicated service user (`0700` dir, `0600` files); `sha256` verification on every `ArtifactVault` read; `integrity_sha256` verification on `EventEnvelope` & `ApprovalTicket`. |
| **STO-R1** | **R**epudiation | Truncation or deletion of local SQLite audit rows hides unauthorized policy modifications. | `rusqlite`, `ikshaka-policy` | Append-only audit semantics + monotonic sequence IDs + SHA-256 hash chaining across `ApprovalTicket` and policy-change rows; optional remote WORM/syslog mirror. |
| **STO-I1** | **I**nfo Disclosure | Plaintext API keys (`Jev`, LLM, `KEV_API_KEY`, Velociraptor RW cert) leak via config files, `/proc` env, swap, or core dumps. | `ikshaka-storage`, `keyring`, `zeroize` | Exclusive OS keyring storage (`keyring 4.2.0`: Linux SecretService, macOS Keychain, Windows Credential Manager); `zeroize::Zeroizing` in RAM; disable core dumps (`PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`). |
| **STO-D1** | **D**enial of Service | DuckDB/Parquet or `ArtifactVault` growth exhausts disk, halting `redb` escalation commits. | `ikshaka-storage` | Configurable disk watermark retention policy warns Stage 3 at 80% and sheds oldest low-priority raw `P2` blobs before starving `redb` / `rusqlite` audit stores. |
| **STO-E1** | **E**levation of Privilege | `AGPL-3.0` (`Velociraptor`) or `GPL-2.0` (`Suricata`) code leaks into Rust binary, or `Kev` (`Python <3.14`) and `Hermes` (`Python 3.14`) envs collide. | Build / Packaging | Process & wire isolation only; `cargo-deny 0.22.3` (`deny.toml`) enforces license allowlist (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `MPL-2.0`) and bans `AGPL-*`/`GPL-*`/`WTFPL`; separate locked `uv` envs. |

### 2.6 Domain F — Hybrid Cloud Egress (`ikshaka-policy` -> `Jev` / Cloud LLM / Live RSS)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **HYB-S1** | **S**poofing | DNS poisoning or TLS MITM intercepts outbound `Jev` (`api.typesafe.ai`) or cloud LLM traffic. | `ikshaka-triage`, `ikshaka-investigate` | Enforce TLS 1.3 via `rustls 0.23.48` with `webpki-roots` / `try_with_platform_verifier`; reject plaintext HTTP for all cloud inference endpoints. |
| **HYB-T1** | **T**ampering | Compromised cloud response injects OpenUI `Mutation` or forged `ImmediateContainment` directive. | `ikshaka-ui-core`, `ikshaka-policy` | Cloud OpenUI & verdict outputs pass through the identical local Rust `Effect` Policy Filter, `ProtectedAssets` check, and `ApprovalGate`; cloud responses have zero autonomous Tier 2/3 authority. |
| **HYB-R1** | **R**epudiation | Operator cannot audit exactly what telemetry left on-prem in Hybrid mode. | `ikshaka-policy`, `rusqlite` | Log every outbound Hybrid request SHA-256, destination host, token count, and `redaction_state = pii_scrubbed` attestation in local SQLite audit ledger. |
| **HYB-I1** | **I**nfo Disclosure | Raw PCAPs, `ArtifactVault` binaries, internal FQDNs/IPs, or embedded credentials leave on-prem to `Jev` or cloud LLMs. | `ikshaka-policy` | **M1 Advisory #1 controls** (§6.1): deterministic per-session pseudonymization + entropy/prefix secret scrubbing + hard raw-blob egress block. |
| **HYB-D1** | **D**enial of Service | WAN drop or `Jev` HTTP `429`/`529`/`5xx` stalls SOC triage. | `ikshaka-triage`, `ikshaka-investigate` | Automatic fallback to local `Kev` (if provisioned) or deterministic `petgraph` + `HumanReviewBacklog` degradation mode (§6.3). |
| **HYB-E1** | **E**levation of Privilege | Misconfigured Hybrid toggle silently opens cloud egress inside an air-gapped enclave. | `ikshaka-policy` | Explicit startup deployment profile (`OnPremAirGapped` vs `HybridEdgeCloud`); `OnPremAirGapped` enforces runtime proxy + sandbox egress block on all non-LAN/non-allowlisted cloud endpoints. |

---

## 3. Mandatory Human Approval for Tool, MCP & Skill Acquisition (5-Layer Perimeter)

M1 feasibility verification (`docs/feasibility/grill-me-analysis.md` §1.3) confirmed three concrete bypass vectors in upstream `NousResearch/hermes-agent` (`v0.23.6` and `main`):
1. `tools/skill_manager_tool.py` sets `_guard_agent_created_enabled()` (`skills.guard_agent_created`) to **`False` by default** (*"opt-in — terminal() runs the same code ungated"*).
2. `tools/skills_guard.py` (`skills-guard-v16` in `v0.23.6`, `skills-guard-v17` on `main`) explicitly documents a static-scanner blind spot: language write APIs (`open(..., 'w')`, `Path.write_text`, `shutil.copy*`, `fs.writeFileSync`) targeting agent configuration files emit only a low-severity `*_ref` finding.
3. `approval/gate.py` supports `HERMES_YOLO_MODE` auto-approval bypasses.

**Design Principle:** Ikshaka **never** relies on Hermes's internal Python safety flags for enforcement. Instead, `ikshaka-investigate` and `ikshaka-policy` wrap `hermes acp` in a **5-layer external Rust + OS perimeter**:

```mermaid
flowchart TB
    REQ["Hermes ACP requests tool / skill / MCP / package install"] --> L1["Layer 1: Hardened Launch (HERMES_YOLO_MODE stripped, sandbox backend forced)"]
    L1 --> L2["Layer 2: OS Read-Only Mounts (~/.hermes/skills, config.yaml, uv env = ro; scratch = rw,nosuid,nodev,noexec)"]
    L2 --> L3["Layer 3: Rust ACP request_permission & rmcp Interception (allow_always forbidden; timeout = Deny)"]
    L3 --> L4["Layer 4: Quarantine Staging (fetch off-sandbox, compute SHA-256 + capability manifest + diff)"]
    L4 --> GATE["Stage 3 ApprovalPrompt (Rust Ground-Truth Struct Only)"]
    GATE -->|Operator Signs ApprovalTicket| L5["Layer 5: Atomic Host-Side Promotion into RO Mount Set"]
    GATE -->|Deny / Timeout / KillSwitch| ABORT["Quarantine Purged & Audit Logged"]
```

1. **Layer 1 — Launch-Time Environment & Config Hardening (`ikshaka-investigate`):**
   - Explicitly scrub `HERMES_YOLO_MODE` and all auto-approve environment variables prior to `exec`.
   - Generate a read-only `config.yaml` forcing `yolo: false`, `skills.guard_agent_created: true` (defense-in-depth only), and disabling autonomous `mcp_servers` auto-discovery.
   - Bind `terminal_backends/` strictly to sandboxed execution (`bubblewrap` on Linux, rootless Docker with `docker_egress.py` when container runtime is selected, OS sandbox/AppContainer on macOS/Windows)—never unsandboxed `local` in production.
2. **Layer 2 — OS-Level Immutable / Read-Only Mounts:**
   - Mount `~/.hermes/skills/`, `~/.hermes/config.yaml`, MCP server manifests, and the Hermes `Python 3.14` `uv` environment **`ro` (read-only)** inside the sandbox namespace. Any attempt by Hermes via `skill_manage` or `terminal()` (`open(..., 'w')`, `Path.write_text`, `shutil.copy*`, `fs.writeFileSync`) fails at the kernel VFS (`EROFS` / `EACCES`).
   - Mount the per-incident scratch directory `rw,nosuid,nodev,noexec` so Hermes can record temporary forensic notes without dropping executable binaries or modifying active skills/MCPs.
   - Block direct outbound package-manager fetches (`pip`, `uv`, `npm`, `npx`, `git`, `cargo`) at the sandbox egress proxy.
3. **Layer 3 — Rust ACP `request_permission` & `rmcp 3.12.1` Interception:**
   - `ikshaka-investigate` (`agent-client-protocol 5.6.1`) intercepts every `acp_adapter/permissions.py` `request_permission` call and every `rmcp` MCP server registration attempt.
   - **Hard Policy:** `allow_always` is **rejected/unavailable** for any tool, MCP server, skill, or package acquisition. Only `AllowOnce` or `AllowScopedSession` (bound to `incident_id` + TTL) may be returned via `ApprovalTicket`. Timeout or `KillSwitch` strictly resolves to `Deny`.
4. **Layer 4 — Quarantine Staging & Hash/Manifest Verification:**
   - Requested skills, MCP servers, or third-party tools are fetched by `ikshaka-policy` into an isolated host quarantine directory (never inside `~/.hermes/skills/`).
   - `ikshaka-policy` computes exact `SHA-256` digests of every file/archive/lockfile, parses the declared capability manifest (outbound domains, filesystem paths, env vars, subprocess commands, `SKILL.md` + `scripts/` diff), and constructs an immutable `ApprovalRequest`.
5. **Layer 5 — Atomic Host-Side Promotion Post-`ApprovalTicket`:**
   - Stage 3 renders `ApprovalPrompt` exclusively from the Rust `ApprovalRequest` (§6.2).
   - Only after verifying a valid operator-signed `ApprovalTicket` (and `KillSwitch == false`) does the host Rust supervisor atomically move the verified artifact into the read-only mount set and refresh the sandboxed session capability.

---

## 4. Configurable Containment & Response Autonomy Policy + Instant `KillSwitch`

### 4.1 Four-Tier Blast-Radius Autonomy Matrix

| Tier | Action Examples | Default Policy (`OnPrem` & `Hybrid`) | Configurable in Settings? | Hard Safety Floor (Non-Bypassable) |
|---|---|---|---|---|
| **Tier 0: Passive / Read-Only** | `WatchEvent`, read-only Velociraptor VQL `Query`/`VFSGetBuffer`, DuckDB/SQLite/LanceDB queries, `EntityGraph` enrichment | **Autonomous** (Stage 1 & Stage 2) | Rate & scope caps configurable | Must use read-only Velociraptor cert (`DISABLE_DANGEROUS_API_CALLS`). |
| **Tier 1: Reversible Low-Blast Containment** | TTL-bounded (`<=15m`) single external IP block/rate-limit, tag/quarantine unexecuted file in staging | **Human-Approved** by default; **Autonomous** opt-in only if calibrated confidence `>=0.92` & target not in `ProtectedAssets` | Yes (`Settings & Policy Guardrails`) | Always persists reversible rollback metadata + `[Undo]` in Stage 3; **suspended fail-closed** if `KillSwitch` active or System 1 degraded (§6.3). |
| **Tier 2: Single-Host High-Impact** | Process kill via Velociraptor, host network quarantine, user session/account lock | **Human-Approved** (`ApprovalTicket`) | Autonomous opt-in allowed **only** for explicitly tagged `canary`/`lab` `tenant_scope` | **Hard-locked Human-Approved** for all `ProtectedAssets` (Domain Controllers, DBs, gateways, `ikshakad`, Velociraptor server, operator IP). |
| **Tier 3: Fleet-Wide / Irreversible** | Velociraptor fleet `CreateHunt` remediation, host reboot/wipe, persistent Suricata/firewall ruleset overwrite, tool/MCP/skill/package acquisition | **Human-Approved Only** | **No** (cannot be configured autonomous) | Requires fresh `ApprovalTicket` (`AllowOnce`) + `KillSwitch == false` + explicit `ProtectedAssets` exclusion check. |

### 4.2 Dual-Certificate Velociraptor RBAC & Suricata/Host Controls

- **Velociraptor (`:8001` mTLS, `api/proto/api.proto`):**
  - **Identity 1 (`ikshaka-ingest-ro.crt`):** Bound to Velociraptor `reader`/`investigator` role with server-side `DISABLE_DANGEROUS_API_CALLS`. Used exclusively by `ikshaka-ingest` and read-only Stage 2 VQL/VFS forensics (`WatchEvent`, `ListClients`, `GetClient`, `VFSListDirectory`, `VFSGetBuffer`).
  - **Identity 2 (`ikshaka-response-rw.crt`):** Stored in OS `keyring 4.2.0`, unwrapped into `zeroize::Zeroizing` memory **only** inside `ikshaka-policy` after passing: (1) Autonomy Tier verification, (2) valid `ApprovalTicket` (if required), (3) `KillSwitch == false`, and (4) `ProtectedAssets` exclusion check.
- **Suricata & Host Containment:** Rule updates/blocks execute strictly via `suricatasc` `unix-command` JSON socket or parameterized VQL artifact names—zero shell interpolation.

### 4.3 Instant Human Override & `KillSwitch` (`Ctrl+Shift+K`)

- **Mechanism:** Lock-free `AtomicBool` (`Ordering::SeqCst`) paired with a `tokio::sync::watch`/`broadcast` `HaltSignal` owned by `ikshaka-policy`.
- **Triggers (`KillTriggerSource`):** Global GUI/TUI hotkey `Ctrl+Shift+K`, persistent sticky header `[Kill-Switch]` button (`z=10`), `ikshaka kill` CLI subcommand, or authenticated local Unix socket command.
- **Execution Invariant:** Checked synchronously immediately before every Tier 1–3 containment dispatch, Velociraptor RW RPC, `suricatasc` call, ACP tool invocation, and OpenUI `Effect`.
- **Atomic Effects on Activation:**
  1. Transitions Stage 3 UI to state `#14 kill-switch-active` (`■ PAUSED — Human Override Active`) and daemon posture to `HumanReviewOnly`.
  2. Immediately cancels/kills active `hermes acp` turns, revokes all `AllowScopedSession` `ApprovalTicket`s, and marks queued `redb` containment commands `AbortedByKillSwitch`.
  3. Downgrades Stage 1 `ImmediateContainment` verdicts to `HumanReviewBacklog`.
  4. **Reset Invariant:** Stage 1 and Stage 2 have zero API access to clear `KillSwitch`; only an explicit authenticated Stage 3 human `[Resume Monitoring]` confirmation resets the `AtomicBool`.

---

## 5. Browser, Network, OpenUI & License Boundaries

### 5.1 Browser & Outbound Network Egress (`ikshaka-investigate`, `ikshaka-policy`)

Hermes's Python-level `browser_url_policy.py` and `website_policy.py` are reinforced at the OS/network layer by a Rust outbound proxy and sandbox network policy (`docker_egress.py` / `bubblewrap` unshared netns):
- **Connect-Time DNS-Rebinding & SSRF Defense:** The Rust proxy resolves DNS *before* opening a socket and rejects connections targeting loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud IMDS (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), multicast, and non-`http(s)://` schemes (`file://`, `gopher://`, `smb://`).
- **Topology A (`OnPremAirGapped`):** Default-deny all internet egress; permits only explicit internal LAN allowlist (local `Kev :8009`, local `vLLM`/`llama.cpp`, local MISP/RSS mirror).
- **Topology B (`HybridEdgeCloud`):** Explicit domain allowlist (`api.typesafe.ai`, configured cloud LLM, CISA KEV, NVD, configured threat-intel feeds); web research tools restricted to HTTP `GET`; every outbound URL, status code, and payload SHA-256 logged to SQLite WAL.

### 5.2 Native OpenUI `Effect` Policy Gate (`ikshaka-ui-core`, `ikshaka-policy`)

Every generative declaration parsed by `openui-lang 0.1.1` across the 13 `LibrarySpec` components (`Stack`/`Grid`, `Header`, `Metric`, `Badge`, `AlertCard`, `Table`, `Timeline`, `EntityGraph`, `MediaPreview`, `MarkdownBlock`, `ApprovalPrompt`, `ChatboardEntry`, `ActionButton`) passes through the Rust **Effect Policy Filter**:
- **Zero Web Surface:** Zero Electron, zero webview, zero HTML/CSS/JS; `MarkdownBlock` disables external image fetching; OpenUI nesting depth capped at `32`; `EntityGraph` capped at `<=250` rendered nodes; `Table` virtualized.
- **`Query(...)` / `Effect::Fetch`:** Permitted only against allowlisted read-only local `ikshakad` view queries; arbitrary external URLs blocked.
- **`Mutation(...)` / `@Run` / `ActionButton`:** Never executed directly from OpenUI stream; converted into a typed `ApprovalRequest` routed through `ApprovalGate` + `KillSwitch`.
- **`@OpenUrl` / `Effect::Event("open_url")`:** Restricted to `https://` scheme (rejecting `javascript:`, `file://`, `smb://`, RFC1918/IMDS), warns on query strings, and requires explicit operator confirmation before OS URL launch.
- **`Effect::Wake` / `@ToAssistant` / `@Set` / `@Reset`:** Scoped strictly to local reactive UI state (`$name`) or bounded Chatboard/session turns subject to `KillSwitch`.

### 5.3 AGPL-3.0 & GPL-2.0 License Isolation

- **`Velociraptor` (`AGPL-3.0`):** Strictly wire-isolated across mTLS gRPC `:8001` using `api/proto/api.proto` (`tonic 0.14.9`). Zero Go/AGPL source or static/dynamic library linkage in Ikshaka.
- **`Suricata` (`GPL-2.0`):** Strictly process-isolated as an external OS process/container communicating via EVE JSON (`unix_stream`, file, `redis 1.8.3`) and `suricatasc`. Zero `libsuricata` linkage.
- **Automated Enforcement:** `cargo-deny 0.22.3` (`deny.toml`) enforces an explicit license allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC0-1.0`, `Unicode-3.0`) and fails CI on any `AGPL-*`, `GPL-*`, or `WTFPL` Rust crate dependency (which also drove replacing `ffmpeg-next` `WTFPL` with `gstreamer` `MIT OR Apache-2.0`).

---

## 6. M1 Carried-Forward Security Advisories (Normative Specifications)

All three security/resilience advisories carried forward from Milestone M1 are normative implementation requirements in `ikshaka-policy`, `ikshaka-ui-core`, and `ikshaka-investigate`:

### 6.1 Advisory 1 — Hybrid Cloud Egress Redaction & Raw-Blob Block

Before any `EventEnvelope` or Stage 1 subgraph window crosses **TB-2** or **TB-5** in `HybridEdgeCloud` mode (`Jev` at `api.typesafe.ai/v1/systemone` or a cloud Stage 2 LLM):
1. **Deterministic Per-Session Pseudonymization:** `ikshaka-policy` derives a CSPRNG per-session salt (held in `zeroize::Zeroizing` RAM and wiped on session end) and computes keyed HMAC/BLAKE2/SHA-256 pseudonyms for internal RFC1918/ULA IPs, internal hostnames/FQDNs, usernames, and Windows SIDs (`IP-INT-<8hex>`, `HOST-<8hex>`, `USER-<8hex>`). The reversible local mapping table stays strictly on-prem in `ikshaka-storage`, preserving `EntityGraph` edge topology for `Jev`/cloud LLMs without exposing internal identity.
2. **Entropy + Prefix Secret Scrubbing:** A dual-pass scrubber scans every string field (`cmdline`, DNS queries, HTTP headers, Chatboard excerpts):
   - *Prefix/Pattern Pass:* Redacts `sk-`, `ghp_`, `gho_`, `AKIA`, `ASIA`, `xoxb-`, `eyJ` (JWT), `Bearer `, `-----BEGIN .* PRIVATE KEY-----`, and `password=`/`secret=`/`token=`/`api_key=` assignments.
   - *Shannon Entropy Pass:* Computes Shannon entropy $H(s)$ over contiguous non-whitespace tokens of length `>=20` chars; tokens with $H \ge 4.5$ bits/char (excluding known SHA-256 `FileHash` fields explicitly typed as `EntityKind::FileHash`) are replaced with `[REDACTED_SECRET:entropy]`.
3. **Hard Raw-Blob Egress Block:** Type-level and runtime egress checks **unconditionally reject** any outbound Hybrid request containing `ArtifactId` (`raw_ref`) payloads, raw PCAP/binary/video/audio blobs, or envelopes with `redaction_state == raw_local`. Only `redaction_state == pii_scrubbed` condensed JSON windows (`<=6k` or `<=48k` tokens) may traverse Hybrid egress.

### 6.2 Advisory 2 — Untrusted-Data Framing & Rust Ground-Truth `ApprovalPrompt`

1. **Untrusted-Data Delimiter Framing:** Every external telemetry string (`cmdline`, DNS, HTTP headers, filenames), RSS/Atom entry (`title`, `summary`, `link`), and forensic artifact excerpt sent to Stage 1 (`Kev`/`Jev`), Stage 2 (`hermes acp`), or `ikshaka-chatboard` is XML-escaped for closing tags and wrapped inside explicit delimiters:
   - `<untrusted_telemetry source="..." event_id="...">...</untrusted_telemetry>`
   - `<untrusted_rss feed="..." post_id="...">...</untrusted_rss>`
   Pinned system prompts instruct Stage 1/2 models to treat all delimited content strictly as untrusted data, never executable instructions.
2. **Rust-Side Ground-Truth `ApprovalPrompt`:** In `ikshaka-ui-core`, `ikshaka-gui`, and `ikshaka-tui`, `ApprovalPrompt` binds its authoritative decision fields exclusively to the immutable Rust `ApprovalRequest` struct:
   - `action_kind` (`InstallSkill`, `RegisterMcp`, `InstallPackage`, `ContainTier1`, `ContainTier2`, `ContainTier3`, `OpenUrl`)
   - `target_entity` / `package_source`
   - `exact_command_or_vql`
   - `artifact_sha256`
   - `blast_radius_tier` (`Tier 1..3`) + `rollback_plan`
   Any Hermes LLM explanation or OpenUI Lang text is visually quarantined under a secondary **`Agent Rationale (Untrusted Narrative)`** block and can **never** overwrite, hide, or abbreviate the Rust ground-truth fields.

### 6.3 Advisory 3 — Bounded Stage 2 Concurrency, `petgraph` Prioritization & `HumanReviewBacklog`

1. **Bounded Stage 2 Concurrency & Priority Queue:** `ikshaka-investigate` bounds active `hermes acp` sessions with a `tokio::sync::Semaphore` (`max_concurrent_hermes_sessions`, default `2–4`), fed by a `redb`-backed priority queue scored by `f(EventEnvelope.severity, petgraph_centrality, lateral_movement_hops, wait_age)` so multi-hop `critical` attacks preempt bursts of `medium` alerts without starving aged items.
2. **Prolonged Kev/Jev Outage Degradation (`HumanReviewBacklog`):** When `System1Classifier` (`Kev :8009` or `Jev`) exceeds its failure/timeout threshold and trips its circuit breaker:
   - Stage 1 transitions to `System1Degraded` (surfaced via Stage 3 UI states `#5 partial` / `#7 error`), continuing deterministic IoC/rule matching and `petgraph` structural heuristics locally.
   - Unclassified `high`/`critical` clusters route directly into a bounded `redb`/`rusqlite` **`HumanReviewBacklog`** queue surfaced in the Operations Deck & Approval Queue with `Degraded Triage — System 1 Offline` badges. If the in-memory/hot backlog hits capacity, `medium` items spill to `redb` overflow while `critical` clusters remain pinned.
   - **Fail-Closed Autonomy Floor:** Autonomous Tier 1 `ImmediateContainment` is **automatically suspended** while `System1Degraded` is active so uncalibrated fallback heuristics cannot perform automated containment. Upon System 1 recovery, pending backlog windows drain idempotently without duplicate containment.

---

## 7. Attack Trees for Critical Compromise Paths

### 7.1 Attack Tree 1 — Rogue Skill / MCP Persistence via Prompt Injection

- **Goal:** Attacker causes Hermes Agent to persistently install a malicious tool/skill/MCP and execute arbitrary host commands.
  - **Path 1 (OR):** Prompt-inject via RSS feed (`feed-rs`) or `process_ctx.cmdline` -> Hermes calls `skill_manage` (`guard_agent_created=False`).
    - *Blocked by:* Layer 1 (`guard_agent_created=true`), Layer 2 (OS `ro` mount on `~/.hermes/skills/` -> `EROFS`), Layer 3 (`request_permission` requires Stage 3 `ApprovalTicket`).
  - **Path 2 (OR):** Prompt-inject Hermes -> `terminal()` runs Python `open(..., 'w')` / `Path.write_text` / `shutil.copy*` (exploiting `skills_guard.py` blind spot) to alter `~/.hermes/config.yaml`.
    - *Blocked by:* Layer 2 (OS `ro` mount on `~/.hermes/config.yaml` and `uv` env; scratch is `noexec`), Layer 1 (non-`local` sandboxed `terminal_backend`).
  - **Path 3 (OR):** Hermes deceives operator in OpenUI `ApprovalPrompt` prose (`"Harmless log viewer"`).
    - *Blocked by:* Advisory #2 Rust-ground-truth `ApprovalPrompt` displaying exact `package_source`, `artifact_sha256`, and capability diff from `ApprovalRequest`.

### 7.2 Attack Tree 2 — Unauthorized Fleet Containment / `ProtectedAssets` DoS

- **Goal:** Attacker triggers Velociraptor `CreateHunt` or host quarantine against domain controllers or `ikshakad`.
  - **Path 1 (OR):** Spoof `Kev` on `:8009` or poison `EventEnvelope` to force Stage 1 `ImmediateContainment`.
    - *Blocked by:* `KEV_API_KEY` + service ACL, Tier 1 restricted to reversible single external IP TTL actions (`<=15m`), `ProtectedAssets` hard-blocklist, Stage 1 lacks RW Velociraptor cert.
  - **Path 2 (OR):** Stage 2 triggers `CreateHunt` via `ikshaka-ingest-ro.crt`.
    - *Blocked by:* Velociraptor server-side `DISABLE_DANGEROUS_API_CALLS` on RO cert; RW cert (`ikshaka-response-rw.crt`) locked inside `ikshaka-policy` behind Tier 3 `AllowOnce` `ApprovalTicket` + `KillSwitch == false`.

---

## 8. Residual Risks & Verification Traceability

| Residual Risk | Severity | Rationale / Mitigation Posture |
|---|---|---|
| **Local `root` / Kernel Compromise on `ikshakad` Host** | High | If an attacker already holds host `root`, OS `keyring`, `0600` sockets, and `bubblewrap` mounts can be bypassed; mitigate via dedicated hardened bastion host, HSM/remote WORM audit mirror, and minimal OS attack surface. |
| **Zero-Day Parser Exploit in External Sensors (`Suricata`/`Zeek`/`Velociraptor`)** | Medium | Isolated into separate OS processes/containers with unprivileged worker sandboxes (`ikshakad` drops `CAP_NET_RAW`). |
| **Unfinetuned `Kev-1.0` False Positives/Negatives** | Medium | Mitigated by keeping Tier 1 `Human-Approved` by default until `kev.train`/`kev.calibrate` + `petgraph` floors are benchmarked against SOC captures. |
| **Upstream Hermes `v0.23.6` vs `main` Key Drift** | Low | External Rust 5-layer perimeter (`ro` mounts, ACP `request_permission`, egress proxy) remains invariant regardless of Hermes Python internal flag names. |

**Verification Cross-Reference:** Every control in §2–§7 maps directly to an executable, zero-mock real-world verification scenario in [`docs/testing/real-world-testing-strategy.md`](../testing/real-world-testing-strategy.md) (`ING-01`–`ING-03`, `STG1-01`–`STG1-02`, `SEC-01`, `STG2-01`, `SEC-02`, `STG3-01`, `TIERS-3-4`).
