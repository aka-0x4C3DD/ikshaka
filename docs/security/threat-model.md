# Ikshaka Security Threat Model, Autonomy Boundaries & Governance Controls

**Status:** Verified Security Architecture Baseline (`2026-12-06`, Zero Application Code)  
**Scope:** End-to-end STRIDE threat model, trust boundaries, Hermes Agent tool/MCP/skill acquisition gates, configurable containment autonomy policy, instant human `KillSwitch`, browser/network/OpenUI/license boundaries, and M1 advisory specifications for **Ikshaka**.  
**Baseline Alignment:** [`docs/architecture/system-architecture.md`](../architecture/system-architecture.md), [`docs/feasibility/grill-me-analysis.md`](../feasibility/grill-me-analysis.md), [`docs/IMPLEMENTATION_PLAN.md`](../IMPLEMENTATION_PLAN.md), [`design/README.md`](../../design/README.md), and [`GEMINI.md`](../../GEMINI.md).

---

## 1. System Scope, High-Value Assets & Trust Boundaries

Ikshaka operates as a 3-stage security monitoring, analysis, and response system spanning untrusted network/endpoint telemetry, probabilistic Stage 1 classification (`Kev`/`SemIf-OpenJev`/`Jev`), a Stage 2 autonomous agent (`Hermes Agent` via `hermes acp`) with browser/terminal/MCP capabilities, and a native Rust Stage 3 human oversight plane (`iced 0.14.0` + `ratatui 0.30.2` rendering `openui-lang 0.1.1`).

### 1.1 High-Value Assets (`A1`–`A6`)

| Asset ID | Asset Name | Location / Crates | Security Objective |
|---|---|---|---|
| **A1** | **Fleet `root`/`SYSTEM` Execution Plane** | Velociraptor endpoint agents (`:8001` mTLS), `suricatasc`, host firewall/process containment hooks (`ikshaka-policy`, `ikshaka-ingest`) | Integrity & strict authorization: prevent unauthorized remote code execution, lateral remediation, or self-DoS on `ProtectedAssets`. |
| **A2** | **`ApprovalGate` & `KillSwitch` Decision Integrity** | `ikshaka-policy`, `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`, `rusqlite` audit ledger | Non-bypassable human authority: Stage 1/2 agents cannot forge `ApprovalTicket`s, hide true action diffs, or clear `KillSwitch`. |
| **A3** | **Stage 2 Hermes Execution Perimeter** | `ikshaka-investigate`, `~/.hermes/` (`skills/`, `memories/`, `cron/`, `plugins/`, `config.yaml`), `mcp_servers`, `Python 3.14` `uv` env | Integrity & containment: prevent prompt-injected or autonomous acquisition/mutation of skills, MCP servers, packages, sibling state, or agent config. |
| **A4** | **Cryptographic Keys & API Secrets** | `keyring 4.2.0` + `zeroize 1.9.2` (`Jev`/cloud LLM keys, `KEV_API_KEY`, `SEMIF_API_KEY`, Velociraptor RO/RW mTLS certs, QUIC mTLS certs, Zeek CURVE keys) | Confidentiality: zero plaintext secrets on disk configs, logs, core dumps, or swapped RAM; **zero GitHub API/PAT tokens** are ever stored in `keyring`, configs, env, or binaries (R3 zero-token invariant). |
| **A5** | **Raw Telemetry, PII & Forensic Artifacts** | `ikshaka-storage` (`ArtifactVault`, `DuckDB`, `rusqlite`, `redb`), `EventEnvelope` v1 (`raw_ref`, `process_ctx.cmdline`), `DiagnosticBundle` exports | Confidentiality & tamper-evidence: raw artifacts never leave on-prem in Hybrid mode or via `DiagnosticBundle` exports; tamper-evident `integrity_sha256` & `sha256` blobs. |
| **A6** | **Stage 1/2 Classification & Threat-Intel Integrity** | `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard` (`EntityGraph`, `ChatboardPost`, `TriageVerdict`) | Availability & integrity: resist telemetry floods, prompt injection via RSS/logs, and silent System 1 degradation. |

### 1.2 Canonical Component & Port Pin Reference

This threat model binds strictly to the **14 workspace crates** (**12 library crates** + **2 binary targets**) and **12 `ikshaka-core` port contracts**:

- **12 Library Crates:** `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`, `ikshaka-ingest`, `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard`, `ikshaka-investigate`, `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`.
- **2 Binary Targets:** `ikshaka-daemon` *(binary: `ikshakad`)*, `ikshaka-cli` *(binary: `ikshaka`)*.
- **12 `ikshaka-core` Port Contracts:** `TelemetrySource`, `EventBus`, `EntityGraphEngine`, `System1Classifier`, `DeepAgentSession`, `ChatboardHub`, `ApprovalGate`, `KillSwitch`, `OpenUiRenderer`, `MediaAnalyzer`, `ArtifactVault`, `DiagnosticExporter`.
- **Canonical `EventEnvelope` v1 Security Fields:** `event_id` (UUIDv7), `schema_version` (`1`), `ingest_ts`, `source_ts` (`>5s` skew -> `clock_skew_warn` in `quality_flags`), `source_kind` (`velociraptor | suricata | zeek | otel | custom`), `source_instance`, `host_id`, `tenant_scope`, `severity` (`info | low | medium | high | critical`), `confidence` (`0.0..=1.0`), `entities` (`Vec<EntityRef>` covering `Host`, `Ip`, `Domain`, `Process`, `User`, `FileHash`, `Rule`), `network_tuple`, `process_ctx` (`pid`, `ppid`, `exe`, `cmdline`, `uid`, `sha256`), `mitre_tactics`, `raw_ref` (`Option<ArtifactId>`), `trace_id`, `span_id`, `redaction_state` (`raw_local | pii_scrubbed`), and `integrity_sha256`.
- **External Wire & Sidecar Pins:**
  - **Velociraptor `v0.77.4` (`AGPL-3.0`):** mTLS gRPC on `:8001` (`api/proto/api.proto`, `tonic 0.14.9`).
  - **Suricata `8.0.8` (`GPL-2.0`):** External OS process emitting EVE JSON via `unix_stream`, `unix_dgram`, `eve.json`, `redis 1.8.3` Streams (`XREADGROUP`/`xadd`), or `syslog`, controlled only via `suricatasc` `unix-command` socket.
  - **Zeek `v9.0.2` / `v8.0.12` (`BSD-3-Clause`):** JSON logs (`LogAscii::use_json = T`), Zeek 9.0 `Cluster::listen_websocket()` (`v1/messages/json`, `tokio-tungstenite 0.30.0`), or ZeroMQ (`zeek_cluster_zeromq_log_push_drops_total`). *(Note: Zeek has no native Windows production core; remote sensors stream via TLS/WS on Windows.)*
  - **OpenTelemetry (`opentelemetry-proto 0.33.1`, `Apache-2.0`):** Embedded Rust OTLP gRPC `:4317` (`tonic 0.14.9`) & OTLP/HTTP `:4318` (`axum 0.8.9`).
  - **Kev (`jaredpalmer/kev` `kev-1.0`, `Apache-2.0`), SemIf-OpenJev (`TheoLeeCJ/SemIf-OpenJev` @ `23cf1f39fc`, `MIT` code + `Apache-2.0` frozen stock weights), & Jev (`typesafe.ai` `jev-1.14.0`):** `POST /v1/systemone` + `GET /v1/models`. Kev runs in isolated `.venv-kev` (`Python >=3.12,<3.14`) defaulting to `http://127.0.0.1:8009` (`KEV_API_KEY`; `8,192` validated tokens for `<=9B`, `65,536` for `27B`). `SemIf-OpenJev` runs in isolated `.venv-semif` (`Python 3.10–3.13`, `torch==2.10.0`, `transformers==5.17.0`) behind Ikshaka's persistent HTTP/UDS adapter (`127.0.0.1:8010` or `0600` UDS, `SEMIF_API_KEY`) wrapping `semif_phase1`, accepting `noul` and `choice` (`2..16`) only, enforcing `<=4,000`-token fail-closed limits, `trust_remote_code=False`, `allow_nan=False`, and `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`. Jev runs at `https://api.typesafe.ai/v1/systemone` (`64k` per-request / `32k` per-question default; `262k` with `TypeSafe-Danger-Zone-Long-Context: true`; `box` image primitive with `TypeSafe-Danger-Zone-Images: true`, strictly gated by §6.1 Hybrid image egress policy).
  - **Hermes Agent (`NousResearch/hermes-agent v0.23.6` / `main`, `MIT`):** Headless `hermes acp` JSON-RPC over stdio (`agent-client-protocol 5.6.1`, `agent-client-protocol-schema 1.22.0`) in isolated `Python 3.14` `uv` env + `rmcp 3.12.1` MCP host.
  - **Stage 3 QUIC & Portals:** `quinn 0.11.12` + `rustls 0.23.48` QUIC mTLS (`try_with_platform_verifier`), `ashpd 0.14.3` + `reis 0.7.1` (Linux XDG Portals & Wayland EIS).
  - **In-App Diagnostics & Issue URL (`flate2 1.1.11`, `tar 0.4.46`, `zip 9.9.0`, `url 2.5.9`):** Strictly offline local bundle export (`<= 2 MiB` uncompressed / `<= 512 KiB` compressed) + pre-filled GitHub Issue URL (`https://github.com/aka-0x4C3DD/ikshaka/issues/new?...`, `<= 2,000` bytes). **Zero** `api.github.com` calls and **zero** GitHub tokens in `keyring`/config/env.

### 1.3 Data-Flow & Trust Boundaries (`TB-1` through `TB-8`)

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
        SEMIF["Local SemIf-OpenJev 127.0.0.1:8010 / 0600 UDS"]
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

    subgraph TB8["TB-8: Local Diagnostic Export & Pre-Filled URL"]
        DIAG["Local Bundle (.tar.gz / .zip) + Pre-Filled Issue URL"]
    end

    UntrustedEdge -->|TB-1| ING --> BUS --> GRAPH --> TRIAGE
    TRIAGE <-->|TB-2| KEV
    TRIAGE <-->|TB-2| SEMIF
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
    POL <-->|TB-6 OpenUI + ApprovalPrompt| UI
    INV <-->|TB-6| UI
    CHAT <-->|TB-6| UI
    BUS <-->|TB-6| UI
    POL -->|TB-8 Scrubbed| DIAG
    UI -->|TB-8 Previewed| DIAG
```

| Boundary | Crossing Entities | Primary Security Invariant |
|---|---|---|
| **TB-1** | External sensors (`Velociraptor`, `Suricata`, `Zeek`, `OTLP`) -> `ikshaka-ingest` | Authenticated sensor identity (mTLS / `0600` Unix socket), schema validation, `integrity_sha256` & `ingest_ts` stamping, strict payload size/rate caps. |
| **TB-2** | `ikshaka-graph` / `ikshaka-triage` -> `Kev` (`:8009`), `SemIf-OpenJev` (`:8010` / `0600` UDS), or `Jev` (`api.typesafe.ai`) | Token-window caps (`<=4k` SemIf fail-closed, `<=6k` `Kev<=9B`, `<=48k` `Kev-27B`/`Jev`), `noul`/`choice<=16` enforcement on `SemIf`, `<untrusted_telemetry>` framing, `SEMIF_API_KEY`/`KEV_API_KEY`, `trust_remote_code=False`, `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`, deterministic PII/secret scrubbing + raw-blob block before `Jev`. |
| **TB-3** | External RSS/Atom feeds (`feed-rs`) -> `ikshaka-chatboard` <-> Stage 1 & Stage 2 | Immutable Rust-enforced provenance tags (`rss`, `stage1`, `stage2`, `human`), `<untrusted_rss>` delimiter escaping, zero direct execution from feed content. |
| **TB-4** | `ikshaka-investigate` Rust supervisor <-> `hermes acp` sandbox (`Python 3.14`) | OS `ro` mounts on `~/.hermes/` (all sibling dirs, `config.yaml`, `skills/`) & `uv` env; `HERMES_YOLO_MODE` stripped & `HERMES_HOME`/`PYTHONPATH` locked; symlink-safe host reads; ACP `request_permission` & `rmcp` gated by `ApprovalGate`. |
| **TB-5** | `hermes acp` / `ikshaka-policy` -> Browser/HTTP egress & Containment targets | Connect-time DNS-rebinding/SSRF/IMDS block (with `to_ipv4_mapped()` unwrapping, redirect hop re-validation, `SocketAddr` pinning); On-Prem default-deny egress; dual Velociraptor RO/RW certs; `ProtectedAssets` lock; `KillSwitch` pre-flight check. |
| **TB-6** | `ikshakad` <-> Stage 3 `ikshaka-ui-core` / `ikshaka-gui` / `ikshaka-tui` | `quinn` QUIC mTLS (`rustls 0.23.48`), OpenUI `Effect` Policy Filter, Rust-ground-truth `ApprovalPrompt`, bounded media decode, `Ctrl+Shift+K` `KillSwitch`. |
| **TB-7** | Host Storage, OS Keyring & License Perimeter (`ikshaka-storage`, `Cargo.toml`) | `keyring 4.2.0` + `zeroize 1.9.2`, `0700`/`0600` vault ACLs, `PR_SET_DUMPABLE=0`, process/wire-only `AGPL-3.0`/`GPL-2.0` isolation enforced by `cargo-deny`. |
| **TB-8** | `ikshaka-policy` / `ikshaka-ui-core` / `ikshaka-cli` -> Local archive + Browser `@OpenUrl` | Dual-pass `DiagnosticScrubber`, `ArtifactVault`/`raw_ref` exclusion, per-report default-OFF opt-in verbose logs, `<= 2 MiB`/`<= 512 KiB` caps, flat archive paths + `O_NOFOLLOW`/`0600` write, zero GitHub API/tokens, mandatory preview before write or `<= 2,000`-byte `@OpenUrl`. |

---

## 2. Full STRIDE Threat Matrix (7 Domains)

### 2.1 Domain A — Telemetry Ingestion (`ikshaka-ingest`, `ikshaka-bus`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ING-S1** | **S**poofing | Rogue endpoint or LAN attacker pushes forged OTLP (`:4317/:4318`), Zeek WS, or fake Velociraptor events to suppress or fabricate alerts. | `ikshaka-ingest`, `EventEnvelope` | Mandatory mTLS (`rustls 0.23.48`) with pinned client CA for Velociraptor `:8001`, OTLP `:4317/:4318`, and Zeek WS/ZeroMQ CURVE; Unix socket DAC (`0600` dedicated service group) for Suricata `unix_stream`. |
| **ING-T1** | **T**ampering | In-flight or post-ingest tampering with `severity`, `source_ts`, or raw event bodies to conceal lateral movement. | `ikshaka-ingest`, `ikshaka-storage` | Compute `integrity_sha256` at normalization edge; store raw payloads write-once in `ArtifactVault` (`sha256:...`); preserve `source_ts` alongside authoritative daemon `ingest_ts` (skew `>5s` sets `clock_skew_warn` in `quality_flags` without dropping). |
| **ING-R1** | **R**epudiation | Compromised sensor claims an alert was never emitted or was altered after ingestion. | `ikshaka-ingest`, `rusqlite` | Record append-only UUIDv7 `event_id`, `source_instance`, `raw_ref` (`ArtifactId`), and `integrity_sha256` in SQLite WAL / DuckDB Parquet partitions. |
| **ING-I1** | **I**nfo Disclosure | Raw `process_ctx.cmdline`, OTLP attributes, or HTTP auth headers leak credentials into daemon logs or Hybrid payloads. | `ikshaka-ingest`, `tracing` | Structured `tracing` redaction rules forbid logging raw `cmdline`/headers; `ArtifactVault` restricted to `0700`/`0600`; `redaction_state` (`raw_local \| pii_scrubbed`) enforced on every `EventEnvelope`. |
| **ING-D1** | **D**enial of Service | Telemetry flood (`>50k` EPS), compromised sensor spamming `critical` events, malformed protobuf/JSON, or clock-skew storm exhausts memory/`redb` and starves `KillSwitch` or approvals. | `ikshaka-bus`, `ikshaka-ingest` | Strict protobuf/JSON frame byte caps; separate dedicated un-sheddable internal control channels for `KillSwitch` and `ApprovalGate` (never sharing bounded telemetry queues); bounded `tokio::sync::mpsc` telemetry channels with per-sensor EPS rate caps, `redb` critical-queue quota/ring-eviction policy (`TelemetryShed`), and 3-tier shedding (`P0` `critical` alerts prioritized over `P1` `redb` spill and `P2` `info`/`low` sampling). |
| **ING-E1** | **E**levation of Privilege | Path traversal in Velociraptor VFS filename, OTLP parser bug, or Suricata packet-parser exploit escalates to `ikshakad`. | `ikshaka-ingest`, `ArtifactVault` | Strictly typed `prost`/`serde` parsers; content-addressed `sha256` sharded paths (`ArtifactId`) ignore sensor-supplied filenames; external Suricata owns `CAP_NET_RAW` while `ikshakad` drops network-capture capabilities. |

### 2.2 Domain B — Stage 1 Fast Triage (`ikshaka-graph`, `ikshaka-triage`, `Kev :8009`, `SemIf-OpenJev :8010`, `Jev`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST1-S1** | **S**poofing | Unprivileged local process squats or spoofs `Kev` (`127.0.0.1:8009`) or `SemIf-OpenJev` (`127.0.0.1:8010`), or supplies trojanized weights/custom loaders. | `ikshaka-triage`, `Kev`, `SemIf-OpenJev` | Bind local sidecars to dedicated service-owned loopback/`0600` UDS (`SO_PEERCRED`) protected by `KEV_API_KEY` / `SEMIF_API_KEY` from `keyring 4.2.0` (`Authorization: Bearer`); validate `x-typesafe-request-id` and response probability schema (`0.0..=1.0`); enforce `trust_remote_code=False` and `40`-hex HF commit pinning / local SHA-256 verification. |
| **ST1-T1** | **T**ampering | Attacker embeds prompt-injection strings in `process_ctx.cmdline` / HTTP `User-Agent`, or exploits `SemIf-OpenJev` `10/36` option-order flips & `9/36` wording sensitivity to force `Benign`. | `ikshaka-triage`, `System1Classifier` | Wrap serialized subgraph text inside `<untrusted_telemetry>` framing (§6.2); include explicit `"insufficient"` option and deterministic `petgraph` anomaly floors (high-severity/lateral-movement rules **cannot** be downgraded to `Benign` by System 1 alone); run optional order-permutation consistency checks on borderline escalations. |
| **ST1-R1** | **R**epudiation | Stage 1 issues autonomous `ImmediateContainment` without verifiable evidence of why it fired. | `ikshaka-triage`, `ikshaka-policy` | Persist `prompt_sha256` (condensed input subgraph digest), `model` digest, deterministic rule IDs, raw logits + calibrated probabilities (with `T` calibration metadata), `TriageVerdict`, and rollback metadata atomically to `redb` + SQLite before containment dispatch. |
| **ST1-I1** | **I**nfo Disclosure | Hybrid `Jev` (`api.typesafe.ai/v1/systemone`), local sidecar logs, or `SemIf` `llamacpp_backend` `AutoTokenizer` lookup exposes internal IPs, hostnames, usernames, secrets, or air-gap model names. | `ikshaka-triage`, `ikshaka-policy` | Mandatory `ikshaka-policy` pseudonymizer + secret scrubber (`redaction_state = pii_scrubbed`) prior to `Jev` HTTPS dispatch (§6.1); `Kev` and `SemIf` HTTP/stdout body logging disabled; `KEV_API_KEY` and `SEMIF_API_KEY` wrapped in `zeroize::Zeroizing`; air-gapped `SemIf` mandates `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1` so `AutoTokenizer` makes zero outbound HF Hub calls. |
| **ST1-D1** | **D**enial of Service | Attacker sprays high-cardinality synthetic IPs/domains to exhaust `petgraph` RAM, exceed `SemIf` `4,096`-token (`--max-tokens 4096`) / `Kev <=9B` `8,192`-token limit (`HTTP 422`), or trigger `NaN` logits / unsupported `score`/`box` calls. | `ikshaka-graph`, `ikshaka-triage` | Bounded sliding-window `EntityGraph` (evict oldest low-degree benign vertices first); deterministic pre-filter caps windows at `<=4,000` tokens (`SemIf` fail-closed zero-truncation), `<=6,000` (`Kev<=9B`), `<=48,000` (`Kev-27B`/`Jev`); enforce `2..16` options, `allow_nan=False`, and `HTTP 422` rejection on `score`/`box`; prolonged outage triggers `HumanReviewBacklog` (§6.3). |
| **ST1-E1** | **E**levation of Privilege | Uncalibrated `SemIf` raw softmax (`1/36` confident `>0.8` missing-evidence error) / `Kev-1.0` weights, or `trust_remote_code=True`, triggers broad containment or arbitrary loader execution. | `ikshaka-triage`, `ikshaka-policy` | `ikshaka-triage` holds **zero** direct containment capability; all actions route through `ikshaka-policy` autonomy tiers, `ProtectedAssets` blocklist, and `KillSwitch`; enforce `trust_remote_code=False`; lock Tier 1 `ImmediateContainment` to `Human-Approved` by default until `kev.train`/`kev.calibrate` or offline `benchmarks/calibrate.py` temperature scaling + `petgraph` floors are verified. |

### 2.3 Domain C — Stage 2 Deep Investigation & Shared Chatboard (`ikshaka-investigate`, `ikshaka-chatboard`, `hermes acp`, `rmcp`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **ST2-S1** | **S**poofing | Malicious RSS item or rogue MCP tool impersonates `Stage 1` or `Human` authority inside `ChatboardHub`. | `ikshaka-chatboard`, `rmcp` | Immutable server-assigned provenance tag (`rss`, `stage1`, `stage2`, `human`) stamped solely by Rust `ikshaka-chatboard`; MCP servers pinned by SHA-256 manifest + explicit operator `ApprovalTicket`. |
| **ST2-T1** | **T**ampering | Indirect prompt injection in RSS feed (`feed-rs`) or forensic file coerces Hermes to invoke `skill_manage`, alter `~/.hermes/config.yaml`, hijack `PYTHONPATH`/`HERMES_HOME`, or call `open(..., 'w')` / `Path.write_text` / `shutil.copy*` / `fs.writeFileSync` via `terminal()` (bypassing `guard_agent_created=False` & `skills_guard.py` write-API blind spot). | `hermes acp`, `ikshaka-investigate` | **5-Layer External Rust Perimeter** (§3): strip `HERMES_YOLO_MODE` and lock `HERMES_HOME`/`PYTHONPATH`/`PYTHONUSERBASE`/`NODE_OPTIONS`/`LD_PRELOAD`; OS `ro` mounts on `~/.hermes/` (and sibling dirs) & `uv` env; symlink-safe host reads (`O_NOFOLLOW`/canonical root); ACP `request_permission` interception; sandboxed `terminal_backend`; `<untrusted_rss>` / `<untrusted_telemetry>` full XML entity escaping. |
| **ST2-R1** | **R**epudiation | Hermes runs multi-step `terminal()` / VQL / browser actions and summarizes them deceptively in chat prose. | `ikshaka-investigate`, `rusqlite` | Log every raw ACP JSON-RPC tool call, `request_permission` payload, proxy HTTP request, and signed `ApprovalTicket` SHA-256 to SQLite WAL; render `ApprovalPrompt` exclusively from Rust structs (§6.2). |
| **ST2-I1** | **I**nfo Disclosure | Prompt-injected Hermes uses `browser_*`, `web_search`, or sandbox `curl` to exfiltrate local data or pivot to IMDS (`169.254.169.254` / `::ffff:169.254.169.254` / `fd00:ec2::254`) / LAN services (SSRF, redirect hopping, or DNS rebinding). | `hermes acp`, `ikshaka-investigate` | `browser_url_policy.py` + `website_policy.py` backed by Rust connect-time egress proxy unwrapping IPv4-mapped IPv6, blocking loopback/RFC1918/ULA/IMDS/CGNAT/NAT64, re-validating every redirect hop, and pinning `SocketAddr` on connect (§5.1); On-Prem default-deny egress; zero host credentials mounted inside sandbox. |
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
| **STO-I1** | **I**nfo Disclosure | Plaintext API keys (`Jev`, LLM, `KEV_API_KEY`, `SEMIF_API_KEY`, Velociraptor RW cert) leak via config files, `/proc` env, swap, or core dumps. | `ikshaka-storage`, `keyring`, `zeroize` | Exclusive OS keyring storage (`keyring 4.2.0`: Linux SecretService, macOS Keychain, Windows Credential Manager); **zero** GitHub API/PAT tokens stored anywhere; `zeroize::Zeroizing` in RAM; disable core dumps (`PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`). |
| **STO-D1** | **D**enial of Service | DuckDB/Parquet or `ArtifactVault` growth exhausts disk, halting `redb` escalation commits. | `ikshaka-storage` | Configurable disk watermark retention policy warns Stage 3 at 80% and sheds oldest low-priority raw `P2` blobs before starving `redb` / `rusqlite` audit stores. |
| **STO-E1** | **E**levation of Privilege | `AGPL-3.0` (`Velociraptor`) or `GPL-2.0` (`Suricata`) code leaks into Rust binary, or `.venv-kev` (`Python <3.14`), `.venv-semif` (`Python 3.10–3.13`, `torch==2.10.0`, `transformers==5.17.0`), and `.venv-hermes` (`Python 3.14`) collide. | Build / Packaging | Process & wire isolation only; `cargo-deny 0.22.3` (`deny.toml`) enforces license allowlist (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `MPL-2.0`) and bans `AGPL-*`/`GPL-*`/`WTFPL` (`SemIf-OpenJev` `MIT` + `Apache-2.0` passes); 3 strictly isolated `uv` envs. |

### 2.6 Domain F — Hybrid Cloud Egress (`ikshaka-policy` -> `Jev` / Cloud LLM / Live RSS)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **HYB-S1** | **S**poofing | DNS poisoning or TLS MITM intercepts outbound `Jev` (`api.typesafe.ai`) or cloud LLM traffic. | `ikshaka-triage`, `ikshaka-investigate` | Enforce TLS 1.3 via `rustls 0.23.48` with `webpki-roots` / `try_with_platform_verifier`; reject plaintext HTTP for all cloud inference endpoints. |
| **HYB-T1** | **T**ampering | Compromised cloud response injects OpenUI `Mutation` or forged `ImmediateContainment` directive. | `ikshaka-ui-core`, `ikshaka-policy` | Cloud OpenUI & verdict outputs pass through the identical local Rust `Effect` Policy Filter, `ProtectedAssets` check, and `ApprovalGate`; cloud responses have zero autonomous Tier 2/3 authority. |
| **HYB-R1** | **R**epudiation | Operator cannot audit exactly what telemetry left on-prem in Hybrid mode. | `ikshaka-policy`, `rusqlite` | Log every outbound Hybrid request SHA-256, destination host, token count, and `redaction_state = pii_scrubbed` attestation in local SQLite audit ledger. |
| **HYB-I1** | **I**nfo Disclosure | Raw PCAPs, `ArtifactVault` binaries, unredacted screenshots/thumbnails, internal FQDNs/IPs, or embedded credentials leave on-prem to `Jev` or cloud LLMs. | `ikshaka-policy` | **M1 Advisory #1 controls** (§6.1): deterministic 48–64-bit per-session pseudonymization + delimiter-aware entropy/prefix secret scrubbing + hard raw-blob & default image/thumbnail egress block. |
| **HYB-D1** | **D**enial of Service | WAN drop or `Jev` HTTP `429`/`529`/`5xx` stalls SOC triage. | `ikshaka-triage`, `ikshaka-investigate` | Automatic fallback to local `Kev` or `SemIf-OpenJev` (if provisioned) or deterministic `petgraph` + `HumanReviewBacklog` degradation mode (§6.3). |
| **HYB-E1** | **E**levation of Privilege | Misconfigured Hybrid toggle silently opens cloud egress inside an air-gapped enclave. | `ikshaka-policy` | Explicit startup deployment profile (`OnPremAirGapped` vs `HybridEdgeCloud`); `OnPremAirGapped` enforces runtime proxy + sandbox egress block on all non-LAN/non-allowlisted cloud endpoints. |

### 2.7 Domain G — In-App Diagnostics & Issue Reporting (`DiagnosticExporter`, `DiagnosticScrubber`)

| ID | STRIDE | Threat / Attack Vector | Affected | Mitigation Control |
|---|---|---|---|---|
| **DIAG-S1** | **S**poofing | Compromised config or OpenUI text alters the GitHub Issue destination URL to a lookalike phishing domain. | `ikshaka-policy`, `ikshaka-ui-core` | Pin exact target URL prefix `https://github.com/aka-0x4C3DD/ikshaka/issues/new` via `url 2.5.9` inside `ikshaka-policy` and validate scheme/host before `@OpenUrl` preview. |
| **DIAG-T1** | **T**ampering | Zip-Slip / Tar-Slip archive entry (`../`, leading `/`, or symlink) or mismatch between previewed content and written archive bytes. | `DiagnosticBundleBuilder` (`ikshaka-policy`) | Enforce flat normalized relative entry names (`manifest.json`, `system_summary.json`, optional `verbose_logs.jsonl`), `0644` regular-file mode, zero symlinks, and `sha256_entries` digests computed over the exact previewed byte buffers. |
| **DIAG-R1** | **R**epudiation | Silent verbose log capture or export without explicit per-report user consent and inspection. | `ikshaka-ui-core`, `rusqlite` | Per-report opt-in toggle (`include_verbose_logs`) defaults strictly `false` (never persisted globally); mandatory `DiagnosticPreview` gate; local SQLite audit log records export timestamp, archive SHA-256, and `verbose_logs_included` flag. |
| **DIAG-I1** | **I**nfo Disclosure | Diagnostic bundle or GitHub Issue URL query string leaks API keys (`KEV_API_KEY`, `SEMIF_API_KEY`, `TYPESAFE_API_KEY`, `ghp_`, `sk-`), RFC1918 IPs, hostnames, `ArtifactVault` blobs, or verbose logs, or embeds GitHub PATs. | `DiagnosticScrubber`, `ikshaka-cli`, `ikshaka-ui-core` | Zero `api.github.com` calls and zero GitHub tokens anywhere; reuse §6.1/§6.4 dual-pass `DiagnosticScrubber`; unconditionally exclude `ArtifactVault`/`raw_ref` blobs and raw `process_ctx.cmdline`; forbid verbose log lines or raw telemetry in `@OpenUrl` query parameters. |
| **DIAG-D1** | **D**enial of Service | Flood of verbose `tracing` events creates multi-GB bundles or exceeds browser/GitHub URL length limits (`HTTP 414`). | `ikshaka-daemon`, `ikshaka-policy` | Bounded in-memory `tracing` ring buffer; strict archive caps **`<= 2 MiB` uncompressed / `<= 512 KiB` compressed** (dropping oldest `verbose_logs.jsonl` lines first with `truncated: true`); strict **`<= 2,000`-byte** GitHub Issue URL cap. |
| **DIAG-E1** | **E**levation of Privilege | Symlink overwrite on local export (`ln -s /etc/passwd out.tar.gz`) or shell-injected browser launch via crafted URL. | `ikshaka-policy`, `ikshaka-gui`, `ikshaka-tui` | Export local bundles via `O_NOFOLLOW` / canonical destination parent check with `0600` file mode; launch `@OpenUrl` strictly via `ashpd`/OS argument-vector APIs (zero shell) with mandatory user confirmation and SSH TUI copyable-URL fallback. |

---

## 3. Mandatory Human Approval for Tool, MCP & Skill Acquisition (5-Layer Perimeter)

M1 feasibility verification (`docs/feasibility/grill-me-analysis.md` §1.3) confirmed three concrete bypass vectors in upstream `NousResearch/hermes-agent` (`v0.23.6` and `main`):
1. `tools/skill_manager_tool.py` sets `_guard_agent_created_enabled()` (`skills.guard_agent_created`) to **`False` by default** (*"opt-in — terminal() runs the same code ungated"*).
2. `tools/skills_guard.py` (`skills-guard-v16` in `v0.23.6`, `skills-guard-v17` on `main`) explicitly documents a static-scanner blind spot: language write APIs (`open(..., 'w')`, `Path.write_text`, `shutil.copy*`, `fs.writeFileSync`) targeting agent configuration files emit only a low-severity `*_ref` finding.
3. `approval/gate.py` supports `HERMES_YOLO_MODE` auto-approval bypasses.

**Design Principle:** Ikshaka **never** relies on Hermes's internal Python safety flags for enforcement. Instead, `ikshaka-investigate` and `ikshaka-policy` wrap `hermes acp` in a **5-layer external Rust + OS perimeter**:

```mermaid
flowchart TB
    REQ["Hermes ACP requests tool / skill / MCP / package install"] --> L1["Layer 1: Hardened Launch (HERMES_YOLO_MODE stripped; HERMES_HOME/PYTHONPATH locked; sandbox forced)"]
    L1 --> L2["Layer 2: OS Read-Only Mounts (~/.hermes/ & sibling dirs, uv env = ro; /scratch = rw,nosuid,nodev,noexec; registry domains blocked)"]
    L2 --> L3["Layer 3: Rust ACP request_permission & rmcp Interception (allow_always forbidden; timeout = Deny)"]
    L3 --> L4["Layer 4: Quarantine Staging (off-sandbox fetch, SHA-256 + capability manifest, O_NOFOLLOW host reads)"]
    L4 --> GATE["Stage 3 ApprovalPrompt (Rust Ground-Truth Struct Only)"]
    GATE -->|Operator Signs ApprovalTicket| L5["Layer 5: Atomic Host-Side Promotion into RO Mount Set"]
    GATE -->|Deny / Timeout / KillSwitch| ABORT["Quarantine Purged & Audit Logged"]
```

1. **Layer 1 — Launch-Time Environment & Config Hardening (`ikshaka-investigate`):**
   - Explicitly scrub `HERMES_YOLO_MODE` and all auto-approve environment variables prior to `exec`.
   - Scrub and lock `HERMES_HOME`, `PYTHONPATH`, `PYTHONUSERBASE`, `NODE_OPTIONS`, and `LD_PRELOAD` inside `terminal_backend` and child invocations, pinning `HERMES_HOME` and `PYTHONPATH` strictly to the immutable read-only environment (neutralizing `python3` / `PYTHONPATH` `sitecustomize.py` hijacking from writable paths).
   - Generate a read-only `config.yaml` forcing `yolo: false`, `skills.guard_agent_created: true` (defense-in-depth only), and disabling autonomous `mcp_servers` auto-discovery.
   - Bind `terminal_backends/` strictly to sandboxed execution (`bubblewrap` on Linux, rootless Docker with `docker_egress.py` when container runtime is selected, OS sandbox/AppContainer on macOS/Windows)—never unsandboxed `local` in production.
2. **Layer 2 — OS-Level Immutable / Read-Only Mounts & Registry Domain Block:**
   - Mount the entire parent `~/.hermes/` directory and all sibling subdirectories (`memories/`, `cron/`, `plugins/`, `skills/`, `config.yaml`, MCP server manifests) plus the Hermes `Python 3.14` `uv` environment **`ro` (read-only)** inside the sandbox namespace. Only an explicitly scoped ephemeral per-incident `/scratch` mount (and strictly scoped session state SQLite files where required, never executable/config directories) is writable. Any attempt by Hermes via `skill_manage` or `terminal()` (`open(..., 'w')`, `Path.write_text`, `shutil.copy*`, `fs.writeFileSync`) to mutate config, skills, memories, cron, or plugins fails at the kernel VFS (`EROFS` / `EACCES`).
   - Mount `/scratch` `rw,nosuid,nodev,noexec`. Explicitly note that `noexec` blocks kernel `execve()` of ELF binaries only—not `python3 /scratch/script.py` or `PYTHONPATH` `sitecustomize.py` execution—which is why Layer 1 `PYTHONPATH`/`HERMES_HOME`/`PYTHONUSERBASE`/`NODE_OPTIONS`/`LD_PRELOAD` locking, full `~/.hermes/` `ro` mounting, and Layer 2/5 egress domain blocking are mandatory together.
   - Block package-registry **domains** (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io`, and `github.com` release/raw downloads unless explicitly allowlisted for off-sandbox quarantine fetch) at the sandbox network namespace and Rust egress proxy—not merely tool binary names (`pip`, `uv`, `npm`, `npx`, `git`, `cargo`, `curl`)—so scripts or `urllib`/`curl` inside `/scratch` cannot pull external packages or wheels.
3. **Layer 3 — Rust ACP `request_permission` & `rmcp 3.12.1` Interception:**
   - `ikshaka-investigate` (`agent-client-protocol 5.6.1`) intercepts every `acp_adapter/permissions.py` `request_permission` call and every `rmcp` MCP server registration attempt.
   - **Hard Policy:** `allow_always` is **rejected/unavailable** for any tool, MCP server, skill, or package acquisition. Only `AllowOnce` or `AllowScopedSession` (bound to `incident_id` + TTL) may be returned via `ApprovalTicket`. Timeout or `KillSwitch` strictly resolves to `Deny`.
4. **Layer 4 — Quarantine Staging, Symlink-Safe Reads & Hash/Manifest Verification:**
   - Requested skills, MCP servers, or third-party tools are fetched off-sandbox by `ikshaka-policy` into an isolated host quarantine directory (never inside `~/.hermes/`).
   - Mandate symlink-safe host reads (`O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` / canonical-root verification rejecting any path escaping the directory root) whenever `ikshaka-investigate` or `ArtifactVault` reads outputs from `/scratch` or quarantine directories (blocking `ln -s /proc/self/environ /scratch/note.txt` escapes).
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

- **Mechanism:** Lock-free `AtomicBool` (`Ordering::SeqCst`) paired with a dedicated un-sheddable `tokio::sync::watch`/`broadcast` `HaltSignal` owned by `ikshaka-policy` (isolated from external telemetry channels so flood traffic cannot delay signaling).
- **Triggers (`KillTriggerSource`):** Global GUI/TUI hotkey `Ctrl+Shift+K` (Kitty keyboard protocol `CSI 107;6u` plus SSH/legacy-PTY fallback `F12` or `Ctrl+X Ctrl+K`), persistent sticky header `[Kill-Switch]` button (`z=10`), `ikshaka kill` CLI subcommand, or authenticated local Unix socket command.
- **Execution Invariant:** Checked synchronously immediately before every Tier 1–3 containment dispatch, Velociraptor RW RPC, `suricatasc` call, ACP tool invocation, and OpenUI `Effect`.
- **Atomic Effects on Activation:**
  1. Transitions Stage 3 UI to state `#14 kill-switch-active` (`■ PAUSED — Human Override Active`) and daemon posture to `HumanReviewOnly`.
  2. Immediately prevents all new dispatches, synchronously cancels/kills active local `hermes acp` turns, revokes all `AllowScopedSession` `ApprovalTicket`s, and marks queued `redb` containment commands `AbortedByKillSwitch`.
  3. **In-Flight Remote RPC Compensation:** Any already-transmitted Velociraptor RW RPC (such as an in-flight `CreateHunt` / `StartFlow` dispatched immediately prior to `KillSwitch` assertion) triggers explicit compensating cancellation (`CancelHunt` / `StopFlow`) and records `[Undo]` / `CompensationPending` state in `rusqlite` until confirmed halted.
  4. Downgrades Stage 1 `ImmediateContainment` verdicts to `HumanReviewBacklog`.
  5. **Reset Invariant:** Stage 1 and Stage 2 have zero API access to clear `KillSwitch`; only an explicit authenticated Stage 3 human `[Resume Monitoring]` confirmation resets the `AtomicBool`.

---

## 5. Browser, Network, OpenUI & License Boundaries

### 5.1 Browser & Outbound Network Egress (`ikshaka-investigate`, `ikshaka-policy`)

Hermes's Python-level `browser_url_policy.py` and `website_policy.py` are reinforced at the OS/network layer by a Rust outbound proxy and sandbox network policy (`docker_egress.py` / `bubblewrap` unshared netns):
- **Connect-Time DNS-Rebinding, IPv4-Mapped IPv6, Redirect & Socket-Pinning SSRF Defense:**
  - **IPv4-Mapped IPv6 Normalization:** Unwrap every `Ipv6Addr` via `Ipv6Addr::to_ipv4_mapped()` (covering `::ffff:0:0/96`) *before* running IPv4 blocklist evaluation so `::ffff:169.254.169.254`, `::ffff:127.0.0.1`, and `::ffff:10.0.0.1` cannot evade IPv4 CIDR filters.
  - **Expanded Blocked CIDR/Host Set:** Reject non-`http(s)://` schemes (`file://`, `gopher://`, `smb://`) and connections resolving to: unspecified (`0.0.0.0/8`, `::/128`), loopback (`127.0.0.0/8`, `::1/128`), RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`, covering `fd00::/8` and AWS IPv6 IMDS `fd00:ec2::254`), link-local / cloud IMDS (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`, `metadata.google.internal`), CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), IETF protocol assignments (`192.0.0.0/24`), and multicast/reserved ranges (`224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`).
  - **Redirect Hop Re-Validation & `SocketAddr` Pinning:** Either disable automatic HTTP redirects (`reqwest::redirect::Policy::none()`) or intercept and re-validate every `301`/`302`/`307`/`308` `Location` hop against both the domain allowlist and the connect-time IP filter; and establish the TCP connection directly against the already-validated `SocketAddr` (**socket-address pinning**) so DNS cannot rebind between validation and `connect()`.
- **Topology A (`OnPremAirGapped`):** Default-deny all internet egress; permits only explicit internal LAN allowlist (local `Kev :8009`, local `SemIf-OpenJev :8010` / `0600` UDS with mandatory `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`, local `vLLM`/`llama.cpp`, local MISP/RSS mirror).
- **Topology B (`HybridEdgeCloud`):** Explicit domain allowlist (`api.typesafe.ai`, configured cloud LLM, CISA KEV, NVD, configured threat-intel feeds; package-registry domains `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io`, and `github.com` release/raw downloads blocked from sandbox egress unless explicitly allowlisted for off-sandbox Layer 4 quarantine); web research tools restricted to HTTP `GET`; every outbound URL, redirect chain, resolved IP, status code, and payload SHA-256 logged to SQLite WAL.

### 5.2 Native OpenUI `Effect` Policy Gate (`ikshaka-ui-core`, `ikshaka-policy`)

Every generative declaration parsed by `openui-lang 0.1.1` across the 13 `LibrarySpec` components (`Stack`/`Grid`, `Header`, `Metric`, `Badge`, `AlertCard`, `Table`, `Timeline`, `EntityGraph`, `MediaPreview`, `MarkdownBlock`, `ApprovalPrompt`, `ChatboardEntry`, `ActionButton`) passes through the Rust **Effect Policy Filter**:
- **Zero Web Surface:** Zero Electron, zero webview, zero HTML/CSS/JS; `MarkdownBlock` disables external image fetching; OpenUI nesting depth capped at `32`; `EntityGraph` capped at `<=250` rendered nodes; `Table` virtualized.
- **`Query(...)` / `Effect::Fetch`:** Permitted only against allowlisted read-only local `ikshakad` view queries; arbitrary external URLs blocked.
- **`Mutation(...)` / `@Run` / `ActionButton`:** Never executed directly from OpenUI stream; converted into a typed `ApprovalRequest` routed through `ApprovalGate` + `KillSwitch`.
- **`@OpenUrl` / `Effect::Event("open_url")`:** Restricted to `https://` scheme (rejecting `javascript:`, `file://`, `smb://`, RFC1918/IMDS), warns on query strings, and requires explicit operator confirmation before OS URL launch. For pre-filled GitHub Issue URLs (`§6.4`), enforces pinned `https://github.com/aka-0x4C3DD/ikshaka/issues/new?...` target, `<= 2,000`-byte total URL cap, zero verbose log/telemetry query parameters, and mandatory `DiagnosticPreview` confirmation.
- **`Effect::Wake` / `@ToAssistant` / `@Set` / `@Reset`:** Scoped strictly to local reactive UI state (`$name`) or bounded Chatboard/session turns subject to `KillSwitch`.

### 5.3 AGPL-3.0 & GPL-2.0 License Isolation

- **`Velociraptor` (`AGPL-3.0`):** Strictly wire-isolated across mTLS gRPC `:8001` using `api/proto/api.proto` (`tonic 0.14.9`). Zero Go/AGPL source or static/dynamic library linkage in Ikshaka.
- **`Suricata` (`GPL-2.0`):** Strictly process-isolated as an external OS process/container communicating via EVE JSON (`unix_stream`, file, `redis 1.8.3`) and `suricatasc`. Zero `libsuricata` linkage.
- **Automated Enforcement:** `cargo-deny 0.22.3` (`deny.toml`) enforces an explicit license allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `CC0-1.0`, `Unicode-3.0`) and fails CI on any `AGPL-*`, `GPL-*`, or `WTFPL` Rust crate dependency (which also drove replacing `ffmpeg-next` `WTFPL` with `gstreamer` `MIT OR Apache-2.0`).

---

## 6. M1 Carried-Forward Security Advisories (Normative Specifications)

All three security/resilience advisories carried forward from Milestone M1 are normative implementation requirements in `ikshaka-policy`, `ikshaka-ui-core`, and `ikshaka-investigate`:

### 6.1 Advisory 1 — Hybrid Cloud Egress Redaction, Raw-Blob Block & Image/Thumbnail Gate

Before any `EventEnvelope` or Stage 1 subgraph window crosses **TB-2** or **TB-5** in `HybridEdgeCloud` mode (`Jev` at `api.typesafe.ai/v1/systemone` or a cloud Stage 2 LLM):
1. **Deterministic Per-Session Pseudonymization:** `ikshaka-policy` derives a CSPRNG per-session salt (held in `zeroize::Zeroizing` RAM and wiped on session end) and computes keyed HMAC/BLAKE2/SHA-256 pseudonyms with **48–64-bit tags** (`IP-INT-<12hex>` / `IP-INT-<16hex>`, `HOST-<12hex>` / `HOST-<16hex>`, `USER-<12hex>` / `USER-<16hex>`) for internal RFC1918/ULA IPs, internal hostnames/FQDNs, usernames, and Windows SIDs, enforcing a local bijection collision assertion (re-salting/disambiguating on collision) so high-volume SOC sessions cannot suffer birthday-collision entity aliasing. The reversible local mapping table stays strictly on-prem in `ikshaka-storage`, preserving `EntityGraph` edge topology for `Jev`/cloud LLMs without exposing internal identity.
2. **Entropy + Prefix Secret Scrubbing:** A dual-pass scrubber scans every string field (`cmdline`, DNS queries, HTTP headers, Chatboard excerpts):
   - *Prefix/Pattern Pass:* Redacts `sk-`, `ghp_`, `gho_`, `ghs_`, `glpat-`, `AIza`, `pypi-`, `npm_`, `AKIA`, `ASIA`, `xoxb-`, `eyJ` (JWT), `Bearer `, `Basic ` auth headers, URL embedded credentials (`scheme://user:pass@host`), `-----BEGIN .* PRIVATE KEY-----`, and `password=`/`secret=`/`token=`/`api_key=` assignments.
   - *Delimiter Sub-Tokenization & Shannon Entropy Pass:* First splits unspaced strings on URI and assignment delimiters (`=`, `&`, `?`, `/`, `:`, `;`, `,`, quotes) so low-entropy URL prefixes do not dilute embedded secrets. Evaluates Shannon entropy $H(s)$ over sub-tokens: auth/query/assignment tokens of length `>=16` chars with $H \ge 3.8$ bits/char and general tokens of length `>=20` chars with $H \ge 4.5$ bits/char are replaced with `[REDACTED_SECRET:entropy]`.
   - *Strict `FileHash` Exemption:* `EntityKind::FileHash` is exempted from Shannon entropy scrubbing **only** when the value passes strict hexadecimal validation (`^[0-9a-fA-F]{32,128}$`), preventing misclassified secrets or bearer strings from bypassing redaction.
3. **Hard Raw-Blob Egress Block & Image/Thumbnail Egress Gate (Reconciling `system-architecture.md` §5.4 & `Jev` `box`):**
   - Type-level and runtime egress checks **unconditionally reject** any outbound Hybrid request containing `ArtifactId` (`raw_ref`) payloads, raw PCAP/binary/video/audio blobs, or envelopes with `redaction_state == raw_local`. Only `redaction_state == pii_scrubbed` condensed JSON windows (`<=4k` `SemIf-OpenJev`, `<=6k` `Kev<=9B`, or `<=48k` `Kev-27B`/`Jev`) may traverse their respective boundaries.
   - **Images & Thumbnails Blocked by Default in Hybrid Mode:** Reconciling [`docs/architecture/system-architecture.md`](../architecture/system-architecture.md) §5.4 (*"when policy permits"*) and `Jev`'s `TypeSafe-Danger-Zone-Images: true` (`box`) primitive, screenshots, keyframes, and thumbnails are **blocked from Hybrid cloud egress by default** (image/video inspection runs strictly on-prem). A thumbnail may cross Hybrid egress to `Jev` (`box`) or a cloud vision LLM **only** when both conditions hold: (a) on-prem OCR + secret/PII scrubbing + visual redaction runs first (removing detected credentials, internal hostnames, and EXIF), **and** (b) an explicit per-artifact operator `ApprovalTicket` (`AllowOnce`) authorizes sending that specific redacted thumbnail.

### 6.2 Advisory 2 — Untrusted-Data Framing & Rust Ground-Truth `ApprovalPrompt`

1. **Untrusted-Data Delimiter Framing (Full XML Entity Escaping):** Every external telemetry string (`cmdline`, DNS, HTTP headers, filenames), RSS/Atom entry (`title`, `summary`, `link`), and forensic artifact excerpt sent to Stage 1 (`Kev`/`SemIf-OpenJev`/`Jev`), Stage 2 (`hermes acp`), or `ikshaka-chatboard` undergoes **full XML entity escaping** (`&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`, blocking opening-tag spoofing, nested attribute injection, and whitespace-padded `</untrusted_rss >` closing-tag escapes) before wrapping inside explicit delimiters:
   - `<untrusted_telemetry source="..." event_id="...">...</untrusted_telemetry>`
   - `<untrusted_rss feed="..." post_id="...">...</untrusted_rss>`
   Pinned system prompts and Stage 1 structured `noul`/`choice` prompts instruct Stage 1/2 models to treat all delimited content strictly as untrusted data, never executable instructions.
2. **Rust-Side Ground-Truth `ApprovalPrompt`:** In `ikshaka-ui-core`, `ikshaka-gui`, and `ikshaka-tui`, `ApprovalPrompt` binds its authoritative decision fields exclusively to the immutable Rust `ApprovalRequest` struct:
   - `action_kind` (`InstallSkill`, `RegisterMcp`, `InstallPackage`, `ContainTier1`, `ContainTier2`, `ContainTier3`, `OpenUrl`)
   - `target_entity` / `package_source`
   - `exact_command_or_vql`
   - `artifact_sha256`
   - `blast_radius_tier` (`Tier 1..3`) + `rollback_plan`
   Any Hermes LLM explanation or OpenUI Lang text is visually quarantined under a secondary **`Agent Rationale (Untrusted Narrative)`** block and can **never** overwrite, hide, or abbreviate the Rust ground-truth fields.

### 6.3 Advisory 3 — Bounded Stage 2 Concurrency, `petgraph` Prioritization & `HumanReviewBacklog`

1. **Bounded Stage 2 Concurrency & Priority Queue:** `ikshaka-investigate` bounds active `hermes acp` sessions with a `tokio::sync::Semaphore` (`max_concurrent_hermes_sessions`, default `2–4`), fed by a `redb`-backed priority queue scored by `f(EventEnvelope.severity, petgraph_centrality, lateral_movement_hops, wait_age)` so multi-hop `critical` attacks preempt bursts of `medium` alerts without starving aged items.
2. **Prolonged Kev/SemIf/Jev Outage Degradation (`HumanReviewBacklog`):** When `System1Classifier` (`Kev :8009`, `SemIf-OpenJev :8010` / `0600` UDS, or `Jev`) exceeds its failure/timeout threshold and trips its circuit breaker:
   - Stage 1 transitions to `System1Degraded` (surfaced via Stage 3 UI states `#5 partial` / `#7 error`), continuing deterministic IoC/rule matching and `petgraph` structural heuristics locally.
   - Unclassified `high`/`critical` clusters route directly into a bounded `redb`/`rusqlite` **`HumanReviewBacklog`** queue surfaced in the Operations Deck & Approval Queue with `Degraded Triage — System 1 Offline` badges. If the in-memory/hot backlog hits capacity, `medium` items spill to `redb` overflow while `critical` clusters remain pinned.
   - **Fail-Closed Autonomy Floor:** Autonomous Tier 1 `ImmediateContainment` is **automatically suspended** while `System1Degraded` is active so uncalibrated fallback heuristics cannot perform automated containment. Upon System 1 recovery, pending backlog windows drain idempotently without duplicate containment.

### 6.4 Advisory 4 — Offline Diagnostic Bundle Scrubbing, Size Caps & Zero-Token Issue Reporting

Every diagnostic export and issue-reporting path across `ikshaka-core` (`DiagnosticExporter`), `ikshaka-policy` (`DiagnosticScrubber`, `DiagnosticBundleBuilder`), `ikshaka-ui-core` (`DiagnosticPreview`), and `ikshaka-cli` (`ikshaka diag export`) enforces six normative controls:
1. **Strict Zero-GitHub-API / Zero-Token Invariant:** Ikshaka makes **zero** HTTP calls to `api.github.com` and stores **zero** GitHub API/PAT tokens in `keyring`, configuration files, environment variables, or compiled binaries.
2. **Per-Report Opt-In Verbose Logs (Default OFF):** `DiagnosticBundleRequest.include_verbose_logs` defaults strictly to `false` on every modal open and CLI invocation, is never persisted as a global setting, and omits `verbose_logs.jsonl` unless explicitly enabled for that single report.
3. **Dual-Pass Scrubbing & Unconditional Raw-Blob Exclusion:** `DiagnosticScrubber` reuses the §6.1 prefix/pattern + delimiter-aware Shannon entropy scrubber (`sk-`, `ghp_`, `gho_`, `ghs_`, `glpat-`, `AIza`, `pypi-`, `npm_`, `AKIA`, `ASIA`, `xoxb-`, `eyJ`, `Bearer `, `Basic `, `user:pass@`, PEM keys, `KEV_API_KEY`, `SEMIF_API_KEY`, `TYPESAFE_API_KEY`), pseudonymizes/strips internal RFC1918/ULA IPs, internal hostnames/FQDNs, and usernames/SIDs, and unconditionally excludes `ArtifactVault` blobs, `raw_ref` payloads, PCAPs, binaries, media, and raw `process_ctx.cmdline`.
4. **Explicit Bundle Size Caps (`<= 2 MiB` / `<= 512 KiB`):** `DiagnosticBundleBuilder` (`flate2 1.1.11` + `tar 0.4.46`, or `zip 9.9.0` with `deflate-flate2`) enforces **`<= 2 MiB` (`2,097,152` B) uncompressed** and **`<= 512 KiB` (`524,288` B) compressed**. When opted-in `verbose_logs.jsonl` exceeds either cap, oldest log lines are dropped first with an explicit truncation marker and `manifest.json` sets `truncated: true`.
5. **Archive Path Hygiene & Symlink-Safe Export:** Archive entries use flat normalized relative paths (`manifest.json`, `system_summary.json`, optional `verbose_logs.jsonl`, mode `0644`, zero `..`, zero leading `/`, zero symlinks) with `sha256_entries` digests. Host writes enforce `O_NOFOLLOW` / canonical destination parent validation and `0600` file permissions.
6. **Mandatory Inspection Preview & `<= 2,000`-Byte Pre-Filled URL Gate:** File export and `@OpenUrl` remain locked until `DiagnosticPreview` renders the file list, per-file byte sizes, `redaction_counts`, scrubbed log lines, and exact `url 2.5.9`-encoded URL (`https://github.com/aka-0x4C3DD/ikshaka/issues/new?template=bug_report.yml&title=...&app_version=...&os_arch=...&deployment_profile=...&stage1_backend=...&summary=...&bundle_manifest=...`, `<= 2,000` bytes, zero verbose log lines or raw telemetry in query params). In `OnPremAirGapped` or SSH TUI sessions, browser launch is suppressed in favor of a copyable URL + local bundle path.

---

## 7. Attack Trees for Critical Compromise Paths

### 7.1 Attack Tree 1 — Rogue Skill / MCP Persistence via Prompt Injection

- **Goal:** Attacker causes Hermes Agent to persistently install a malicious tool/skill/MCP and execute arbitrary host commands.
  - **Path 1 (OR):** Prompt-inject via RSS feed (`feed-rs`) or `process_ctx.cmdline` -> Hermes calls `skill_manage` (`guard_agent_created=False`).
    - *Blocked by:* Layer 1 (`guard_agent_created=true`), Layer 2 (OS `ro` mount on `~/.hermes/skills/` -> `EROFS`), Layer 3 (`request_permission` requires Stage 3 `ApprovalTicket`).
  - **Path 2 (OR):** Prompt-inject Hermes -> `terminal()` runs Python `open(..., 'w')` / `Path.write_text` / `shutil.copy*` (exploiting `skills_guard.py` blind spot) to alter `~/.hermes/config.yaml`, drop a `PYTHONPATH` `sitecustomize.py` in `/scratch`, or symlink `/scratch/note.txt -> /proc/self/environ`.
    - *Blocked by:* Layer 1 (locked `HERMES_HOME`/`PYTHONPATH`/`PYTHONUSERBASE`/`NODE_OPTIONS`/`LD_PRELOAD`; non-`local` sandboxed `terminal_backend`), Layer 2 (OS `ro` mount on entire `~/.hermes/` + `uv` env; registry domains blocked at proxy), Layer 4 (`O_NOFOLLOW` / canonical-root reads on `/scratch`).
  - **Path 3 (OR):** Hermes deceives operator in OpenUI `ApprovalPrompt` prose (`"Harmless log viewer"`).
    - *Blocked by:* Advisory #2 Rust-ground-truth `ApprovalPrompt` displaying exact `package_source`, `artifact_sha256`, and capability diff from `ApprovalRequest`.

### 7.2 Attack Tree 2 — Unauthorized Fleet Containment / `ProtectedAssets` DoS

- **Goal:** Attacker triggers Velociraptor `CreateHunt` or host quarantine against domain controllers or `ikshakad`.
  - **Path 1 (OR):** Spoof `Kev` (`:8009`) or `SemIf-OpenJev` (`:8010`/`0600` UDS) or poison `EventEnvelope` to force Stage 1 `ImmediateContainment`.
    - *Blocked by:* `KEV_API_KEY` / `SEMIF_API_KEY` + service ACL/`SO_PEERCRED`, Tier 1 restricted to reversible single external IP TTL actions (`<=15m`) and locked `Human-Approved` for uncalibrated `SemIf`/`Kev`, `ProtectedAssets` hard-blocklist, Stage 1 lacks RW Velociraptor cert.
  - **Path 2 (OR):** Stage 2 triggers `CreateHunt` via `ikshaka-ingest-ro.crt`.
    - *Blocked by:* Velociraptor server-side `DISABLE_DANGEROUS_API_CALLS` on RO cert; RW cert (`ikshaka-response-rw.crt`) locked inside `ikshaka-policy` behind Tier 3 `AllowOnce` `ApprovalTicket` + `KillSwitch == false`.

---

## 8. Residual Risks & Verification Traceability

| Residual Risk | Severity | Rationale / Mitigation Posture |
|---|---|---|
| **Local `root` / Kernel Compromise on `ikshakad` Host** | High | If an attacker already holds host `root`, OS `keyring`, `0600` sockets, and `bubblewrap` mounts can be bypassed; mitigate via dedicated hardened bastion host, HSM/remote WORM audit mirror, and minimal OS attack surface. |
| **Zero-Day Parser Exploit in External Sensors (`Suricata`/`Zeek`/`Velociraptor`)** | Medium | Isolated into separate OS processes/containers with unprivileged worker sandboxes (`ikshakad` drops `CAP_NET_RAW`). |
| **Unfinetuned `Kev-1.0` & Frozen Stock `SemIf-OpenJev` False Positives/Order Flips** | Medium | Mitigated by keeping Tier 1 `Human-Approved` by default until `kev.train`/`kev.calibrate` or offline `benchmarks/calibrate.py` temperature scaling + `"insufficient"` option + `petgraph` floors are benchmarked against SOC captures. |
| **Upstream Hermes `v0.23.6` vs `main` Key Drift** | Low | External Rust 5-layer perimeter (`ro` mounts, ACP `request_permission`, egress proxy) remains invariant regardless of Hermes Python internal flag names. |
| **Manual Out-of-Band Attachment of Exported Diagnostic Bundle on GitHub** | Low | Mitigated by default-OFF per-report verbose logs, dual-pass `DiagnosticScrubber`, unconditional `ArtifactVault`/`raw_ref` exclusion, `<= 2 MiB`/`<= 512 KiB` caps, and mandatory operator inspection preview before local export. |

**Verification Cross-Reference:** Every control in §2–§7 maps directly to an executable, zero-mock real-world verification scenario in [`docs/testing/real-world-testing-strategy.md`](../testing/real-world-testing-strategy.md) (`ING-01`–`ING-03`, `STG1-01`–`STG1-02`, `SEC-01`, `STG2-01`, `SEC-02`, `STG3-01`, `DIAG-01`, `TIERS-3-4`).
