![Ikshaka Banner](docs/assets/ikshaka-banner.png)

# Ikshaka

**Lightweight, modular 3-stage security monitoring, fast triage, deep AI investigation, and human-governed response platform built around a 2-binary pure-Rust core (`ikshakad` headless daemon + `ikshaka` CLI and Ratatui/OpenUI TUI) with 100% BYO telemetry, System-1 models, and agent runtimes.**

> [!NOTE]
> **Phase 3 Implementation Active (`feat/phase-3-investigate`: `ikshaka-sandbox` + `ikshaka-extensions` + `ikshaka-chatboard` + `ikshaka-investigate`).**
> Planning milestones `M1–M7` (`main @ a46121c`), Phase 0 foundation (`DONE @ 95e20c9`, `PASS`: `Cargo.toml`, `deny.toml`, `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`), Phase 1 ingestion (`DONE @ 948b32f`, `PASS`: `ikshaka-ingest`), and Phase 2 Stage 1 triage (`DONE @ bd6f613`, `PASS`: `ikshaka-graph` + `ikshaka-triage`) are complete. Phase 3 is now building Stage 2 BYO Hermes 3-transport orchestration, OS/OCI sandboxing, extension lifecycle, and shared RSS Chatboard alongside the verified feasibility analysis, system architecture, STRIDE threat model, 3-tier SOC testing strategy, native CLI/TUI + OpenUI design system, CI/CD workflows, contributor guides, and split Open Build Service (OBS) packaging scaffolding.

---

## Quick Start & Repository Status

- **Current Phase:** Phase 3 active (`feat/phase-3-investigate`: `ikshaka-sandbox` + `ikshaka-extensions` + `ikshaka-chatboard` + `ikshaka-investigate`); Phase 0 (`DONE @ 95e20c9`, `PASS`), Phase 1 (`DONE @ 948b32f`, `PASS`), Phase 2 (`DONE @ bd6f613`, `PASS`), and planning milestones `M1–M7` (`main @ a46121c`) are complete. Track live progress in [`docs/plan.md`](docs/plan.md) and [`docs/journal.md`](docs/journal.md).
- **Clone & Run Local Verification:**

  ```bash
  git clone https://github.com/aka-0x4C3DD/ikshaka.git
  cd ikshaka

  # Verify Rust workspace (Phase 0+), SVG/PNG banner, and YAML/Markdown hygiene
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo deny check
  xmllint --noout docs/assets/ikshaka-banner.svg packaging/obs/_service packaging/obs/_constraints
  ```

  See [`CONTRIBUTING.md`](CONTRIBUTING.md#5-local-verification-commands) for the full Markdown relative-link, `yamllint`, `actionlint`, Mermaid (`mmdc`), and OBS lint commands mirrored from [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Runtime Prerequisites (Phase 0+):**
  - **Pure-Rust 2-binary core:** `rustc >= 1.100` (`1.100.1`), `rustup` `stable`, `cargo-nextest`, `cargo-deny 0.22.3`, and minimal headless libs (`openssl`, `protobuf`, `cmake`, `zstd`) — **zero Iced, GTK, Wayland, X11, Vulkan, or GStreamer required for `ikshakad` or `ikshaka`**.
  - **100% BYO External AI & Sensors (Zero Bundled Python Envs or Weights):** Operators bring their own Stage 1 `POST /v1/systemone` endpoint (`Jev AI`, Hugging Face/custom `Kev`, or external `/v1/systemone`-wrapped `SemIf-OpenJev`), their own Stage 2 `Hermes Agent` (Local, Container, or Remote SSH/mTLS ACP), and their own sensors (`Velociraptor`, `Suricata`, `Zeek`, `OTLP`, or TOML-mapped tools).

---

## Overview

**Ikshaka** unifies endpoint and network telemetry into a deterministic, capability-governed security operations pipeline across air-gapped **On-Prem** and **Hybrid** deployments:

- **2-Binary Headless + Terminal Architecture (`ikshakad` + `ikshaka`):**
  - **`ikshakad` (`ikshaka-daemon`):** Headless Rust backend owning ingestion, graph clustering, Stage 1/2 orchestration, lean storage (`SQLite WAL+FTS5` + `redb` + `zstd` Vault + BYO external sinks), `/v1/system` APIs, IPC/QUIC, and policy enforcement — zero GUI, graphics, or TUI deps.
  - **`ikshaka` (`ikshaka-cli`):** Single binary offering independent conventional CLI commands/automation AND an interactive `ratatui 0.30.2` + `crossterm 0.29.0` SSH-compatible TUI with modular OpenUI rendering (`OpenUI definitions -> Parser (openui-lang 0.1.1) -> IR -> Component Registry -> Ratatui Renderer -> Native TUI`).
- **Modular & Extensible Ingestion (`ikshaka-ingest`):** Normalizes Velociraptor (`v0.77.4` `AGPL-3.0`), Suricata (`8.0.8` `GPL-2.0`), Zeek (`v9.0.2` / `v8.0.12`), OpenTelemetry OTLP (`:4317` / `:4318`), plus universal JSONL / TLS Syslog / Webhook / OCSF-ECS receivers via declarative TOML mapping profiles (Falco, Wazuh, osquery, Sysmon, Tetragon, Auditd) and a `0600` UDS/mTLS collector socket.
- **Stage 1 — Fast Triage (`ikshaka-graph` + `ikshaka-triage`):** Clusters sliding-window `EntityGraph`s (`petgraph`) and queries **strictly non-autoregressive System-1 models** over one pure-Rust `POST /v1/systemone` BYO client (`Jev AI`, Hugging Face/custom `Kev`, or external `/v1/systemone`-wrapped `SemIf-OpenJev`).
- **Stage 2 — 3-Transport BYO Hermes & Shared RSS Chatboard (`ikshaka-investigate` + `ikshaka-sandbox` + `ikshaka-extensions` + `ikshaka-chatboard`):** Connects plug-and-play to user-supplied **Hermes Agent** across **Local** (Ikshaka OS sandbox), **Container** (hardened non-root Docker/Podman), or **Remote** (SSH / mTLS ACP gateway, explicitly without claiming remote host OS sandboxing). Hermes owns reasoning; Ikshaka owns `Strict`/`Balanced`/`Flexible` security profiles, risk-based exact-bound `ApprovalGate`, pluggable `ContainmentActuator` adapters (`apply` + `rollback_or_compensate` + `dry_run_healthcheck`), embedded `ikshaka-mcp`, isolated tool/MCP/skill quarantine→pin→rollback, and the bidirectional Stage 1–2 RSS Chatboard (`score_with_stage1` batch co-scoring + asymmetric safety where TTL IoCs apply immediately while alert suppression requires human sign-off).
- **Stage 3 — Terminal Human Oversight & Instant `KillSwitch`:** Native `ratatui` + OpenUI views, dynamic Braille/Octant `EntityGraph` rendering, multimodal human inputs (text, images via `ratatui-image`, PCAP/ELF/PE, sandboxed external `ffmpeg` video keyframes with metadata fallback), and global `Ctrl+Shift+K` / `F12` `KillSwitch`.

---

## System Architecture

```mermaid
flowchart LR
    subgraph External["External Sensors & 100% BYO AI Runtimes"]
        VEL["Velociraptor v0.77.4\n(AGPL-3.0, mTLS gRPC :8001)"]
        SUR["Suricata 8.0.8\n(GPL-2.0, EVE unix_stream / Redis)"]
        ZEEK["Zeek 8.x / 9.0\n(JSON / WS / ZeroMQ)"]
        OTEL["OTLP & TOML Collectors\n(:4317 / :4318 / JSONL / Syslog / UDS)"]
        SYS1["BYO Stage 1 System-1 Endpoint\n(POST /v1/systemone: Kev / SemIf-OpenJev / Jev AI)"]
        HERMES["BYO Stage 2 Hermes Agent\n(Local Sandbox / Hardened Container / Remote SSH+mTLS)"]
        RSS["Threat-Intel RSS / Atom\n(CISA KEV / NVD / MISP)"]
    end

    subgraph Daemon["ikshakad — Headless Rust Core (Zero GUI/TUI Deps)"]
        ING["ikshaka-ingest\nEventEnvelope v1 & TOML Profiles"]
        BUS["ikshaka-bus\nP0/P1/P2 Channels + redb Outbox"]
        GRAPH["ikshaka-graph\npetgraph Sliding EntityGraph"]
        TRIAGE["ikshaka-triage\nPre-Filter + /v1/systemone Client"]
        CHAT["ikshaka-chatboard\nfeed-rs + Stage 1-2 Dialogue"]
        INV["ikshaka-investigate\n3-Transport ACP + ikshaka-mcp"]
        SBX["ikshaka-sandbox\nbubblewrap / Seatbelt / OCI"]
        EXT["ikshaka-extensions\nQuarantine / Pin / Rollback"]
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
    TUI & CLI -->|"Scoped Approval / Multimodal / KillSwitch"| POL
```

---

## End-to-End 3-Stage Pipeline & Shared Chatboard

```mermaid
sequenceDiagram
    autonumber
    actor Human as Stage 3 Operator (ikshaka CLI / Ratatui + OpenUI)
    participant Policy as ikshaka-policy + Sandbox + Extensions
    participant Triage as Stage 1 (petgraph + BYO /v1/systemone)
    participant Chat as Shared RSS Chatboard (feed-rs)
    participant Inv as Stage 2 (BYO Hermes Local/Container/Remote ACP)

    Chat-->>Triage: Push hot IoC / CVE watchlist update
    Triage->>Triage: Score sliding-window EntityGraph (petgraph)
    Triage->>Triage: POST /v1/systemone to BYO System-1 endpoint
    Triage->>Chat: Publish Stage 1 triage verdict and entities
    Triage->>Inv: Write durable redb escalation + subgraph snapshot
    Inv->>Chat: Read RSS + Stage 1 context & call score_with_stage1 via ikshaka-mcp
    Chat->>Triage: Batch /v1/systemone co-score + bounded TTL IoC watchlist
    Triage-->>Chat: Return calibrated card (suppression requires Human ticket)
    Inv->>Human: Stream OpenUI -> Parser -> IR -> Ratatui view
    Human->>Inv: Submit multimodal evidence (text, image, video, PCAP, binary)
    Inv->>Policy: Request extension install or ContainmentActuator action
    Policy->>Policy: Quarantine, SHA-256, dry_run_healthcheck & profile check
    Policy->>Human: Display Rust-grounded ApprovalPrompt (op, args, target)
    alt Human Approves
        Human-->>Policy: Sign exact-bound ApprovalTicket
        Policy-->>Inv: Execute isolated extension / ContainmentActuator apply
    else Human Triggers Kill-Switch (Ctrl+Shift+K / F12)
        Human->>Policy: Flip AtomicBool KillSwitch + broadcast HaltSignal
        Policy-->>Triage: Pause autonomous containment
        Policy-->>Inv: Terminate session, revoke tickets & rollback_or_compensate
    end
```

---

## Planned 15-Crate Workspace & Core Ingestion Adapters

The planned Rust workspace (MSRV `1.100`, `13` library crates + `2` binary targets = **`15` crates total**) enforces strict acyclic dependencies, zero bundled Python runtimes, and clean process/wire isolation:

### Core Telemetry Adapters

| Adapter | Upstream Version & License | Transport / Protocol | Platform & Isolation Notes |
|---|---|---|---|
| **Velociraptor** | `v0.77.4` (`AGPL-3.0`) | `tonic 0.14.9` mTLS gRPC **`:8001`** (`api.proto`) | Dual certs (`ikshaka-ingest-ro.crt` w/ `DISABLE_DANGEROUS_API_CALLS` vs `ikshaka-response-rw.crt`); zero Go/AGPL linkage |
| **Suricata** | `8.0.8` (`GPL-2.0`) | EVE JSON via `unix_stream`, file (`notify`), or `redis 1.8.3` Streams | External process controlled via `suricatasc`; Windows Tier 1 uses `Suricata-8.0.8-1-64bit.msi` |
| **Zeek** | `v9.0.2` / `v8.0.12` (`BSD-3-Clause`) | JSON logs, Zeek 9.0 `Cluster::listen_websocket()` (`tokio-tungstenite`), ZeroMQ | Native binary on Linux/macOS; Windows ingests via WS/JSON forwarder (`cfg(unix)` binary gate) |
| **OpenTelemetry & TOML Collectors** | `opentelemetry-proto 0.33.1` (`Apache-2.0`) | OTLP gRPC **`:4317`** / HTTP **`:4318`**, JSONL, TLS Syslog, Webhook, OCSF-ECS, `0600` UDS | Declarative `connectors/*.toml` profiles add Falco, Wazuh, osquery, Sysmon, Tetragon, and Auditd without recompiling |

### Planned Workspace Crates (`15` Total)

| Layer | Crates | Responsibility |
|---|---|---|
| **Core, Storage & Governance** | `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`, `ikshaka-sandbox`, `ikshaka-extensions` | Canonical `EventEnvelope` v1 & 15 port contracts (incl. `ContainmentActuator`), bounded `P0`/`P1`/`P2` + `redb` outbox, lean SQLite WAL+FTS5 / `zstd` `ArtifactVault` / OS `keyring` / BYO external sinks (optional `analytics-duckdb` & `vector-lancedb`), `Strict`/`Balanced`/`Flexible` profiles, risk-bound `ApprovalGate`, `KillSwitch`, OS/OCI sandboxing, extension quarantine→pin→rollback, PII & R3 diagnostic scrubbing |
| **Ingestion & AI Pipelines** | `ikshaka-ingest`, `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard`, `ikshaka-investigate` | Modular + TOML telemetry adapters, `petgraph` sliding `EntityGraph`, pure-Rust BYO `POST /v1/systemone` Stage 1 client, `feed-rs` Stage 1–2 RSS Chatboard, 3-transport BYO Hermes ACP host + embedded `ikshaka-mcp` + SSRF-hardened proxy |
| **Terminal OpenUI & 2 Binaries** | `ikshaka-openui`, `ikshaka-tui`, `ikshaka-daemon` (`ikshakad`), `ikshaka-cli` (`ikshaka`) | Modular `OpenUI -> openui-lang 0.1.1 Parser -> IR -> Component Registry` + pure-Rust `MediaAnalyzer` (sandboxed external `ffmpeg`, optional `video-gstreamer`), `ratatui 0.30.2` + `ratatui-image 12.0.0` TUI over UDS/`quinn` QUIC mTLS, headless `ikshakad` daemon (zero UI deps), and unified `ikshaka` CLI/TUI binary |

---

## Security Boundaries, Deployment Profiles & On-Prem vs. Hybrid

```mermaid
flowchart TB
    subgraph Profiles["Five Deployment Profiles & 3 OBS Packages"]
        P1["Production SOC Server\n(ikshaka-daemon only)"]
        P2["Remote SSH Admin\n(ikshaka-daemon + ikshaka-cli)"]
        P3["Analyst Workstation\n(ikshaka meta-package)"]
        P4["Remote Analyst Console\n(ikshaka-cli -> QUIC mTLS)"]
    end

    subgraph SecurityCore["Ikshaka Capability-Based Security Core (ikshaka-policy + ikshaka-sandbox + ikshaka-extensions)"]
        PROF["Security Profiles: Strict / Balanced / Flexible\n(Never bypasses isolation, auth, audit, or gateway)"]
        TRANS["3 BYO Hermes Transports:\n1. Local OS Sandbox (RO ~/.hermes/)\n2. Hardened Container (--cap-drop=ALL)\n3. Remote SSH/mTLS ACP (Gateway Auth Only)"]
        EXT["Extension Lifecycle:\nQuarantine -> Inspect -> Pin -> Audit -> Rollback"]
        KILL["AtomicBool KillSwitch (Ctrl+Shift+K / F12)\n+ Exact-Bound ApprovalTicket + R3 Scrubbed Diag"]
    end

    P1 & P2 & P3 & P4 <--> SecurityCore
```

| Dimension | Topology A: Air-Gapped On-Prem | Topology B: Hybrid Edge + Cloud |
|---|---|---|
| **Telemetry & Blobs** | 100% local inside enclave (`ikshakad`, SQLite, `redb`, `ArtifactVault`) | Raw telemetry & blobs stay on-prem; only PII/secret-scrubbed (`redaction_state = pii_scrubbed`) summaries egress |
| **Stage 1 System 1 (BYO `/v1/systemone`)** | Operator-deployed `Kev` or `/v1/systemone`-wrapped `SemIf-OpenJev` (`--model <local>` + `HF_HUB_OFFLINE=1`) inside LAN | Local BYO System-1 fast path or scrubbed cascade to TypeSafe `Jev` (`api.typesafe.ai/v1/systemone`; images blocked by default) |
| **Stage 2 BYO Hermes** | Local OS sandbox / hardened container + internal LLM (`vLLM` / `llama.cpp`) | Local, Container, or Remote SSH/mTLS ACP + allowlisted cloud LLM with automatic local fallback on WAN loss |
| **RSS Threat-Intel** | Internal MISP / offline mirrored Atom/RSS bundle | Live CISA KEV / NVD / vendor feeds via SSRF-hardened egress proxy + internal feeds |

---

## Verification Strategy (3 SOC-Native CI Tiers) & Split OBS Packaging

Ikshaka mandates **zero mocks** and **zero `#[ignore]` attributes** (`GEMINI.md`). CI tests real binaries, real PTY + Ratatui/OpenUI rendering, real loopback crypto, real PCAPs, and real Linux namespaces across **3 SOC-native tiers** with independent **`PASS`**, **`FAIL`**, **`BLOCKED`**, and **`NOT EXECUTED`** reporting:

| Tier | Cargo Feature | Runner Environment | Real Resources Exercised |
|---|---|---|---|
| **Tier 1: Standard Cross-Platform CI** | *(none — default)* | `ubuntu-latest`, `macos-latest`, `windows-latest` (**zero desktop/X11/Wayland/GPU deps**) | Real `ikshakad` startup & `ikshaka` CLI execution, `/v1/system`, loopback mTLS/QUIC/IPC, `portable-pty` + `ratatui`/OpenUI rendering/keyboard/state/streaming, PCAP replay (`suricata -r`/`zeek -r` + TOML), `keyring`, `/v1/systemone` & ACP wire, `DIAG-01` |
| **Tier 2: Privileged Linux Integration CI** | `tier-privileged` | Linux runner with `sudo`/capabilities | Real Linux OS sandboxing & namespaces (`bubblewrap`), hardened container isolation (`--cap-drop=ALL`, non-root), live `veth` packet capture & ingestion, FS/net/process isolation & privilege-escalation checks |
| **Tier 3: Self-Hosted Live BYO Integration Lab** | `tier-live-byo` | Dedicated `[self-hosted, linux, soc-lab]` on schedule & release qualification | Real BYO Hermes Agent, real Velociraptor E2E, live external collector interoperability, full E2E workflows, real ACP/MCP auth; fails release qualification as **`BLOCKED / NOT EXECUTED`** if lab absent without blocking ordinary Tier 1 PRs |

Linux distribution packages are scaffolded under [`packaging/obs/`](packaging/obs/README.md) using `openSUSE-Rust/obs-service-cargo` (`cargo_vendor` zst) and split cleanly into **`ikshaka-daemon`** (headless `ikshakad`), **`ikshaka-cli`** (`ikshaka` CLI + Ratatui/OpenUI TUI), and **`ikshaka`** (convenience meta-package) with zero desktop GUI or GStreamer build dependencies.

---

## Documentation Map

| Document | Purpose |
|---|---|
| [Contributor Guide](CONTRIBUTING.md) | Human onboarding, headless/BYO prerequisites, zero-mock TDD rules, local verification, and security disclosure |
| [Agent Instructions](AGENTS.md) / [Claude Entry](CLAUDE.md) | Cross-agent rules & Task Router (`< 32 KiB`, aligned with `GEMINI.md`; `CLAUDE.md` imports `@AGENTS.md`) |
| [Feasibility & Grill-Me Analysis](docs/feasibility/grill-me-analysis.md) | Primary-source verification, compatibility gaps, and risk analysis of all 8 external components |
| [System Architecture](docs/architecture/system-architecture.md) | Hexagonal 15-crate 2-binary DAG, 15 port contracts, `EventEnvelope` v1, 3-stage BYO pipeline, 5 deployment profiles, and R3 diagnostics |
| [Implementation Plan & Dependency Matrix](docs/IMPLEMENTATION_PLAN.md) | Verified Rust crate/Action/BYO wire contracts, Phase 0–7 roadmap, and 3-tier SOC CI gates |
| [Security Threat Model & Autonomy Boundaries](docs/security/threat-model.md) | Assets `A1–A6`, trust boundaries `TB-1–TB-8`, STRIDE matrix (`7` domains), 3-transport BYO Hermes perimeter, `ikshaka-extensions`, `Strict`/`Balanced`/`Flexible` profiles |
| [Real-World Testing Strategy (Tiers 1–3)](docs/testing/real-world-testing-strategy.md) | Zero-mock test invariants, `PASS`/`FAIL`/`BLOCKED`/`NOT EXECUTED` reporting, and 12 real-world scenarios (`ING-01`–`TIER3-01`) |
| [Native CLI & Ratatui + OpenUI Design System](design/README.md) | Terminal Jobs Map, `color.py`-verified WCAG 2.2 AA tokens, 14 UI states, `OpenUI -> Parser -> IR -> Registry -> Ratatui` mapping |
| [Project Status Tracker](docs/plan.md) | Milestone (`M1–M7`) and Phase (`0–7`) completion status |
| [Run Journal](docs/journal.md) | Chronological **Before / During / End** log of repository runs |
| [OBS Packaging Guide](packaging/obs/README.md) | Open Build Service offline split packages (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka`) |
| [Issue & PR Templates](.github/ISSUE_TEMPLATE/bug_report.yml) / [PR Checklist](.github/PULL_REQUEST_TEMPLATE.md) | R3 pre-filled offline-diagnostics bug template (`template=bug_report.yml`) and PR compliance checklist |
| [Project Rules](GEMINI.md) | Repository-wide engineering, zero-mock, 3-tier SOC CI, and Git workflow rules |

---

## Contributing

Contributions to planning docs, architecture specs, UI/UX design tokens, CI/OBS scaffolding, and Phase 0–7 Rust crates are welcome under [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`GEMINI.md`](GEMINI.md):

- **Human contributors:** Work from a topic branch targeting `main`, use Conventional Commits via heredoc (`git commit -F -`), follow strict zero-mock TDD + 3 SOC-native CI Tiers, and complete [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
- **AI coding agents:** Start at [`AGENTS.md`](AGENTS.md) (or [`CLAUDE.md`](CLAUDE.md) for Claude Code via `@AGENTS.md`) and [`GEMINI.md`](GEMINI.md).
- **Bug reports & R3 diagnostics:** Use [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml) (pre-filled locally with `<= 2,000`-byte URLs; Ikshaka never calls `api.github.com` or stores GitHub tokens). Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/aka-0x4C3DD/ikshaka/security/advisories/new).

---

## License

Ikshaka is dual-licensed under **`MIT OR Apache-2.0`** via `LICENSE-MIT` and `LICENSE-APACHE` (matching [`packaging/obs/ikshaka.spec`](packaging/obs/ikshaka.spec) and [`packaging/obs/PKGBUILD`](packaging/obs/PKGBUILD)).

External sensors (`Velociraptor` `AGPL-3.0`, `Suricata` `GPL-2.0`, `Zeek` `BSD-3-Clause`) and BYO AI endpoints (`Jev`, `Kev`, `SemIf-OpenJev`, `Hermes Agent`) remain completely outside Ikshaka binaries across wire/IPC boundaries.
