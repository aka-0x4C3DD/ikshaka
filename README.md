![Ikshaka Banner](docs/assets/ikshaka-banner.png)

# Ikshaka

**Modular 3-stage security monitoring, fast triage, deep AI investigation, and human-governed response system built around a hexagonal Rust core and native Rust GUI/TUI.**

> [!NOTE]
> **Planning & Architecture Phase (`M1–M4`) — No Application Runtime Code Yet.**
> This repository currently holds the verified feasibility analysis, system architecture, STRIDE threat model, zero-mock testing strategy, native UI/UX design system, CI/CD workflows, contributor guides, and Open Build Service (OBS) packaging scaffolding. `Cargo.toml`, `crates/`, and `src/` are intentionally absent until Phase 0 implementation is authorized.

---

## Quick Start & Repository Status

- **Current Phase:** Planning, architecture, contributor onboarding, and CI/OBS scaffolding (`M1–M4+`). Zero application runtime code (`Cargo.toml`, `crates/`, `src/`, `*.rs`) exists until Phase 0 begins in [`docs/plan.md`](docs/plan.md).
- **Clone & Run Local Planning Checks:**

  ```bash
  git clone https://github.com/aka-0x4C3DD/ikshaka.git
  cd ikshaka

  # Verify planning-only boundary, SVG/PNG banner, and YAML/Markdown hygiene
  test ! -f Cargo.toml && test ! -d crates && test ! -d src
  xmllint --noout docs/assets/ikshaka-banner.svg packaging/obs/_service packaging/obs/_constraints
  ```

  See [`CONTRIBUTING.md`](CONTRIBUTING.md#5-local-verification-commands) for the full Markdown relative-link, `yamllint`, `actionlint`, Mermaid (`mmdc`), and OBS lint commands mirrored from [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Future Runtime Prerequisites (Phase 0+):**
  - **Rust workspace:** `rustc >= 1.100` (`1.100.1`), `rustup` `stable`, `cargo-nextest`, `cargo-deny 0.22.3`, and native OS libs (GStreamer, Wayland/xkbcommon, OpenSSL, Protobuf, Suricata `8.0.8`, Zeek `v9.0.2`/`v8.0.12`, Redis).
  - **Isolated Python `uv` sidecars:** `.venv-kev` (`Python >=3.12,<3.14` on `:8009`), `.venv-semif` (`Python 3.10–3.13`, `torch==2.10.0`, `transformers==5.17.0` on `:8010` / `0600` UDS; `noul`/`choice<=16`, `<=4,000`-token fail-closed cap, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`), and `.venv-hermes` (`Python 3.14` `hermes acp` sandbox).

---

## Overview

**Ikshaka** unifies endpoint and network telemetry into a deterministic, human-governed security operations pipeline across air-gapped **On-Prem** and **Hybrid** deployments:

- **Modular Ingestion (`ikshaka-ingest`):** Normalizes Velociraptor (`v0.77.4`), Suricata (`8.0.8`), Zeek (`v9.0.2` / `v8.0.12`), OpenTelemetry OTLP (`:4317` / `:4318`), and extensible custom sources into a canonical `EventEnvelope` v1 schema with process/wire license isolation (`AGPL-3.0`, `GPL-2.0`).
- **Stage 1 — Fast Triage (`ikshaka-graph` + `ikshaka-triage`):** Scores sliding-window `EntityGraph` clusters (`petgraph`) and escalates condensed windows to System 1 inference (`POST /v1/systemone` via local **Kev** on `127.0.0.1:8009`, local **SemIf-OpenJev** HTTP/UDS sidecar adapter on `127.0.0.1:8010` or `0600` UDS in `.venv-semif` supporting `noul`/`choice<=16` within `<=4k` tokens for CPU GGUF / Apple MLX / CUDA `shared` & `27B-exl3`, or cloud **Jev**), applying low-blast-radius triage within policy or escalating to Stage 2.
- **Stage 2 — Deep Investigation & Shared RSS Chatboard (`ikshaka-investigate` + `ikshaka-chatboard`):** Supervises headless **Hermes Agent** (`hermes acp` JSON-RPC over stdio in an isolated `Python 3.14` sandbox) alongside a shared Stage 1–2 Threat-Intel RSS Chatboard (`feed-rs`) where both stages ingest, correlate, and learn from live CVEs and IoCs.
- **Stage 3 — Human Oversight & Native Rust OpenUI (`ikshaka-ui-core` + `ikshaka-gui` + `ikshaka-tui`):** Strictly native **`iced 0.14.0`** desktop GUI and **`ratatui 0.30.2`** SSH-ready TUI rendering generative **`openui-lang 0.1.1`** layouts, dynamic `EntityGraph` views, multimodal human inputs (text, images, video via `gstreamer`, arbitrary files), signed `ApprovalPrompt` gates, and an instant global **`KillSwitch`** (`Ctrl+Shift+K`) — **zero Electron, zero webview, zero HTML/CSS**.

---

## System Architecture

```mermaid
flowchart LR
    subgraph External["External Sensors & AI Sidecars (Process/Wire Isolated)"]
        VEL["Velociraptor v0.77.4\n(AGPL-3.0, mTLS gRPC :8001)"]
        SUR["Suricata 8.0.8\n(GPL-2.0, EVE unix_stream / Redis)"]
        ZEEK["Zeek 8.x / 9.0\n(JSON / WS / ZeroMQ)"]
        OTEL["OTLP Producers\n(gRPC :4317 / HTTP :4318)"]
        KEV["Stage 1 Local Kev\n(127.0.0.1:8009 /v1/systemone)"]
        SEMIF["Stage 1 Local SemIf-OpenJev\n(127.0.0.1:8010 or 0600 UDS\n/v1/systemone Adapter)"]
        JEV["Stage 1 Cloud Jev\n(api.typesafe.ai /v1/systemone)"]
        HERMES["Stage 2 Hermes v0.23.6\n(hermes acp, Python 3.14 Sandbox)"]
        RSS["Threat-Intel RSS / Atom\n(CISA KEV / NVD / MISP)"]
    end

    subgraph Core["Ikshaka Rust Hexagonal Core (ikshakad)"]
        ING["ikshaka-ingest\nEventEnvelope v1"]
        BUS["ikshaka-bus\nP0/P1/P2 Channels + redb Outbox"]
        GRAPH["ikshaka-graph\npetgraph Sliding EntityGraph"]
        TRIAGE["ikshaka-triage\nPre-Filter + System 1 Client"]
        CHAT["ikshaka-chatboard\nfeed-rs + Stage 1-2 Dialogue"]
        INV["ikshaka-investigate\nACP Host + rmcp + Allowlist Proxy"]
        POL["ikshaka-policy\nApprovalGate + KillSwitch + Scrubber"]
        STOR["ikshaka-storage\nSQLite + redb + DuckDB + Vault + Keyring"]
    end

    subgraph Stage3["Stage 3 Native Rust Oversight (ikshaka)"]
        UICORE["ikshaka-ui-core\nopenui-lang + LibrarySpec + Media"]
        GUI["ikshaka-gui\niced 0.14.0 + ashpd/reis + quinn"]
        TUI["ikshaka-tui\nratatui 0.30.2 + ratatui-image"]
    end

    VEL & SUR & ZEEK & OTEL --> ING --> BUS --> GRAPH --> TRIAGE
    TRIAGE <-->|"On-Prem Local"| KEV
    TRIAGE <-->|"On-Prem / Edge (<=4k)"| SEMIF
    TRIAGE <-->|"Hybrid PII-Scrubbed"| JEV
    TRIAGE -->|"Durable Escalation"| BUS --> INV
    RSS --> CHAT
    TRIAGE <--> CHAT
    INV <--> CHAT
    INV <-->|"stdio ACP + RO Mounts"| HERMES
    TRIAGE & INV --> POL
    BUS & CHAT & POL & INV --> STOR
    BUS & CHAT & POL & INV --> UICORE
    UICORE --> GUI & TUI
    GUI & TUI -->|"Signed Approval / Multimodal / KillSwitch"| POL
```

---

## End-to-End 3-Stage Pipeline & Shared Chatboard

```mermaid
sequenceDiagram
    autonumber
    actor Human as Stage 3 Operator (iced / ratatui)
    participant Policy as ikshaka-policy (ApprovalGate + KillSwitch)
    participant Triage as Stage 1 (petgraph + Kev / SemIf / Jev)
    participant Chat as Shared RSS Chatboard (feed-rs)
    participant Inv as Stage 2 (Hermes ACP Sandbox)

    Chat-->>Triage: Push hot IoC / CVE watchlist update
    Triage->>Triage: Score sliding-window EntityGraph (petgraph)
    Triage->>Triage: POST /v1/systemone (<=4k SemIf, <=6k Kev<=9B, or <=48k Kev-27B/Jev)
    Triage->>Chat: Publish Stage 1 triage verdict and entities
    Triage->>Inv: Write durable redb escalation + subgraph snapshot
    Inv->>Chat: Read correlated RSS advisories + Stage 1 context
    Inv->>Human: Stream OpenUI Lang investigation view + EntityGraph
    Human->>Inv: Submit multimodal evidence (text, image, video, PCAP, binary)
    Inv->>Policy: request_permission(install MCP/skill or active containment)
    Policy->>Human: Display Rust-grounded ApprovalPrompt (diff, source, SHA-256)
    alt Human Approves
        Human-->>Policy: Sign ApprovalTicket (AllowOnce / AllowScopedSession)
        Policy-->>Inv: Grant scoped execution or RW response cert
    else Human Triggers Kill-Switch (Ctrl+Shift+K / F12)
        Human->>Policy: Flip AtomicBool KillSwitch + broadcast HaltSignal
        Policy-->>Triage: Pause autonomous containment
        Policy-->>Inv: Abort Hermes turn & revoke active ACP grants
    end
```

---

## Ingestion Adapters & Planned 14-Crate Workspace

The planned Rust workspace (MSRV `1.100`, `12` library crates + `2` binary targets = **`14` crates total**) enforces strict acyclic dependencies and clean process/wire isolation around external security tools:

### Core Telemetry Adapters

| Adapter | Upstream Version & License | Transport / Protocol | Platform & Isolation Notes |
|---|---|---|---|
| **Velociraptor** | `v0.77.4` (`AGPL-3.0`) | `tonic 0.14.9` mTLS gRPC **`:8001`** (`api.proto`) | Dual certs (`ikshaka-ingest-ro.crt` w/ `DISABLE_DANGEROUS_API_CALLS` vs `ikshaka-response-rw.crt`); zero Go/AGPL linkage |
| **Suricata** | `8.0.8` (`GPL-2.0`) | EVE JSON via `unix_stream`, file (`notify`), or `redis 1.8.3` Streams | External process controlled via `suricatasc`; Windows Tier 1 uses `Suricata-8.0.8-1-64bit.msi` |
| **Zeek** | `v9.0.2` / `v8.0.12` (`BSD-3-Clause`) | JSON logs, Zeek 9.0 `Cluster::listen_websocket()` (`tokio-tungstenite`), ZeroMQ | Native binary on Linux/macOS; Windows ingests via WS/JSON forwarder (`cfg(unix)` binary gate) |
| **OpenTelemetry** | `opentelemetry-proto 0.33.1` (`Apache-2.0`) | Embedded OTLP gRPC **`:4317`** (`tonic`) & OTLP/HTTP **`:4318`** (`axum`) | Translates security `LogRecord`, `Span`, and `Metric` payloads into `EventEnvelope` v1 |

### Planned Workspace Crates (`14` Total)

| Layer | Crates | Responsibility |
|---|---|---|
| **Core & Infrastructure** | `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy` | Canonical schemas (`EventEnvelope` v1, 12 port traits incl. `DiagnosticExporter`), bounded `P0`/`P1`/`P2` channels + `redb` outbox, SQLite WAL+FTS5 / DuckDB+Arrow / optional `lancedb` / `zstd` `ArtifactVault` / OS `keyring` + `zeroize`, `ApprovalGate`, `KillSwitch`, PII & diagnostic scrubber |
| **Ingestion & Pipeline** | `ikshaka-ingest`, `ikshaka-graph`, `ikshaka-triage`, `ikshaka-chatboard`, `ikshaka-investigate` | Telemetry adapters, `petgraph` sliding `EntityGraph`, `/v1/systemone` Stage 1 client (`Kev`, `SemIf-OpenJev` sidecar, `Jev`), `feed-rs` Stage 1–2 RSS Chatboard, `hermes acp` sandbox supervisor + `rmcp` host + SSRF-hardened proxy |
| **Native UI & Binaries** | `ikshaka-ui-core`, `ikshaka-gui`, `ikshaka-tui`, `ikshaka-daemon` (`ikshakad`), `ikshaka-cli` (`ikshaka`) | `openui-lang 0.1.1` `LibrarySpec` (13 components) + `image`/`gstreamer` media decoder, `iced 0.14.0` GUI (`ashpd`/`reis` + `quinn` QUIC mTLS), `ratatui 0.30.2` + `ratatui-image 12.0.0` TUI, daemon & unified operator CLI |

---

## Native Rust + OpenUI Frontend & Multimodal Capabilities

Ikshaka strictly prohibits Electron, webviews, and HTML/DOM runtimes (`README` & `design/README.md`):

- **Generative UI via OpenUI Lang (`openui-lang 0.1.1`):** Hermes streams declarative layouts parsed against Ikshaka's 13-component `LibrarySpec` (`Stack`/`Grid`, `Header`, `Metric`, `Badge`, `AlertCard`, `Table`, `Timeline`, `EntityGraph`, `MediaPreview`, `MarkdownBlock`, `ApprovalPrompt`, `ChatboardEntry`, `ActionButton`) directly into `iced 0.14.0` and `ratatui 0.30.2`.
- **Dynamic Graph Generation:** `EntityGraph` renders `petgraph` subgraphs (`<=250` bounded nodes per viewport) on `iced::widget::canvas::Canvas` (pan/zoom/hit-test) and `ratatui::widgets::canvas::Canvas` (Braille/Octant vector graphs over SSH).
- **Multimodal Human Input (`MediaAnalyzer` + `ArtifactVault`):**
  - **Text & Notes:** Prompts, Chatboard analyst injections, natural-language graph queries.
  - **Images (`image 0.25.10`):** Magic-byte validation, EXIF stripping/recording, content-addressed `0400` storage, native GUI & Kitty/Sixel/halfblock TUI rendering (`ratatui-image`).
  - **Video (`gstreamer 0.25.4`):** Bounded keyframe extraction & timeline scrubbing into `ArtifactVault` (avoiding `ffmpeg-next` WTFPL).
  - **Arbitrary Files (PCAP, ELF/PE, archives, logs):** Magic-byte inspection, SHA-256 digest, bounded hex/strings/entropy analysis, and read-only sandbox mount handoff to Hermes.
- **Accessibility & Design Tokens (`design/README.md`):** WCAG 2.2 AA contrast (`color.py`-verified Dark, Light, High-Contrast, and TUI themes), `320px` GUI / `80x24` TUI reflow floors, non-color glyph redundancy (`✓`, `▲`, `◆`, `■`, `○`), and strict corner geometry (`8px` controls, `12px` containers, `9999px` read-only pills).

---

## Security Boundaries, Approval Perimeter & Kill-Switch

```mermaid
flowchart TB
    subgraph Sandbox["Stage 2 Hermes Sandbox (TB-4)"]
        ENV["Locked Env: HERMES_HOME, PYTHONPATH,\nPYTHONUSERBASE, NODE_OPTIONS, LD_PRELOAD"]
        RO["Read-Only Mounts: ~/.hermes/skills/,\nmemories/, cron/, plugins/, config.yaml, uv venv"]
        REG["Egress Proxy Blocks: pypi.org,\nregistry.npmjs.org, crates.io, RFC1918, IMDS"]
        ACP["hermes acp JSON-RPC + rmcp Host"]
    end

    subgraph RustPerimeter["Ikshaka Rust Governance Perimeter (ikshaka-policy)"]
        QUAR["Off-Sandbox Staging Vault\n(SHA-256 + O_NOFOLLOW / RESOLVE_BENEATH)"]
        EFFECT["OpenUI Effect Policy Filter\n(Gates Fetch, Mutation, @Run, @OpenUrl)"]
        GATE["ApprovalGate + Rust-Grounded ApprovalPrompt\n(Diff, Source, SHA-256, Timeout = Deny)"]
        KILL["AtomicBool KillSwitch\n(Ctrl+Shift+K / F12 / Ctrl+X Ctrl+K)"]
    end

    subgraph Exec["Execution & Containment"]
        PROMOTE["Atomic Promotion to Signed RO Mount"]
        RESP["Dual-Cert Velociraptor RW / suricatasc / Firewall"]
    end

    ACP -->|"Skill / MCP / Tool Install Request"| QUAR --> GATE
    ACP -->|"OpenUI Lang Stream"| EFFECT --> GATE
    ACP -->|"Active Containment Proposal"| GATE
    ENV & RO & REG -.->|"Hard OS + Network Perimeter"| ACP
    GATE -->|"Signed ApprovalTicket"| PROMOTE & RESP
    KILL -->|"Un-sheddable P0 Control Channel"| GATE & RESP
```

- **Mandatory Human Tool/MCP/Skill Gate:** Because upstream Hermes ships `skills.guard_agent_created=False` and leaves `terminal()` file writes outside `skills_guard.py`, Ikshaka locks `~/.hermes/` sibling state read-only at the OS mount layer (`bubblewrap` / Docker / AppContainer), blocks package registries at the egress proxy, stages candidates off-sandbox with `O_NOFOLLOW`, and requires a Rust-grounded `ApprovalTicket` before atomic promotion.
- **4-Tier Configurable Autonomy Matrix:** Operators configure per-action autonomy across *Observe/Enrich* (auto), *Low-Blast-Radius Containment* (auto w/ TTL & `[Undo]` or confirm), *High-Impact Containment* (mandatory approval), and *Tool/MCP/Skill/External Browser* (always requires human approval).
- **Instant Kill-Switch:** `Ctrl+Shift+K` (or `F12` / `Ctrl+X Ctrl+K` in legacy PTYs) flips an `AtomicBool` over a dedicated un-sheddable control channel, halting Hermes turns, revoking ACP grants, and triggering compensating `CancelHunt` RPCs for in-flight actions.

---

## Deployment Topologies (On-Prem vs. Hybrid)

| Dimension | Topology A: Air-Gapped On-Prem | Topology B: Hybrid Edge + Cloud |
|---|---|---|
| **Telemetry & Blobs** | 100% local inside enclave (`ikshakad`, SQLite, `redb`, DuckDB, `ArtifactVault`) | Raw telemetry & blobs stay on-prem; only PII/secret-scrubbed (`redaction_state = pii_scrubbed`) summaries egress |
| **Stage 1 System 1** | Local `jaredpalmer/kev` (`.venv-kev`, `Python >=3.12,<3.14` on `127.0.0.1:8009`) or `TheoLeeCJ/SemIf-OpenJev` sidecar (`.venv-semif`, `Python 3.10–3.13` on `127.0.0.1:8010` / `0600` UDS, CPU GGUF `llamacpp` / Apple `mlx` / CUDA `shared` & `27B-exl3`, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`) | Local `Kev-4B` or `SemIf-OpenJev` fast path with optional cascade to TypeSafe `Jev` (`api.typesafe.ai/v1/systemone`) |
| **Hybrid Image Egress** | Local only (`image 0.25.10` / `gstreamer 0.25.4`) | `Jev` `box` images blocked by default unless on-prem OCR + visual redaction + per-artifact `ApprovalTicket` pass |
| **Stage 2 Reasoning** | Local OpenAI-compatible LAN endpoint (`vLLM` / `llama.cpp`) | Allowlisted frontier cloud LLM with scrubbed prompts + automatic local fallback on WAN loss |
| **RSS Threat-Intel** | Internal MISP / offline mirrored Atom/RSS bundle | Live CISA KEV / NVD / vendor feeds via SSRF-hardened egress proxy + internal feeds |

---

## Verification Strategy (CI Tiers 1–4) & OBS Packaging

Ikshaka mandates **zero mocks** and **zero `#[ignore]` attributes** (`GEMINI.md`). Tests exercise real protocols, real PCAPs, real databases, and real OS sandboxes across four mandatory CI gates:

| Tier | Cargo Feature | Runner Environment | Real Resources Exercised |
|---|---|---|---|
| **Tier 1: Standard** | *(default)* | `ubuntu-latest` (`xvfb-run dbus-run-session`), `macos-latest`, `windows-latest` | Loopback `tonic` mTLS & OTLP, `kev.serve` & `SemIf-OpenJev` sidecar, unprivileged `suricata -r` (incl. Windows MSI) & `zeek`, `redb`/`rusqlite`/`duckdb`/`lancedb`, `iced_test`, `ratatui` PTY, `quinn` QUIC, `color.py`, `DIAG-01` offline diagnostics |
| **Tier 2: Privileged** | `tier-privileged` | Linux runner with `sudo`/root | Real `/dev/fuse` RO vault mount, `veth` live capture, `bubblewrap` RO mount-ns, `v4l2loopback` |
| **Tier 3: Desktop-Session** | `tier-desktop-session` | Linux headless Wayland (`sway`/`cage`) + XDG Portals + PipeWire | `live_wayland_input_capture_portal_opens_eis` (`ashpd` + `reis`), `Screencast`, clipboard TTL wipe, GUI focus/reflow |
| **Tier 4: Hardware-in-the-Loop** | `tier-hil` | Self-hosted runner with physical camera/mic/display | Physical V4L2/AVFoundation/MediaFoundation & DRM/DXGI probes (fails closed with `BLOCKED / NOT EXECUTED` if absent) |

Linux distribution packages (RPM for openSUSE/Fedora/RHEL, DEB for Debian/Ubuntu, and Arch `PKGBUILD`) are scaffolded under [`packaging/obs/`](packaging/obs/README.md) using `openSUSE-Rust/obs-service-cargo` (`cargo_vendor` zst) for offline reproducible builds with `rustc >= 1.100`.

---

## Documentation Map

| Document | Purpose |
|---|---|
| [Contributor Guide](CONTRIBUTING.md) | Human onboarding, sidecar/Rust prerequisites, zero-mock TDD rules, local verification, and security disclosure |
| [Agent Instructions](AGENTS.md) / [Claude Entry](CLAUDE.md) | Cross-agent rules & Task Router (`< 32 KiB`, aligned with `GEMINI.md`; `CLAUDE.md` imports `@AGENTS.md`) |
| [Feasibility & Grill-Me Analysis](docs/feasibility/grill-me-analysis.md) | Public-source verification, compatibility gaps, and risk analysis of all 8 external components |
| [System Architecture](docs/architecture/system-architecture.md) | Hexagonal 14-crate DAG, 12 port contracts, `EventEnvelope` v1, 3-stage pipeline, diagnostics pipeline, and deployment sizing |
| [Implementation Plan & Dependency Matrix](docs/IMPLEMENTATION_PLAN.md) | Verified Rust crate/Action/sidecar version pins, Phase 0–7 roadmap, and CI tier gates |
| [Security Threat Model & Autonomy Boundaries](docs/security/threat-model.md) | Assets `A1–A6`, trust boundaries `TB-1–TB-8`, STRIDE matrix (`7` domains), 5-layer Hermes perimeter, SSRF, PII & diagnostic scrubbing |
| [Real-World Testing Strategy (Tiers 1–4)](docs/testing/real-world-testing-strategy.md) | Zero-mock test invariants, Linux/macOS/Windows asymmetries, and 11 real-world scenarios (`ING-01`–`DIAG-01`, `TIERS-3-4`) |
| [Native Rust UI/UX Design System](design/README.md) | `iced`/`ratatui` Jobs Map, `color.py`-verified WCAG 2.2 AA tokens, 14 UI states, `LibrarySpec` mapping |
| [Project Status Tracker](docs/plan.md) | Milestone (`M1–M4`) and Phase (`0–7`) completion status |
| [Run Journal](docs/journal.md) | Chronological **Before / During / End** log of repository runs |
| [OBS Packaging Guide](packaging/obs/README.md) | Open Build Service offline `cargo_vendor` workflow and multi-distro packaging setup |
| [Issue & PR Templates](.github/ISSUE_TEMPLATE/bug_report.yml) / [PR Checklist](.github/PULL_REQUEST_TEMPLATE.md) | R3 pre-filled offline-diagnostics bug template (`template=bug_report.yml`) and PR compliance checklist |
| [Project Rules](GEMINI.md) | Repository-wide engineering, zero-mock, CI tier, and Git workflow rules |

---

## Contributing

Contributions to planning docs, architecture specs, UI/UX design tokens, CI/OBS scaffolding, and upcoming Phase 0–7 Rust crates are welcome under the rules in [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`GEMINI.md`](GEMINI.md):

- **Human contributors:** Work from a topic branch targeting `main`, use Conventional Commits via heredoc (`git commit -F -`), keep zero runtime code while `Cargo.toml` is absent, follow strict zero-mock TDD + Real CI Tiers 1–4, and complete [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).
- **AI coding agents:** Start at [`AGENTS.md`](AGENTS.md) (or [`CLAUDE.md`](CLAUDE.md) for Claude Code via `@AGENTS.md`) and [`GEMINI.md`](GEMINI.md).
- **Bug reports & R3 diagnostics:** Use [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml) (pre-filled locally with `<= 2,000`-byte URLs; Ikshaka never calls `api.github.com` or stores GitHub tokens). Never post live secrets, PII, internal IPs, or unscrubbed logs; report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/aka-0x4C3DD/ikshaka/security/advisories/new).

---

## License

Ikshaka is planned for dual licensing under **`MIT OR Apache-2.0`** (matching [`packaging/obs/ikshaka.spec`](packaging/obs/ikshaka.spec) and [`packaging/obs/PKGBUILD`](packaging/obs/PKGBUILD)). Root `LICENSE-MIT` and `LICENSE-APACHE` license text files will be added during Phase 0 workspace initialization.

External runtime dependencies remain strictly process- and wire-isolated across IPC/HTTP/UDS boundaries (`Velociraptor` `AGPL-3.0`, `Suricata` `GPL-2.0`, `Zeek` `BSD-3-Clause`, `Kev` `Apache-2.0`, `SemIf-OpenJev` `MIT` code + `Apache-2.0` stock weights, `Hermes Agent` `MIT`).
