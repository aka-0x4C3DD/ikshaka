# Ikshaka Implementation Plan & Dependency Matrix

**Status:** Phase 3 Implementation Active (`feat/phase-3-investigate`, Phase 0 `DONE @ 95e20c9`, Phase 1 `DONE @ 948b32f`, Phase 2 `DONE @ bd6f613`, 2026-12-08)
**Toolchain Floor:** `rustc >= 1.100` (verified local `1.100.1`), `rustup` channel `stable`, `cargo-deny 0.22.3` (MSRV `1.95.0`).
**Architecture:** 2 headless-compatible Rust binaries (`ikshakad` headless daemon with zero GUI/rendering deps + `ikshaka` CLI/Ratatui TUI with modular OpenUI rendering), 100% BYO Stage 1 (`POST /v1/systemone`) and BYO 3-transport Stage 2 Hermes, and 3 SOC-native zero-mock CI tiers (`Tier 1`, `tier-privileged`, `tier-live-byo`).

---

## 1. Verified Toolchain, Crate & CI/CD Dependency Matrix

All versions below were verified directly via `cargo info` and `gh release view` on `2026-12-06` (`serde_json 1.0.157`, `toml 1.2.3`, Phase 1 `ikshaka-ingest` pins refreshed `2026-12-07`, Phase 2 `ikshaka-graph`/`ikshaka-triage` pins verified `2026-12-08`, and Phase 3 `ikshaka-sandbox`/`ikshaka-extensions`/`ikshaka-chatboard`/`ikshaka-investigate` pins verified `2026-12-08`; strictly excluding pre-release defaults such as `rustls 0.24.0-dev.3`, `redis 2.0.0-rc.5`, and placeholder `ratatui-canvas 0.0.0`, and excluding all desktop GUI libraries `iced`, `gtk`, `ashpd`, `reis`, plus duplicate/bloat crates `tantivy` and `sqlx`):

### 1.1 Core, Concurrency, Crypto, Sandbox & Transport Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `tokio` | `1.54.1` | `MIT` | `1.85` | `full` in daemon/runtime crates; minimal features in library crates |
| `serde` / `serde_json` / `toml` | `1.0.229` / `1.0.157` / `1.2.3` | `MIT OR Apache-2.0` | `1.56` / `1.71` / `1.85` | Canonical `EventEnvelope`, declarative `connectors/*.toml` & security profiles |
| `thiserror` / `anyhow` | `2.0.21` / `1.0.105` | `MIT OR Apache-2.0` | `1.77` / `1.68` | `thiserror` in library crates; `anyhow` in binaries/tests |
| `tracing` / `tracing-subscriber` | `0.1.44` / `0.3.23` | `MIT` | `1.65.0` | Structured JSON logging + bounded diagnostic ring buffer (no raw secrets) |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `1.85` | `derive` for `ikshakad` & `ikshaka` independent CLI subcommands |
| `uuid` / `chrono` | `1.29.3` / `0.4.45` | `MIT OR Apache-2.0` | `1.89.0` / `1.62.0` | `uuid` `v7` for time-ordered `event_id` |
| `bytes` | `1.12.2` | `MIT` | `1.57` | Zero-copy frame buffers on event bus |
| `rustls` / `tokio-rustls` | **`0.23.48`** / `0.26.6` | `Apache-2.0 OR ISC OR MIT` / `MIT OR Apache-2.0` | `1.71` | Explicit stable `ring` pins (`rustls-pki-types 1.16.0` `PemObject` replacing archived `rustls-pemfile 2.2.0` per `RUSTSEC-2025-0134`, `rcgen 0.14.12`; avoid `0.24.0-dev.3`) |
| `sha2` / `zeroize` / `zstd` | `0.11.3` / `1.9.2` / `0.14.5` | `MIT OR Apache-2.0` / `BSD-3-Clause` | `1.88` / `1.85` / `1.64` | Content-addressed blobs, extension pinning, RAM key zeroing, artifact compression |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | `1.85` | QUIC mTLS remote attach (`ikshaka` -> `ikshakad`) |
| `axum` / `reqwest` | `0.8.9` / `0.13.5` | `MIT` / `MIT OR Apache-2.0` | `1.80` / `1.85.0` | `/v1/system` local control/status API & `/v1/systemone` / RSS HTTP client |
| `flate2` / `tar` | `1.1.11` / `0.4.46` | `MIT OR Apache-2.0` | `1.67.0` / `1.63` | Pure-Rust `rust_backend` (`miniz_oxide`) + deterministic flat-path `.tar.gz` diagnostic export |
| `zip` | `9.9.0` | `MIT` | `1.89` | **Must set:** `default-features = false`, `features = ["deflate-flate2"]` for `.zip` diagnostic export |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | `1.63` | Strict `https://` `@OpenUrl` validation & `<= 2,000`-byte pre-filled GitHub Issue URL builder |

### 1.2 Ingestion, Lean Storage, Graph, Agents & Feeds Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `opentelemetry` / `-otlp` / `-proto` | `0.33.1` | `Apache-2.0` | `1.75.0` | Embedded OTLP gRPC (`:4317`) & HTTP (`:4318`) collector (`gen-tonic`, `trace`, `logs`, `metrics`, `with-serde`) |
| `tonic` / `tonic-prost` / `tonic-prost-build` / `prost` / `prost-types` | `0.14.9` / `0.14.9` / `0.14.9` / `0.14.6` / `0.14.6` | `MIT` / `Apache-2.0` | `1.88` / `1.85` | Velociraptor clean-room `velociraptor_api.proto` mTLS client & OTLP gRPC lockstep (`tls-ring`, `gzip`, `zstd`) |
| `tokio-tungstenite` / `notify` / `zeromq` / `hmac` | `0.30.0` / `9.0.0` / `0.7.0` / `0.13.0` | `MIT` / `CC0-1.0` / `MIT` / `MIT OR Apache-2.0` | `1.85` / `1.91` / `1.89` / `1.85` | Zeek 9.0 `Cluster::listen_websocket()` (`rustls-tls-webpki-roots`), ZeroMQ (`tcp`/`ipc`), JSON/TOML tailing, HMAC webhook verification |
| `redis` | **`1.8.3`** | `BSD-3-Clause` | `1.88` | Explicit stable pin for Suricata EVE Redis Streams (avoid `2.0.0-rc.5`) |
| `rusqlite` / `redb` | `0.43.0` / `5.0.1` | `MIT` / `MIT OR Apache-2.0` | `1.89.0` / `1.90` | Lean default core: operational WAL + FTS5 ledger (`rusqlite`), durable outbox (`redb`) |
| `duckdb` / `arrow` / `lancedb` | `1.20001.0` / `60.2.0` / `0.42.1` | `MIT` / `Apache-2.0` | `1.88` / `1.95.0` | **Strictly optional off-by-default Cargo features** (`analytics-duckdb`, `vector-lancedb`); default builds stream to BYO external sinks |
| `keyring` | `4.2.0` | `MIT OR Apache-2.0` | `1.88.0` | OS SecretService, macOS Keychain, Windows Credential Manager (zero GitHub tokens) |
| `petgraph` | `0.8.3` | `MIT OR Apache-2.0` | `1.64` | Stage 1 sliding-window `EntityGraph` & Stage 3 TUI layout |
| `systemone-core` + `reqwest` | `0.2.0` / `0.13.5` | `MIT` / `MIT OR Apache-2.0` | `1.88` / `1.85.0` | Stage 1 `POST /v1/systemone` pure-Rust `no_std` wire primitives (`systemone-core 0.2.0`) + `reqwest 0.13.5` (`default-features = false`, `rustls-no-provider` + `ring` + `webpki-roots`) to avoid `aws-lc-rs` and duplicate `reqwest 0.12` (BYO System-1 models only) |
| `agent-client-protocol` / `-schema` | `5.7.0` / `1.23.1` | `Apache-2.0` | `1.88.0` | Pluggable `AgentTransport` host (`hermes acp` Local / Container / Remote) |
| `rmcp` / `feed-rs` | `3.12.1` / `3.1.0` | `Apache-2.0` / `MIT` | `1.88` / `unknown` | Embedded `ikshaka-mcp` gateway, isolated extension host & Stage 1–2 Threat-Intel RSS hub |

### 1.3 Native CLI, Ratatui TUI, OpenUI & Pure-Rust Media Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `openui-lang` | `0.1.1` | `MIT` | Ed. 2024 | Streaming parser inside `ikshaka-openui` (`OpenUI -> Parser -> IR -> Registry`) |
| `ratatui` / `crossterm` | `0.30.2` / `0.29.0` | `MIT` | `1.88.0` / `1.63.0` | Built-in `ratatui::widgets::canvas` (never `ratatui-canvas 0.0.0`), SSH-ready TUI |
| `ratatui-image` | `12.0.0` | `MIT` | `1.86.0` | **Must set:** `default-features = false`, `features = ["image-defaults", "crossterm", "tokio"]` |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | `1.88.0` | Pure-Rust safe image decoding & thumbnailing |
| `gstreamer` / `-video` / `-app` *(optional)* | `0.25.4` / `0.25.4` / `0.25.2` | `MIT OR Apache-2.0` | `1.92` | **Strictly optional off-by-default Cargo feature (`video-gstreamer`)**; default video uses sandboxed external `ffmpeg`/`ffprobe` on `PATH` with graceful metadata fallback (never `ffmpeg-next` `WTFPL`) |
| `portable-pty` *(dev-dep)* | `0.9.0` | `MIT` | `1.70+` | Tier 1 real PTY CLI + Ratatui/OpenUI terminal E2E testing |

### 1.4 CI/CD Actions, OBS Split Packaging & External BYO Wire Contracts

| Component | Verified Version / Contract | Scope & Notes |
|---|---|---|
| GitHub Actions | `actions/checkout@v7` (`v7.0.1`), `Swatinem/rust-cache@v2` (`v2.9.3`), `EmbarkStudios/cargo-deny-action@v2` (`v2.1.5`), `rhysd/actionlint@v1.7.12` | Linux/macOS/Windows gates (`Tier 1`, `Tier 2`, `Tier 3`) |
| OBS Cargo Service | `openSUSE-Rust/obs-service-cargo v7.3.0` (`cargo_vendor` zst) | Offline split packaging: `ikshaka-daemon`, `ikshaka-cli`, and `ikshaka` meta-package (RPM, DEB, Arch) with zero GUI/GStreamer deps |
| BYO Stage 1 Endpoints | Any external `POST /v1/systemone` + `GET /v1/models` provider | Zero bundled Python venvs/weights; supports TypeSafe `Jev AI`, Hugging Face/custom `Kev` (`kev.serve`), or external `/v1/systemone`-wrapped `SemIf-OpenJev` (`noul`/`choice<=16`, `<=4k` cap, offline calibration) |
| BYO Stage 2 Agent Runtimes | `NousResearch/hermes-agent` (`v0.23.6` / `main`) or future ACP/MCP agents | Zero bundled `.venv-hermes` or code forks; connects plug-and-play over Local OS sandbox, hardened Container, or Remote SSH/mTLS ACP |

---

## 2. Phased Implementation Roadmap (Phase 0 – Phase 7)

> **Current Status:** Planning milestones (`M1–M7`) are complete (`main @ a46121c`), **Phase 0 is `DONE @ 95e20c9`** (`CI 47873466843`, `/teamwork` audit `PASS`), **Phase 1 is `DONE @ 948b32f`** (`CI 47950301941`, `/teamwork` audit `PASS`), and **Phase 2 is `DONE @ bd6f613`** (`CI 47992313065`, `/teamwork` audit `PASS`). **Phase 3 implementation (`ikshaka-sandbox` + `ikshaka-extensions` + `ikshaka-chatboard` + `ikshaka-investigate`) is active** on `feat/phase-3-investigate` (`/swarm` executes all implementation, testing, git/CI, and journal work; `/teamwork` strictly checks and audits `/swarm`'s completed phase output before phase sign-off); Phases 4–7 remain queued.

| Phase | Target Crates / Deliverables | Key Engineering Activities | Real-World Exit Gate |
|---|---|---|---|
| **Phase 0** | Workspace `Cargo.toml`, `deny.toml`, `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy` | Define `EventEnvelope` v1 & **15 port contracts** (including `ContainmentActuator`), bounded `P0`/`P1`/`P2` channels + `redb` outbox, lean SQLite WAL+FTS5 + `zstd` Vault + BYO external sink exporters (gate `analytics-duckdb`/`vector-lancedb` behind optional features), `keyring` (zero GitHub tokens), `Strict`/`Balanced`/`Flexible` security profiles, risk-based `ApprovalGate` + `AtomicBool` `KillSwitch`, `DiagnosticScrubber` + `DiagnosticBundleBuilder` (`<= 2 MiB`/`<= 512 KiB`) | **Tier 1:** Real SQLite/redb crash-recovery, OS keyring roundtrip, `cargo-deny` zero failures, `DIAG-01` core scrubber/truncation/Zip-Slip checks |
| **Phase 1** | `ikshaka-ingest` | Implement modular Velociraptor `tonic` mTLS (`api.proto`), Suricata EVE (`unix_stream`, file, `redis 1.8.3`), Zeek (JSON, WS, ZMQ), and OTLP (`:4317`/`:4318`) adapters + declarative TOML JSONL/TLS-Syslog/Webhook/OCSF-ECS mappers & `0600` UDS collector | **Tier 1:** Real loopback `tonic` & OTLP streams, real unprivileged `suricata -r` & `zeek -r`, declarative Falco/Wazuh/osquery TOML fixture replay |
| **Phase 2** | `ikshaka-graph`, `ikshaka-triage` | Build `petgraph` sliding-window `EntityGraph`, deterministic pre-filter, pure-Rust `POST /v1/systemone` BYO client (System-1 models only), batch co-scoring endpoint for Stage 2 (`score_with_stage1`), and asymmetric TTL IoC watchlist / human-gated suppression enforcement | **Tier 1:** Real attack PCAP subgraphs scored over loopback `/v1/systemone` wire contracts (`noul`/`choice<=16`, `422` capability/overflow, `HumanReviewBacklog`, PII redaction) |
| **Phase 3** | `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`, `ikshaka-investigate` | Implement 3-transport `AgentTransport` (Local OS sandbox, hardened Container, Remote SSH/mTLS ACP gateway), `ikshaka-extensions` (quarantine, inspect, lockfile/dep validate, pin, audit, rollback), `ikshaka-mcp` (`score_with_stage1` & `propose_ioc_watchlist`), `ContainmentActuator` adapters (`apply`, `rollback_or_compensate`, `dry_run_healthcheck`), `feed-rs` RSS Chatboard, SSRF proxy | **Tier 1 & Tier 2:** Real local HTTP RSS fixtures, loopback ACP/MCP `score_with_stage1` + asymmetric watchlist, `ContainmentActuator` + extension rollback tests; **Tier 2:** Linux `bubblewrap`/ns & hardened container isolation |
| **Phase 4** | `ikshaka-openui` | Build modular `OpenUI -> openui-lang 0.1.1 Parser -> IR -> Component Registry (13 components)` + `Effect` policy filter, `EntityGraph` layout solver, pure-Rust `MediaAnalyzer` (`image` + PCAP/ELF/PE + sandboxed external `ffmpeg`/`ffprobe` with graceful fallback, optional `video-gstreamer`), `DiagnosticPreview` + `<= 2,000`-byte GitHub Issue URL builder | **Tier 1:** OpenUI 59/59 + 12/12 fixture parity, `Effect` policy gate on `Mutation`/`@Run`/`@OpenUrl`, real PNG/MP4/PCAP/ELF decode & URL-cap tests |
| **Phase 5** | `ikshaka-tui`, `ikshaka-daemon` (`ikshakad`), `ikshaka-cli` (`ikshaka`) | Build headless `ikshakad` (`/v1/system` UDS/mTLS API, zero GUI/TUI deps) and unified `ikshaka` binary (independent CLI automation + `ratatui 0.30.2`/`crossterm`/`ratatui-image` TUI rendering `ikshaka-openui` IR, `quinn` QUIC mTLS attach, 14 UI states, `color.py` tokens, `DiagnosticPreview` SSH copyable-URL fallback) | **Tier 1:** Real `ikshakad` startup, `/v1/system` endpoint, `quinn` loopback mTLS, `ratatui` `TestBackend` + `portable-pty` CLI/TUI streaming/keyboard/OpenUI tests, `DIAG-01` zero-API-call verification |
| **Phase 6** | End-to-End Integration & Split OBS Packaging | Wire full 3-stage loop across 5 deployment profiles, `Ctrl+Shift+K` / `F12` kill-switch drills, live `veth` capture (**Tier 2**), and split OBS RPM/DEB/Arch builds (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka` meta-package) | **Tier 1, Tier 2 & OBS:** Multi-stage live drills, Linux `veth` + namespace enforcement, offline OBS `cargo_vendor` split package builds |
| **Phase 7** | Live BYO Lab Release Qualification & v1.0 Hardening | Execute **Tier 3 Self-Hosted Live BYO Integration Lab** (real BYO Hermes Agent across transports, real Velociraptor E2E, live collectors, real ACP/MCP governance), final STRIDE penetration & `cargo-deny` audit, publish v1.0 | **Tier 3 (`tier-live-byo`):** Release qualification (`PASS` required; reports `BLOCKED / NOT EXECUTED` and fails release gate if lab unavailable) |

---

## 3. Mandatory 3-Tier SOC CI Gate Mapping (`GEMINI.md`)

Every test suite runs real protocols, real PTY terminals, real databases, and real Linux namespaces — **zero mocks** and **zero `#[ignore]` attributes**, reporting **`PASS`**, **`FAIL`**, **`BLOCKED`**, or **`NOT EXECUTED`** distinctly per tier:

| CI Tier | Cargo Feature Flag | Execution Environment | Phases Covered | Mandatory Gate Rule |
|---|---|---|---|---|
| **Tier 1: Standard Cross-Platform CI** | *(none — default)* | GitHub `ubuntu` / `macos` / `windows` runners (**zero desktop/X11/Wayland/GPU/camera/display deps**) | Phases 0–6 | Runs on every PR & push (`cargo fmt --check`, `clippy -D warnings`, `cargo deny check`, `nextest --retries 0`, real `ikshakad`/`ikshaka` PTY+OpenUI/TUI, `/v1/system`, `/v1/systemone`, ACP wire, PCAP replay, `keyring`, `DIAG-01`) |
| **Tier 2: Privileged Linux Integration CI** | `--features tier-privileged` | Linux runner with `sudo`/capabilities | Phases 1, 3, 6 | Real Linux OS sandboxing & namespaces (`bubblewrap`), hardened Docker/Podman container isolation, live `veth` capture & ingestion, FS/net/process isolation & privilege-escalation checks |
| **Tier 3: Self-Hosted Live BYO Integration Lab** | `--features tier-live-byo` | Dedicated self-hosted Linux lab (`[self-hosted, linux, soc-lab]`) on schedule & release tags (`v*` / dispatch) | Phase 7 & Release Qualification | Real BYO Hermes Agent, real Velociraptor E2E, live external collector interoperability, full E2E workflows, real ACP/MCP auth; fails release gate as **`BLOCKED / NOT EXECUTED`** if lab unavailable without blocking ordinary Tier 1 PRs |
