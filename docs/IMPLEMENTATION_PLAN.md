# Ikshaka Implementation Plan & Dependency Matrix

**Status:** Planning-Only Baseline (`2026-12-06` — Zero Application Code Written)  
**Toolchain Floor:** `rustc >= 1.100` (verified local `1.100.1`), `rustup` channel `stable`, `cargo-deny 0.22.3` (MSRV `1.95.0`).  
**Testing Mandate:** Strict TDD with zero mocks, zero `#[ignore]` tests (`GEMINI.md`), and compile-time `tier-*` feature gates mapped to mandatory CI Tiers 1–4.

---

## 1. Verified Toolchain, Crate & CI/CD Dependency Matrix

All versions below were verified directly via `cargo info` and `gh release view` on `2026-12-06` (strictly excluding pre-release defaults such as `rustls 0.24.0-dev.3`, `redis 2.0.0-rc.5`, and placeholder `ratatui-canvas 0.0.0`):

### 1.1 Core, Concurrency, Crypto & Transport Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `tokio` | `1.54.1` | `MIT` | `1.85` | `full` in daemon/runtime crates; minimal features in library crates |
| `serde` / `serde_json` | `1.0.229` / `1.0.154` | `MIT OR Apache-2.0` | `1.56` / `1.71` | `derive` on canonical `EventEnvelope` & config types |
| `thiserror` / `anyhow` | `2.0.21` / `1.0.105` | `MIT OR Apache-2.0` | `1.77` / `1.68` | `thiserror` in library crates; `anyhow` in binaries/tests |
| `tracing` / `tracing-subscriber` | `0.1.44` / `0.3.23` | `MIT` | `1.65.0` | Structured JSON/env-filter logging without secrets |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `1.85` | `derive` for `ikshakad` & `ikshaka` CLI |
| `uuid` / `chrono` | `1.29.3` / `0.4.45` | `MIT OR Apache-2.0` | `1.89.0` / `1.62.0` | `uuid` `v7` for time-ordered `event_id` |
| `bytes` | `1.12.2` | `MIT` | `1.57` | Zero-copy frame buffers on event bus |
| `rustls` | **`0.23.48`** | `Apache-2.0 OR ISC OR MIT` | `1.71` | Explicit stable pin (avoid `0.24.0-dev.3` pre-release) |
| `sha2` / `zeroize` / `zstd` | `0.11.3` / `1.9.2` / `0.14.5` | `MIT OR Apache-2.0` / `BSD-3-Clause` | `1.88` / `1.85` / `1.64` | Content-addressed blobs, RAM key zeroing, artifact compression |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | `1.85` | QUIC mTLS remote attach (`try_with_platform_verifier`) |
| `axum` / `reqwest` | `0.8.9` / `0.13.5` | `MIT` / `MIT OR Apache-2.0` | `1.80` / `1.85.0` | Local health/status API & `/v1/systemone` / RSS HTTP client |
| `flate2` / `tar` | `1.1.11` / `0.4.46` | `MIT OR Apache-2.0` | `1.67.0` / `1.63` | Pure-Rust `rust_backend` (`miniz_oxide`) + deterministic flat-path `.tar.gz` diagnostic bundle export |
| `zip` | `9.9.0` | `MIT` | `1.89` | **Must set:** `default-features = false`, `features = ["deflate-flate2"]` for `.zip` diagnostic bundle export |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | `1.63` | Strict `https://` `@OpenUrl` validation & `<= 2,000`-byte pre-filled GitHub Issue URL builder |

### 1.2 Ingestion, Storage, Graph, Agents & Feeds Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `opentelemetry` / `-otlp` / `-proto` | `0.33.1` | `Apache-2.0` | `1.75.0` | Embedded OTLP gRPC (`:4317`) & HTTP (`:4318`) collector |
| `tonic` / `tonic-build` / `prost` | `0.14.9` / `0.14.9` / `0.14.6` | `MIT` / `Apache-2.0` | `1.88` / `1.85` | Velociraptor `api.proto` mTLS client & OTLP gRPC lockstep |
| `tokio-tungstenite` / `notify` | `0.30.0` / `9.0.0` | `MIT` / `CC0-1.0` | `1.85` / `1.91` | Zeek 9.0 `Cluster::listen_websocket()` & JSON log tailing |
| `redis` | **`1.8.3`** | `BSD-3-Clause` | `1.88` | Explicit stable pin for Suricata EVE Redis Streams (avoid `2.0.0-rc.5`) |
| `rusqlite` / `redb` | `0.43.0` / `5.0.1` | `MIT` / `MIT OR Apache-2.0` | `1.89.0` / `1.90` | Operational WAL + FTS5 ledger (`rusqlite`), durable outbox (`redb`) |
| `duckdb` / `arrow` / `lancedb` | `1.20001.0` / `60.2.0` / `0.42.1` | `MIT` / `Apache-2.0` | `1.88` / `1.95.0` | Parquet analytics lake & optional IoC vector search |
| `tantivy` / `sqlx` | `0.27.0` / `0.9.1` | `MIT` / `MIT OR Apache-2.0` | `1.88` / `1.94.0` | Optional high-throughput log search / async SQL adapters |
| `keyring` | `4.2.0` | `MIT OR Apache-2.0` | `1.88.0` | OS SecretService, macOS Keychain, Windows Credential Manager |
| `petgraph` | `0.8.3` | `MIT OR Apache-2.0` | `1.64` | Stage 1 sliding-window `EntityGraph` & Stage 3 layout |
| `systemone` / `typesafe-systemone` | `0.2.0` / `0.2.0` | `MIT` / `MIT OR Apache-2.0` | `1.88` / `1.85` | Stage 1 `/v1/systemone` client primitives (`Kev`, `SemIf-OpenJev` sidecar `noul`/`choice<=16`, `Jev`) |
| `agent-client-protocol` / `-schema` | `5.6.1` / `1.22.0` | `Apache-2.0` | `1.88.0` | Headless `hermes acp` stdio JSON-RPC supervisor |
| `rmcp` / `feed-rs` | `3.12.1` / `3.1.0` | `Apache-2.0` / `MIT` | `1.88` / `unknown` | MCP server host & Stage 1–2 Threat-Intel RSS/Atom/JSON hub |

### 1.3 Native UI, OpenUI, Multimodal & Linux Portal Crates

| Crate | Verified Pin | License | MSRV | Required Features / Notes |
|---|---|---|---|---|
| `openui-lang` | `0.1.1` | `MIT` | Ed. 2024 | Streaming parser, evaluator, runtime, `Effect` tree |
| `everruns-openui` / `openui` | `0.17.26` / `0.1.0` | `MIT` / `MIT OR Apache-2.0` | `1.94.0` / `1.85` | Prompt generation patterns (`openui 0.1.0` milestone-1 reference only) |
| `iced` | `0.14.0` | `MIT` | `1.88` | **Must enable:** `["canvas", "image", "svg", "markdown", "tokio"]` |
| `ratatui` / `crossterm` | `0.30.2` / `0.29.0` | `MIT` | `1.88.0` / `1.63.0` | Built-in `ratatui::widgets::canvas` (never `ratatui-canvas 0.0.0`) |
| `ratatui-image` | `12.0.0` | `MIT` | `1.86.0` | **Must set:** `default-features = false`, `features = ["image-defaults", "crossterm", "tokio"]` |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | `1.88.0` | Safe image decoding & thumbnailing |
| `gstreamer` / `-video` / `-app` | `0.25.4` / `0.25.4` / `0.25.2` | `MIT OR Apache-2.0` | `1.92` | Keyframe extraction (avoids `ffmpeg-next` WTFPL); needs `libgstreamer1.0-dev` |
| `ashpd` / `reis` | `0.14.3` / `0.7.1` | `MIT` | `1.89` / `1.71.1` | Linux XDG Desktop Portals & Wayland EIS input capture |

### 1.4 CI/CD Actions & Sidecar Runtime Pins

| Component | Verified Version / Pin | Scope & Notes |
|---|---|---|
| GitHub Actions | `actions/checkout@v7` (`v7.0.1`), `Swatinem/rust-cache@v2` (`v2.9.3`), `EmbarkStudios/cargo-deny-action@v2` (`v2.1.5`), `rhysd/actionlint@v1.7.12` | Cross-platform Linux/macOS/Windows gates |
| OBS Cargo Service | `openSUSE-Rust/obs-service-cargo v7.3.0` (`cargo_vendor` zst) | Offline RPM/DEB/Arch packaging (`vendor.tar.zst`) |
| Kev Sidecar | `jaredpalmer/kev` (`kev-1.0`, Apache-2.0) | Isolated `.venv-kev` (`Python >=3.12,<3.14`) `uv` environment (`torch>=2.6,<2.9`) on `127.0.0.1:8009` |
| SemIf-OpenJev Sidecar | `TheoLeeCJ/SemIf-OpenJev` (`master` @ `23cf1f39fc`, `MIT` code + `Apache-2.0` frozen stock weights) | Isolated `.venv-semif` (`Python 3.10–3.13`) `uv` environment (`torch==2.10.0`, `transformers==5.17.0`); Ikshaka HTTP/UDS adapter (`127.0.0.1:8010` / `0600` UDS, `SEMIF_API_KEY`) wrapping `semif_phase1` (`direct`/`serial`/`shared`, `llamacpp`/`mlx`/`exl3-bridge`); offline `calibrate.py` |
| Hermes Sidecar | `NousResearch/hermes-agent` (`v0.23.6`, MIT) | Isolated `.venv-hermes` (`Python 3.14`, `>=3.11,<3.15`) `uv` + OS/container sandbox |

---

## 2. Phased Implementation Roadmap (Phase 0 – Phase 7)

> **Current Status:** Planning-only milestones (`M1–M5`) are complete. **Phase 0–7 implementation has NOT started** and remains gated on user approval after the planning package is reviewed.

| Phase | Target Crates / Deliverables | Key Engineering Activities | Real-World Exit Gate |
|---|---|---|---|
| **Phase 0** | Workspace `Cargo.toml`, `deny.toml`, `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy` | Define `EventEnvelope` v1 & `DiagnosticExporter` port (`DiagnosticBundleRequest`/`DiagnosticManifest`/`DiagnosticSummary`), bounded multi-priority channels + `redb` outbox, SQLite WAL+FTS5, DuckDB/Arrow Parquet writer, `keyring` integration (zero GitHub tokens), `ApprovalGate` + `AtomicBool` `KillSwitch`, `DiagnosticScrubber` + `DiagnosticBundleBuilder` (`flate2`/`tar`/`zip`/`sha2`, dual-pass scrub, `<= 2 MiB`/`<= 512 KiB` caps) | **Tier 1:** Real SQLite/redb crash-recovery tests, real OS keyring roundtrip, `cargo-deny` zero license/advisory failures, `DIAG-01` core scrubber, cap-truncation, and Zip-Slip/symlink-rejection checks |
| **Phase 1** | `ikshaka-ingest` | Implement Velociraptor `tonic` mTLS (`api.proto`), Suricata EVE (`unix_stream`, file, `redis 1.8.3`), Zeek (JSON, Zeek 9.0 WS), and OTLP (`:4317`/`:4318`) adapters + PII scrubber | **Tier 1:** Real loopback `tonic` & OTLP streams, real unprivileged `suricata -r <pcap>` & `zeek -r <pcap>` captures |
| **Phase 2** | `ikshaka-graph`, `ikshaka-triage` | Build `petgraph` sliding-window `EntityGraph`, deterministic pre-filter, `/v1/systemone` client, isolated `.venv-kev` (`Python <3.14`) launcher + calibration harness, and Ikshaka's `SemIf-OpenJev` HTTP/UDS sidecar adapter (`.venv-semif` `Python 3.10–3.13`, `noul`/`choice<=16` guard returning `HTTP 422` on `score`/`box`, `<=4,000`-token fail-closed check, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`, `benchmarks/calibrate.py` harness) | **Tier 1:** Real attack PCAP subgraphs scored end-to-end against loopback `kev.serve` and `SemIf-OpenJev` sidecar adapter (`noul`/`choice<=16`, `422` capability/overflow, offline tokenizer) |
| **Phase 3** | `ikshaka-chatboard`, `ikshaka-investigate` | Implement `feed-rs` RSS/Atom hub + shared Stage 1–2 Dialogue, `agent-client-protocol` `hermes acp` sandbox supervisor, read-only `~/.hermes/skills/` mounts, `rmcp` host, domain-allowlisted browser proxy | **Tier 1 & Tier 2:** Real local HTTP RSS fixtures, sandboxed `hermes acp` permission-denial enforcement, container/mount write-block verification |
| **Phase 4** | `ikshaka-ui-core` | Define Ikshaka `LibrarySpec` + prompt generator, wire `openui-lang 0.1.1` streaming parser + `Effect` policy filter, `EntityGraph` layout solver, `image` + `gstreamer` media keyframe pipeline, `DiagnosticPreview` view-model + `<= 2,000`-byte pre-filled GitHub Issue URL builder (`url 2.5.9` matching `.github/ISSUE_TEMPLATE/bug_report.yml` IDs) + `@OpenUrl` policy gate | **Tier 1:** OpenUI 59/59 fixture parity + policy rejection of unauthorized `Mutation`/`@Run`, real PNG/MP4/PCAP decode tests, `<= 2,000`-byte URL cap & zero log/telemetry query-param checks |
| **Phase 5** | `ikshaka-gui`, `ikshaka-tui`, `ikshaka-daemon`, `ikshaka-cli` | Build `iced 0.14.0` GUI, `ratatui 0.30.2` + `ratatui-image 12.0.0` TUI, `quinn 0.11.12` QUIC mTLS attach, `ashpd`/`reis` Linux portals, all 14 UI states + `color.py` token tests, and `Diagnostics & Issue Report Modal` (default-OFF per-report opt-in verbose logs, mandatory preview, `ashpd` save / `0600` CLI `ikshaka diag export`, TUI SSH copyable-URL + path fallback) | **Tier 1 & Tier 3:** Headless `xvfb-run dbus-run-session` + `quinn` loopback mTLS, `DIAG-01` across `iced_test`, `ratatui` `TestBackend` + `portable-pty` SSH fallback, and loopback blackhole proving zero `api.github.com` calls; Tier 3 real Wayland compositor (`live_wayland_input_capture_portal_opens_eis`, portals, PipeWire) |
| **Phase 6** | End-to-End Integration & Packaging | Wire full 3-stage loop (`Ingestion -> Stage 1 <-> Chatboard <-> Stage 2 -> Stage 3`), instant `Ctrl+Shift+K` kill-switch drills, and OBS `.spec`/`debian/*`/`PKGBUILD` offline builds | **Tier 1, 2 & OBS:** Multi-stage live telemetry drill + OBS `cargo_vendor` offline RPM/DEB/Arch package builds |
| **Phase 7** | Hardware-in-the-Loop & Release Hardening | Execute Tier 4 physical camera/mic/display verification on self-hosted runner, final STRIDE penetration & `cargo-deny` audit, publish v1.0 release | **Tier 4:** Hardware-in-the-loop gate green (explicitly `BLOCKED / NOT EXECUTED` fail if hardware absent) |

---

## 3. Mandatory CI Tier Gate Mapping (`GEMINI.md`)

Every test suite runs real protocols, filesystems, and OS sessions — **zero mocks** and **zero `#[ignore]` attributes**:

| CI Tier | Cargo Feature Flag | Execution Environment | Phases Covered | Mandatory Gate Rule |
|---|---|---|---|---|
| **Tier 1: Standard CI** | *(default — no flag)* | GitHub `ubuntu` / `windows` / `macos` runners (`xvfb-run dbus-run-session` on Linux) | Phases 0–6 | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo deny check`, `actionlint` |
| **Tier 2: Privileged** | `tier-privileged` | Linux runner with `sudo`/root | Phases 1, 3, 6 | Real FUSE mount (`/dev/fuse`), `bubblewrap`/mount-namespace read-only enforcement, `v4l2loopback` |
| **Tier 3: Desktop-Session** | `tier-desktop-session` | Linux runner with live Wayland compositor + XDG Portals + PipeWire | Phases 5, 6 | `live_wayland_input_capture_portal_opens_eis`, screencast, clipboard, GUI focus/reflow verification |
| **Tier 4: Hardware-in-the-Loop** | `tier-hil` | Self-hosted runner with physical camera, microphone, display | Phase 7 | Physical media & display oversight; **fails as `BLOCKED / NOT EXECUTED`** if hardware absent |
