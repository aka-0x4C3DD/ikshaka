# Ikshaka Project Status Tracker

**Last Updated:** `2026-12-06`
**Current Scope:** Strictly Planning, Feasibility, Repository Bootstrap, Contributor Docs & CI/CD Scaffolding (Zero Application Code).

---

## Planning & Scaffolding Milestones (M1 – M6)

| Milestone | Scope | Branch | Status | Notes |
|---|---|---|---|---|
| **M1** | Repo Bootstrap, Grill-Me Feasibility, 3-Stage Architecture, Implementation Plan, Native UI/UX Plan & Journal | `docs/architecture-plan` | DONE (`docs/architecture-plan` @ `6ee8a8a`) | Repo `aka-0x4C3DD/ikshaka` initialized (`main`), all M1 planning docs & `color.py` measurements verified |
| **M2** | STRIDE Threat Model, Autonomy/Approval Boundaries & Zero-Mock Real-World Testing Strategy | `docs/security-and-testing` | DONE (`docs/security-and-testing` @ `832ee40`) | Authoritative STRIDE threat model, Hermes perimeter, autonomy policy & zero-mock testing strategy |
| **M3** | Banner SVG/PNG Assets, Showcase `README.md` (Mermaid), Cross-Platform GitHub Actions CI & OBS Packaging | `ci/readme-and-scaffolding` | DONE (`ci/readme-and-scaffolding` @ `5461330`) | `docs/assets/ikshaka-banner.{svg,png}`, `README.md` (3 Mermaid diagrams), `.github/workflows/{ci,obs-sync}.yml`, `packaging/obs/*` |
| **M4** | Independent Rubric Evaluation, Whole-Project Audit, Remote CI Watch & Merge to `main` | `ci/readme-and-scaffolding` -> `main` | DONE (`main` @ `1496777`) | `--no-ff` merge commit `1496777` of `74714b0` into `main` (topic CI `47623681803`, `main` CI `47623865693`, OBS Packaging Sync `47623977347` all `completed/success`) |
| **M5** | `SemIf-OpenJev` Stage 1 Planning, Human & Agent Contributor Docs, GitHub Templates, and Offline R3 Diagnostics Pipeline | `docs/semif-contributors-diagnostics` -> `main` | DONE (`main` @ `1874937`) | `--no-ff` merge commit `1874937` of `0fcf9d6` into `main` (topic CI `47632676919`, `main` CI `47632845920`, OBS Packaging Sync `47632938779` all `completed/success`) |
| **M6** | Pure-Rust 2-Binary Headless + TUI/OpenUI Architecture, 100% BYO Stage 1 (`/v1/systemone`) & 3-Transport Stage 2 Hermes (`Strict`/`Balanced`/`Flexible` + `ikshaka-extensions`), Lean Storage & Pure-Rust Media, Split OBS Packaging (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka`), and 3 SOC-Native Zero-Mock CI Tiers | `docs/m6-byo-headless-architecture` | DONE (`docs/m6-byo-headless-architecture`) | Consolidated 2-binary (`ikshakad` headless + `ikshaka` CLI/`ratatui`+OpenUI) 15-crate architecture; removed all Iced/GTK/Wayland/X11/Vulkan/GStreamer-default/camera/display/HIL bloat and bundled Python venvs; split OBS packages across RPM/DEB/Arch; aligned `GEMINI.md`, `AGENTS.md`, `CONTRIBUTING.md`, `.github/workflows/ci.yml`, `README.md`, banner, and planning docs to 3 SOC-native CI tiers (`Tier 1`, `tier-privileged`, `tier-live-byo`) with zero application runtime code |

---

## Implementation Phases (Phase 0 – Phase 7)

> **Note:** Implementation phases remain `DEFERRED / NOT STARTED` until the full M1–M6 planning package is reviewed and the user explicitly authorizes Phase 0 coding.

| Phase | Target Scope | Status |
|---|---|---|
| **Phase 0** | Workspace Skeleton (`Cargo.toml`, `deny.toml`), `ikshaka-core` (14 ports), `ikshaka-bus`, `ikshaka-storage` (lean core + BYO sinks + optional features), `ikshaka-policy` (`Strict`/`Balanced`/`Flexible`, `KillSwitch`, R3 scrubber) | `DEFERRED / NOT STARTED` |
| **Phase 1** | `ikshaka-ingest` (Velociraptor, Suricata, Zeek, OTLP + declarative TOML JSONL/Syslog/Webhook/OCSF-ECS & `0600` UDS) | `DEFERRED / NOT STARTED` |
| **Phase 2** | Stage 1 (`ikshaka-graph` + `ikshaka-triage` pure-Rust BYO `POST /v1/systemone` System-1 client) | `DEFERRED / NOT STARTED` |
| **Phase 3** | Stage 2 (`ikshaka-sandbox`, `ikshaka-extensions` quarantine→pin→rollback, `ikshaka-investigate` 3-transport BYO Hermes + `ikshaka-mcp`, `ikshaka-chatboard` RSS) | `DEFERRED / NOT STARTED` |
| **Phase 4** | `ikshaka-openui` (modular `OpenUI -> Parser -> IR -> Component Registry` + `Effect` policy filter + pure-Rust `MediaAnalyzer` & `DiagnosticPreview`) | `DEFERRED / NOT STARTED` |
| **Phase 5** | `ikshaka-tui` (`ratatui` + `crossterm` + `ratatui-image`), headless `ikshakad` (`/v1/system` + UDS/QUIC), and independent `ikshaka` CLI/TUI binary | `DEFERRED / NOT STARTED` |
| **Phase 6** | End-to-End 3-Stage Live Flows, Tier 2 Linux Namespaces/Containers/`veth` & Split OBS Packages (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka`) | `DEFERRED / NOT STARTED` |
| **Phase 7** | Tier 3 Self-Hosted Live BYO Integration Lab Release Qualification (`tier-live-byo`) & v1.0 Hardening | `DEFERRED / NOT STARTED` |
