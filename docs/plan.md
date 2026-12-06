# Ikshaka Project Status Tracker

**Last Updated:** `2026-12-06`  
**Current Scope:** Strictly Planning, Feasibility, Repository Bootstrap, Contributor Docs & CI/CD Scaffolding (Zero Application Code).

---

## Planning & Scaffolding Milestones (M1 – M5)

| Milestone | Scope | Branch | Status | Notes |
|---|---|---|---|---|
| **M1** | Repo Bootstrap, Grill-Me Feasibility, 3-Stage Architecture, Implementation Plan, Native UI/UX Plan & Journal | `docs/architecture-plan` | DONE (`docs/architecture-plan` @ `6ee8a8a`) | Repo `aka-0x4C3DD/ikshaka` initialized (`main`), all M1 planning docs & `color.py` measurements verified |
| **M2** | STRIDE Threat Model, Autonomy/Approval Boundaries & Zero-Mock Real-World Testing Strategy | `docs/security-and-testing` | DONE (`docs/security-and-testing` @ `832ee40`) | Authoritative STRIDE threat model, 5-layer Hermes perimeter, 4-tier autonomy policy & zero-mock Tier 1–4 testing strategy |
| **M3** | Banner SVG/PNG Assets, Showcase `README.md` (Mermaid), Cross-Platform GitHub Actions CI & OBS Packaging | `ci/readme-and-scaffolding` | DONE (`ci/readme-and-scaffolding` @ `5461330`) | `docs/assets/ikshaka-banner.{svg,png}`, `README.md` (3 Mermaid diagrams), `.github/workflows/{ci,obs-sync}.yml`, `packaging/obs/*` (11 files), `:8009` port alignment; commits `58263dc`/`409744a`/`27f7195` (CI run `47621513911` green), remediation `0a40cf6` (CI run `47622646632` green), and Commit B `5461330` (`54613300602c027286a4a4c553d450395aa89a02`, CI run `47622801831` `completed/success`) |
| **M4** | Independent Rubric Evaluation, Whole-Project Audit, Remote CI Watch & Merge to `main` | `ci/readme-and-scaffolding` -> `main` | DONE (`main` @ `1496777`) | `--no-ff` merge commit `1496777` of `74714b0` into `main` (topic CI `47623681803`, `main` CI `47623865693`, OBS Packaging Sync `47623977347` all `completed/success`), passing Rubric Reviewer / Challenger / Whole-Project Forensic Auditor gate |
| **M5** | `SemIf-OpenJev` Stage 1 Planning, Human & Agent Contributor Docs, GitHub Templates, and Offline R3 Diagnostics Pipeline (`R1–R4`) | `docs/semif-contributors-diagnostics` -> `main` | DONE (`docs/semif-contributors-diagnostics` -> `main`) | **R1:** `TheoLeeCJ/SemIf-OpenJev` (`23cf1f39fc`, `MIT` code + `Apache-2.0` frozen stock weights) integrated across feasibility, architecture, implementation plan, threat model, testing strategy, `README.md`, `packaging/obs/README.md`, and banner (`1280x360`); Ikshaka HTTP/UDS adapter (`127.0.0.1:8010` / `0600` UDS, `SEMIF_API_KEY`, `.venv-semif` `Python 3.10–3.13`), `noul`/`choice<=16` (`HTTP 422` on `score`/`box`), `<=4,000`-token fail-closed cap, offline `calibrate.py`, air-gap `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`. **R2:** Gap assessment in `docs/journal.md`; authored `CONTRIBUTING.md`, `AGENTS.md` (`< 32 KiB`, aligned with `GEMINI.md`), `CLAUDE.md` (`@AGENTS.md` line 1), `.github/ISSUE_TEMPLATE/{config,bug_report,feature_request,documentation}.yml`, `.github/PULL_REQUEST_TEMPLATE.md`; updated `README.md` & `.github/workflows/ci.yml` (`yamllint` + 21 `required` files + `.github/**/*.md` link checks). **R3:** `DiagnosticExporter` port (12th port), `DiagnosticScrubber` + `DiagnosticBundleBuilder` (`<= 2 MiB` uncompressed / `<= 512 KiB` compressed), default-OFF per-report opt-in `verbose_logs.jsonl`, mandatory `DiagnosticPreview`, `<= 2,000`-byte pre-filled `bug_report.yml` URL + TUI SSH fallback, zero `api.github.com` / zero GitHub tokens, `TB-8` & Domain G STRIDE controls, `design/README.md` R3 workflow, `DIAG-01`. **R4:** Zero runtime code (`Cargo.toml`, `Cargo.lock`, `crates/`, `src/`, `*.rs` absent); commits `bc85f7c`, `5a31796`, `2ba182b`, `876af79` (topic CI `47631624037` `completed/success`), plus pre-merge status-string, tracker, and journal finalization queued for topic CI, `--no-ff` merge into `main`, and `main` CI verification |

---

## Implementation Phases (Phase 0 – Phase 7)

> **Note:** Implementation phases remain `DEFERRED / NOT STARTED` until the full M1–M5 planning package is reviewed and the user explicitly authorizes Phase 0 coding.

| Phase | Target Scope | Status |
|---|---|---|
| **Phase 0** | Workspace Skeleton, `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy` | `DEFERRED / NOT STARTED` |
| **Phase 1** | `ikshaka-ingest` (Velociraptor, Suricata, Zeek, OTLP) | `DEFERRED / NOT STARTED` |
| **Phase 2** | Stage 1 (`ikshaka-graph` + `ikshaka-triage` + Kev/SemIf-OpenJev/Jev sidecars) | `DEFERRED / NOT STARTED` |
| **Phase 3** | Stage 2 (`ikshaka-investigate` Hermes ACP + `ikshaka-chatboard` RSS) | `DEFERRED / NOT STARTED` |
| **Phase 4** | `ikshaka-ui-core` (OpenUI Lang + `LibrarySpec` + Multimodal Media) | `DEFERRED / NOT STARTED` |
| **Phase 5** | Native Rust GUI (`iced`) + TUI (`ratatui`) + QUIC Remote (`quinn`) | `DEFERRED / NOT STARTED` |
| **Phase 6** | End-to-End 3-Stage Live Flows & OBS Linux Packaging Builds | `DEFERRED / NOT STARTED` |
| **Phase 7** | Tier 4 Hardware-in-the-Loop Verification & v1.0 Hardening | `DEFERRED / NOT STARTED` |
