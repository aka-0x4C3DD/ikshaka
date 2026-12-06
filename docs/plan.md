# Ikshaka Project Status Tracker

**Last Updated:** `2026-12-06`  
**Current Scope:** Strictly Planning, Feasibility, Repository Bootstrap & CI/CD Scaffolding (Zero Application Code).

---

## Planning & Scaffolding Milestones (M1 – M4)

| Milestone | Scope | Branch | Status | Notes |
|---|---|---|---|---|
| **M1** | Repo Bootstrap, Grill-Me Feasibility, 3-Stage Architecture, Implementation Plan, Native UI/UX Plan & Journal | `docs/architecture-plan` | DONE (`docs/architecture-plan` @ `6ee8a8a`) | Repo `aka-0x4C3DD/ikshaka` initialized (`main`), all M1 planning docs & `color.py` measurements verified |
| **M2** | STRIDE Threat Model, Autonomy/Approval Boundaries & Zero-Mock Real-World Testing Strategy | `docs/security-and-testing` | DONE (`docs/security-and-testing` @ `832ee40`) | Authoritative STRIDE threat model, 5-layer Hermes perimeter, 4-tier autonomy policy & zero-mock Tier 1–4 testing strategy |
| **M3** | Banner SVG/PNG Assets, Showcase `README.md` (Mermaid), Cross-Platform GitHub Actions CI & OBS Packaging | `ci/readme-and-scaffolding` | DONE (`ci/readme-and-scaffolding` @ `5461330`) | `docs/assets/ikshaka-banner.{svg,png}`, `README.md` (3 Mermaid diagrams), `.github/workflows/{ci,obs-sync}.yml`, `packaging/obs/*` (11 files), `:8009` port alignment; commits `58263dc`/`409744a`/`27f7195` (CI run `47621513911` green), remediation `0a40cf6` (CI run `47622646632` green), and Commit B `5461330` (`54613300602c027286a4a4c553d450395aa89a02`, CI run `47622801831` `completed/success`) |
| **M4** | Independent Rubric Evaluation, Whole-Project Audit, Remote CI Watch & Merge to `main` | `ci/readme-and-scaffolding` -> `main` | `IN_PROGRESS` | Pre-merge finalization, `--no-ff` merge to `main`, live `main` CI watch, and independent Rubric Reviewer / Challenger / Whole-Project Forensic Auditor gate (Implementation Phases `Phase 0`–`Phase 7` remain `PLANNED` / `DEFERRED / NOT STARTED` awaiting user go-ahead) |

---

## Implementation Phases (Phase 0 – Phase 7)

> **Note:** Implementation phases remain `DEFERRED / NOT STARTED` until the full M1–M4 planning package is reviewed and the user explicitly authorizes Phase 0 coding.

| Phase | Target Scope | Status |
|---|---|---|
| **Phase 0** | Workspace Skeleton, `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy` | `DEFERRED / NOT STARTED` |
| **Phase 1** | `ikshaka-ingest` (Velociraptor, Suricata, Zeek, OTLP) | `DEFERRED / NOT STARTED` |
| **Phase 2** | Stage 1 (`ikshaka-graph` + `ikshaka-triage` + Kev/Jev sidecar) | `DEFERRED / NOT STARTED` |
| **Phase 3** | Stage 2 (`ikshaka-investigate` Hermes ACP + `ikshaka-chatboard` RSS) | `DEFERRED / NOT STARTED` |
| **Phase 4** | `ikshaka-ui-core` (OpenUI Lang + `LibrarySpec` + Multimodal Media) | `DEFERRED / NOT STARTED` |
| **Phase 5** | Native Rust GUI (`iced`) + TUI (`ratatui`) + QUIC Remote (`quinn`) | `DEFERRED / NOT STARTED` |
| **Phase 6** | End-to-End 3-Stage Live Flows & OBS Linux Packaging Builds | `DEFERRED / NOT STARTED` |
| **Phase 7** | Tier 4 Hardware-in-the-Loop Verification & v1.0 Hardening | `DEFERRED / NOT STARTED` |
