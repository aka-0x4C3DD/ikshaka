# AGENTS.md

Master instructions for every coding agent in this repository (`Codex`, `Claude Code` via `@AGENTS.md`, `Cursor`, `Grok`, aligned with [`GEMINI.md`](GEMINI.md)). Keep `CLAUDE.md` starting with `@AGENTS.md` on line 1, and keep must-follow rules well within the first **32 KiB** (`32,768` bytes) of this file.

**Precedence:** `current session owner instruction > product entry file (AGENTS.md / GEMINI.md) > user-level instructions > skill defaults`. Two sections: **Section 1** is how we build; **Section 2** is Ikshaka. When they conflict, Section 1 wins on mechanics and Section 2 wins on product; when a library or vendored skill default conflicts with this file, this file wins. **Route, don't summarize:** match your current moment in **§ 1.4 Task Router** and open every matching file *before* acting.

---

# 1. How We Build (Mechanics & Repository Rules)

## 1.1 Skill, Tool & MCP Audit

1. **Audit upfront:** At phase or task start, inspect available built-in tools, connected MCP servers (`context7`, `gemini-api-docs`, `rea`, `gtk-mcp`), and installed skills (`SKILL.md`).
2. **Use `context7` for crate APIs:** Run `resolve-library-id` + `query-docs` before writing code against `ratatui`, `crossterm`, `quinn`, `tonic`, `openui-lang`, `agent-client-protocol`, `rmcp`, or OS sandboxing crates.
3. **Never invent capabilities:** Validate tool schemas, inputs, and outputs; prefer existing tools over recreating them; do not invoke unrelated skills unnecessarily.

## 1.2 Dependencies, Zero Mocks & Real CI Tiers

- **Latest stable pins only:** Pin Cargo crates, `rustup` (`stable`, floor `rustc >= 1.100` / `1.100.1`), and GitHub Actions (`actions/checkout@v7.0.1`, etc.) to verified latest stable releases via `cargo info`, `cargo update`, or `gh release view` (never pre-releases or placeholders such as `rustls 0.24.0-dev.3`, `redis 2.0.0-rc.5`, `ratatui-canvas 0.0.0`, or WTFPL `ffmpeg-next`).
- **Zero mocks & zero `#[ignore]`:** Never create `struct Mock*` / `Fake*` / `Stub*`, `MOCK_BACKEND` toggles, unverified `shortcut:` stubs, or `#[ignore]` tests (`grep -rn "#\[ignore" crates/` must stay empty). Every test exercises real crypto, real loopback networking, real PTY + Ratatui/OpenUI terminal rendering, real OS sandboxes/namespaces, and real wire protocols.
- **3 SOC-Native Real CI Tiers (Tier 1–2 mandatory PR/merge gates; Tier 3 mandatory release-qualification gate; identical assertions across tiers; clear `PASS` / `FAIL` / `BLOCKED` / `NOT EXECUTED` reporting):**

| Tier | Cargo Feature | Runner Environment | Real Resources Exercised |
|---|---|---|---|
| **1 Standard Cross-Platform CI** | *(none — default)* | `ubuntu`, `macos`, `windows` (no X11/Wayland/GPU/display deps) | Real `ikshakad` startup & `ikshaka` CLI execution, loopback mTLS/QUIC/IPC, real `portable-pty` + `ratatui`/OpenUI TUI tests, PCAP replay, OS `keyring`, `/v1/system`, `/v1/systemone`, ACP wire, `DIAG-01` |
| **2 Privileged Linux Integration CI** | `tier-privileged` | Linux runner with `sudo`/capabilities | Real Linux OS sandboxing & namespaces (`bubblewrap`), hardened container isolation, real `veth` live capture/ingestion, FS/net/process isolation, privilege-escalation boundary checks |
| **3 Self-Hosted Live BYO Integration Lab** | `tier-live-byo` | Dedicated `[self-hosted, linux, soc-lab]` on schedule & release qualification | Real BYO Hermes Agent, real Velociraptor E2E, live external collector interoperability, E2E workflows, real ACP/MCP auth; fails release qualification as **`BLOCKED / NOT EXECUTED`** if absent without blocking ordinary Tier 1 PRs |

## 1.3 Working Rules, TDD, Journal & Git Workflow

- **Phase workflow (`/swarm` executes, `/teamwork` audits):** For every implementation phase (Phase 0–7), `/swarm` executes all implementation, testing, git/CI, and journal work, while `/teamwork` strictly checks and audits `/swarm`'s completed phase output before phase sign-off *(Owner rule, 2026-12-07)*.
- **`ponytail` (`full`) on every coding turn:** Smallest complete diff, no premature "for later" code, `shortcut: <limit>, <when to upgrade>` comments on temporary limits, and end coding replies with 1–2 lines noting anything skipped/not checked and any risk *(receipt: missed on `feat/phase-1-detect`, 2026-11-29)*.
- **Strict TDD & code-over-prose:** Write failing real unit/integration tests first, watch red, then implement. Where compliance depends on memory at a decisive moment, enforce it in CI/tests rather than prose alone.
- **Run Journal & Status:** Update [`docs/plan.md`](docs/plan.md) and append **Before / During / End** to [`docs/journal.md`](docs/journal.md) after every run.
- **Git & Remote CI:** Branch per milestone (never commit or push directly to `main`; PRs only on request). Commit when tests pass using Conventional Commits via heredoc (`git commit -F -`, never `-m "..."` with backticks). Push completed phases to `origin` and run `gh run watch --exit-status` to 100% green across Linux, macOS, and Windows.

## 1.4 Task Router

At the start of every new task, match every applicable row below and open its files **before** acting — even if read earlier in a long session:

| When you are… | The rule that applies | Open before acting |
|---|---|---|
| Starting or going through a phase | Audit built-in tools, MCP servers (`context7`, etc.), and skills upfront; for Phases 0–7, `/swarm` executes all implementation, testing, git/CI, and journal work while `/teamwork` strictly checks and audits `/swarm`'s completed phase output before phase sign-off | [`GEMINI.md`](GEMINI.md) · [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) · [`docs/plan.md`](docs/plan.md) |
| Writing, fixing, refactoring, or choosing deps | Read touched code first; smallest complete diff (`ponytail`); verify latest stable pins (`cargo info`/`cargo update`) and crate docs via `context7` | [`GEMINI.md`](GEMINI.md) · [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) · `ponytail` + `rust-pro` |
| Adding or changing behavior | Strict TDD with **real** tests (zero mocks, zero `#[ignore]`, identical assertions under `tier-*` features) | [`docs/testing/real-world-testing-strategy.md`](docs/testing/real-world-testing-strategy.md) · `test-driven-development` |
| Touching Stage 1 (`POST /v1/systemone` BYO System-1 models) | System-1 non-autoregressive models only via pure-Rust `POST /v1/systemone` (`Jev`, `Kev`, or external `/v1/systemone`-wrapped `SemIf-OpenJev`); enforce `<=4k`/`<=6k`/`<=48k` caps, `noul`/`choice<=16` guards, offline calibration, and zero bundled Python env/weights | [`docs/feasibility/grill-me-analysis.md`](docs/feasibility/grill-me-analysis.md) · [`docs/architecture/system-architecture.md`](docs/architecture/system-architecture.md) |
| Touching Stage 2 BYO Hermes, sandboxing, extensions, auth, crypto, IPC, or daemon | Verify STRIDE mitigations, 3-transport BYO Hermes (`Local` OS-sandboxed, `Container` hardened, `Remote` SSH/mTLS ACP gateway with zero remote-host sandbox claim), `Strict`/`Balanced`/`Flexible` profiles, risk-based `ApprovalGate`, isolated tool/MCP/skill quarantine→pin→rollback, `KillSwitch`, OS keyring | [`docs/security/threat-model.md`](docs/security/threat-model.md) · `threat-modeling-expert` + `cc-skill-security-review` + `auth-implementation-patterns` |
| Touching R3 diagnostics or GitHub bug issue URLs | Zero GitHub API calls or tokens; opt-in verbose logs default OFF; dual-pass scrub; `<=2 MiB`/`<=512 KiB` caps; `<=2,000`-byte `bug_report.yml` URL + TUI copyable fallback | [`docs/architecture/system-architecture.md`](docs/architecture/system-architecture.md) § 5.5 · [`design/README.md`](design/README.md) § 4.1 · [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml) |
| Building or styling CLI/TUI screens, OpenUI renderer, or themes | Brand chrome **Ikshaka**; preserve 2-binary split (`ikshakad` headless + `ikshaka` CLI/`ratatui` TUI with OpenUI→Parser→IR→Registry→Ratatui); zero Iced/GTK/Electron/HTML; check Jobs Map, 14 UI states, and `color.py` WCAG 2.2 AA contrast | [`design/README.md`](design/README.md) · `ui-design` + `ui-states` + `ui-a11y` |
| Writing contributor docs, README, PR/issue templates, or editing this file | Keep `CLAUDE.md` line 1 `@AGENTS.md`, `AGENTS.md` `< 32 KiB`, `../` links in `.github/*.md`, and zero broken relative links (keep unmerged cross-branch paths such as `LICENSE-*` as inline code) | [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`README.md`](README.md) · [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) |
| Starting a task or saving work in Git | Topic branch per milestone; Conventional Commits via `git commit -F -` (never direct to `main`) | [`CONTRIBUTING.md`](CONTRIBUTING.md) § 4 · `create-branch` + `commit` |
| Finishing a run or completing a phase | Update `docs/plan.md`, append **Before / During / End** to `docs/journal.md`, commit, push, `gh run watch --exit-status` green on all OS runners, and submit completed phase output to `/teamwork` for strict audit before phase sign-off | [`docs/plan.md`](docs/plan.md) · [`docs/journal.md`](docs/journal.md) · `commit` + `git-pushing` |
| Reviewing changes or a PR | Full plain-English quality & lean review with concrete failure cases and verified tool outputs | `ponytail-review` · [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md) |
| Editing CI/CD workflows or OBS packaging | Keep `rustc >= 1.100`, 3 split OBS packages (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka`), zero GUI build deps, `yamllint` + `actionlint`, `mmdc`, OBS lint, and Tier 1–3 reporting gates | [`.github/workflows/ci.yml`](.github/workflows/ci.yml) · [`.github/workflows/obs-sync.yml`](.github/workflows/obs-sync.yml) · [`packaging/obs/README.md`](packaging/obs/README.md) · `ci-cd-and-automation` |

---

# 2. This App — Ikshaka

## 2.1 What It Is

**Ikshaka** is a modular, lightweight, pure-Rust 3-stage security monitoring, fast triage, deep AI investigation, and human-governed response platform operating across `OnPremAirGapped` and `HybridEdgeCloud` topologies.

## 2.2 2-Binary Headless + CLI/TUI Architecture & 100% BYO Integrations

- **15-crate hexagonal Rust workspace (MSRV `1.100`, `13` library crates + `2` binaries):**
  - `ikshakad` (`ikshaka-daemon`): Dedicated headless daemon for ingestion, `petgraph` + `/v1/systemone` Stage 1, 3-transport BYO Stage 2 governance, `/v1/system` APIs, IPC/QUIC, lean storage (`SQLite` + `redb` + `zstd` Vault default; `DuckDB`/`LanceDB` optional features), and policy enforcement — **zero GUI, desktop graphics, Wayland, GTK, Iced, or Vulkan dependencies**.
  - `ikshaka` (`ikshaka-cli`): Single CLI + `ratatui 0.30.2` / `crossterm 0.29.0` SSH-compatible TUI binary with integrated OpenUI-to-TUI pipeline (`OpenUI definitions → Parser (openui-lang 0.1.1) → IR → Component Registry → Ratatui Renderer → Native TUI`); conventional CLI remains independent of OpenUI. **Zero Electron, zero webview, zero HTML/CSS, zero third GUI binary.**
  - Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`). Split OBS packages: `ikshaka-daemon`, `ikshaka-cli`, and `ikshaka` meta-package.
- **100% BYO AI & Wire-Isolated Sensors (Zero Bundled Python Envs or Model Weights):**
  - External tools (`Velociraptor` `AGPL-3.0`, `Suricata` `GPL-2.0`, `Zeek` `BSD-3-Clause`, `OTLP` `Apache-2.0`, plus declarative TOML/JSONL/Syslog/Webhook/OCSF-ECS & `0600` UDS/mTLS collectors) connect strictly over IPC/wire.
  - **Stage 1 (BYO System-1 Only):** Pure-Rust `POST /v1/systemone` client against operator-supplied `Jev AI`, Hugging Face/custom `Kev`, or external `/v1/systemone`-wrapped `SemIf-OpenJev` / custom System-1 endpoints.
  - **Stage 2 (BYO Hermes Agent across 3 Transports):** Plug-and-play `hermes acp` (`agent-client-protocol`) via (1) **Local** Ikshaka OS sandbox (`ikshaka-sandbox`), (2) hardened **Container** (non-root Docker/Podman, `--cap-drop=ALL`), or (3) authenticated **Remote** SSH/mTLS ACP gateway (no claim of remote-host OS sandboxing) + embedded `ikshaka-mcp` gateway. Hermes owns agent runtime; Ikshaka owns the security boundary without modifying/forking Hermes.

## 2.3 Security Profiles, Dynamic Extensions & Diagnostic Invariants

- **Security Profiles & Risk-Based Approvals (`ikshaka-policy`):** `Strict`, `Balanced`, and `Flexible` profiles govern read/write/containment/external-data actions without bypassing mandatory isolation, authentication, auditability, or the security gateway. Approvals bind to exact `(operation, arguments_digest, target, session_id)` with revocation and instant `Ctrl+Shift+K` (`F12` / `Ctrl+X Ctrl+K`) `AtomicBool` `KillSwitch`. Pluggable `ContainmentActuator` implementations enforce paired `dry_run_healthcheck`, `apply`, and `rollback_or_compensate`; Stage 2 `score_with_stage1` co-scoring and TTL IoC watchlist proposals cannot suppress/whitelist Stage 1 alerts without Stage 3 human sign-off.
- **Dynamic Tool/MCP/Skill Lifecycle (`ikshaka-extensions`):** Discovery → preview → off-sandbox `O_NOFOLLOW` quarantine → security inspection → dependency validation → permission review → human approval → isolated version-pinned install (outside Ikshaka core) → audit log → rollback.
- **Hybrid Redaction & R3 Diagnostics:** Hybrid egress scrubs secrets/PII and blocks raw blobs/images by default. In-app issue reporting uses strictly offline archive export (`<= 2 MiB` uncompressed / `<= 512 KiB` compressed, per-report opt-in verbose logs default OFF, dual-pass scrubbing, mandatory `DiagnosticPreview`) + `<= 2,000`-byte `bug_report.yml` URL (zero `api.github.com` calls, zero GitHub tokens).

## 2.4 Status

**Phase 0 `DONE @ 95e20c9`; Phase 1 `DONE @ 948b32f`; Phase 2 `DONE @ bd6f613`; Phase 3 (`feat/phase-3-investigate`: `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`, `ikshaka-investigate`) `IN_PROGRESS`:** `M1–M7` planning complete (`main @ a46121c`); Phase 0 foundation (`ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`), Phase 1 (`ikshaka-ingest`), and Phase 2 (`ikshaka-graph`, `ikshaka-triage`) verified and signed off; Phase 3 (`ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`, `ikshaka-investigate`) active ([`CLAUDE.md`](CLAUDE.md) loads this file via `@AGENTS.md`).
Phases `4–7` remain queued pending Phase 3 `/swarm` completion and `/teamwork` audit sign-off.
Full milestone status and chronological run history: [`docs/plan.md`](docs/plan.md) · [`docs/journal.md`](docs/journal.md).
