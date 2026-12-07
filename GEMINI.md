
## Agent Skill and Tool Usage

1. Inspect the available skills before implementing complex tasks.
2. Select the most relevant primary skill and supporting skills.
3. Invoke skills when their documented triggers match the task.
4. Discover available MCP tools before implementing functionality that could use them (use `context7` `resolve-library-id` + `query-docs` for `ratatui`, `crossterm`, `quinn`, `tonic`, `openui-lang`, `agent-client-protocol`, `rmcp`, and OS sandboxing crates).
5. Prefer existing tools over recreating their capabilities.
6. Validate tool schemas, inputs and outputs.
7. Never invent tool names or assume unavailable capabilities.
8. Do not invoke unrelated skills or agents unnecessarily.
9. Follow existing project architecture and design guidelines.
10. Verify implementation with actual builds and tests.

## Always-On Coding Rules

- **Always use latest stable dependencies & toolchains:** Pin Cargo dependencies, `rustup` toolchains (`stable`), and GitHub Actions (`checkout@v7`, etc.) to their latest stable releases (verify via `cargo info` / `cargo update` / `gh release view` before choosing versions; no outdated pins). *(Owner rule, 2026-12-03.)*
- **Zero mocks & no unverified stubs:** Never write mock structs, fake trait backends, or `MOCK_BACKEND` toggles, and never ship unresolved `shortcut:` stubs or leave remote CI runners unverified. Every test exercises real crypto, real loopback networking, real PTY + Ratatui/OpenUI terminal rendering, real OS sandboxes/namespaces, and real wire protocols. **Zero `#[ignore]` tests anywhere** (`grep -rn "#\[ignore" crates/` must stay empty): tests requiring elevated Linux kernel privileges or the dedicated live BYO integration lab are gated at compile time by a `tier-*` Cargo feature (`tier-privileged` or `tier-live-byo`) and report **`PASS`**, **`FAIL`**, **`BLOCKED`**, or **`NOT EXECUTED`** explicitly—never mocked and never silently skipped with `return Ok(())`. Watch remote CI (`gh run watch`) to 100% green before finishing any push or phase. *(Owner rule, 2026-12-03; aligned to 3 SOC-native tiers 2026-12-06.)*
- Apply **`ponytail` (`full`)** on every coding turn: smallest complete change, no premature "for later" code, `shortcut: <limit>, <when to upgrade>` comments on temporary limits, and end coding replies with 1–2 lines noting anything skipped/not checked and any risk. *(Receipt: missed on `feat/phase-1-detect`, 2026-11-29.)*
- Maintain a **Run Journal** in [docs/journal.md](docs/journal.md): after every run, append a concise entry recording **Before** (what existed), **During** (what was changed/verified), and **End** (final state, tests, and branch/commit). *(User rule, 2026-11-29.)*
- **Commit when tests pass & push completed phases:** Whenever all verification tests pass on a non-`main` topic branch, commit cleanly using Conventional Commits via heredoc (`git commit -F -`, never `-m "..."` with backticks) without waiting for a request; upon completion of a phase, push the verified topic branch to `origin` (never commit or push directly to `main`; PRs only on request). *(User rule, 2026-12-03.)*
- **Phase-start tool, MCP & skill audit:** Whenever starting or going through a phase, inspect every available built-in tool, connected MCP server (`context7`, `gemini-api-docs`, `rea`, `gtk-mcp`), and installed skill upfront, and actively use the matching ones throughout the phase instead of reinventing workflows or guessing APIs. *(Owner rule, 2026-12-04.)*
- **Phase workflow (`/swarm` executes, `/teamwork` audits):** For every implementation phase (Phase 0–7), `/swarm` executes all implementation, testing, git/CI, and journal work, while `/teamwork` strictly checks and audits `/swarm`'s completed phase output before phase sign-off. *(Owner rule, 2026-12-07.)*


## Task Router

| When you are… | Rule that applies | Open before acting |
|---|---|---|
| Starting or going through a phase | Audit all available built-in tools, connected MCP servers, and installed skills first; open matching `SKILL.md` files and query MCP tools (`context7`, etc.) to execute efficiently; for Phases 0–7, `/swarm` executes all implementation, testing, git/CI, and journal work while `/teamwork` strictly checks and audits `/swarm`'s completed phase output before phase sign-off | [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) + [docs/plan.md](docs/plan.md) + matching skills & MCP schemas |
| Writing, fixing, refactoring, or choosing deps | Read touched code first; write the shortest complete diff; delete bloat; use latest stable crates (`cargo info`/`cargo update`); verify crate APIs via `context7` | `ponytail` + `rust-pro` |
| Adding or changing behavior | Strict TDD with **real** tests (zero mocks): write failing unit/integration test first, watch red, then implement | `test-driven-development` |
| Touching crypto, auth, pairing, IPC, sandbox, files, or daemon | Verify STRIDE mitigations, 3-transport BYO Hermes boundaries, risk-based approvals (`Strict`/`Balanced`/`Flexible`), OS keyring, and path sandboxing | [docs/security/threat-model.md](docs/security/threat-model.md) + `threat-modeling-expert` + `cc-skill-security-review` + `auth-implementation-patterns` |
| Building or styling CLI/TUI screens, OpenUI renderers, or themes | Brand all visible CLI/TUI chrome as **Ikshaka**; preserve `ikshakad` headless isolation (zero desktop GUI/Iced/GTK/Wayland deps); check the Jobs Map, native TUI tokens, `color.py` WCAG 2.2 AA contrast, and all 14 UI states | [design/README.md](design/README.md) + `ui-design` + `ui-states` + `ui-a11y` |
| Starting a task or saving work in Git | Branch per milestone, Conventional Commits via `git commit -F -` (never commit/push directly to `main`) | `create-branch` + `commit` |
| Finishing a run or completing a phase | Update [docs/plan.md](docs/plan.md) status, append **Before / During / End** to [docs/journal.md](docs/journal.md), commit verified work, push branch to `origin`, `gh run watch --exit-status` to 100% green across all OS runners, and pass strict `/teamwork` audit on `/swarm`'s completed phase output before phase sign-off | [docs/journal.md](docs/journal.md) + `commit` + `git-pushing` |
| Reviewing changes or a PR | Full plain-English quality & lean review with concrete failure cases | `ponytail-review` |
| Editing CI/CD workflows or packaging | Maintain the 2-binary split (`ikshakad` headless daemon + `ikshaka` CLI/TUI) and 3 OBS packages (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka`); toolchain floor `1.100`, latest stable Action tags, zero warnings, and all applicable Tier 1–3 gates (`fmt`, `clippy`, `test`, `cargo-deny`, `packaging-lint`) | `ci-cd-and-automation` |

## Real CI Tiers (3 SOC-Native Zero-Mock Integration Tiers)

| Tier | Cargo feature | Runs | Real resources exercised & reporting contract |
|---|---|---|---|
| **1 Standard Cross-Platform CI** | *(none — default)* | Every PR & commit on `ubuntu` / `macos` / `windows` runners (no X11/Wayland/GPU/camera/display deps) | Real `ikshakad` startup & `ikshaka` CLI execution, loopback mTLS/QUIC/IPC, real `portable-pty` + `ratatui`/OpenUI TUI interaction/rendering/streaming/keyboard tests, PCAP replay, OS `keyring`, `/v1/system`, `/v1/systemone`, ACP wire protocol, `DIAG-01` |
| **2 Privileged Linux Integration CI** | `tier-privileged` | Linux runners with required privileges (`sudo`/capabilities) | Real Linux OS sandboxing & namespace enforcement (`bubblewrap`/mount+net+pid+user ns), hardened container isolation, real `veth` interfaces + live capture/ingestion, FS/net/process isolation, privilege-escalation boundary checks, daemon-collector-tool integration |
| **3 Self-Hosted Live BYO Integration Lab** | `tier-live-byo` | Dedicated self-hosted Linux lab (`[self-hosted, linux, soc-lab]`) on schedule & release qualification (`v*` tags / explicit dispatch) | Real BYO Hermes Agent, real Velociraptor E2E, live external collector interoperability, E2E telemetry → investigation → response flows, real ACP/MCP authorization enforcement. Reports **`PASS`**, **`FAIL`**, **`BLOCKED`**, or **`NOT EXECUTED`** explicitly (fails release qualification if lab unavailable; never mocks or fakes a pass, and never blocks ordinary Tier 1 PRs). |

Feature-gated tests must keep identical assertions to the real scenario; weakening a gated test to make a tier pass is forbidden.
