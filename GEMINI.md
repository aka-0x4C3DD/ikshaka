
## Agent Skill and Tool Usage

1. Inspect the available skills before implementing complex tasks.
2. Select the most relevant primary skill and supporting skills.
3. Invoke skills when their documented triggers match the task.
4. Discover available MCP tools before implementing functionality that could use them (use `context7` `resolve-library-id` + `query-docs` for `iced`, `slint`, `quinn`, `ashpd`, `reis`, and OS crates).
5. Prefer existing tools over recreating their capabilities.
6. Validate tool schemas, inputs and outputs.
7. Never invent tool names or assume unavailable capabilities.
8. Do not invoke unrelated skills or agents unnecessarily.
9. Follow existing project architecture and design guidelines.
10. Verify implementation with actual builds and tests.

## Always-On Coding Rules

- **Always use latest stable dependencies & toolchains:** Pin Cargo dependencies, `rustup` toolchains (`stable`), and GitHub Actions (`checkout@v7`, etc.) to their latest stable releases (verify via `cargo info` / `cargo update` / `gh release view` before choosing versions; no outdated pins). *(Owner rule, 2026-12-03.)*
- **Zero mocks & no unverified stubs:** Never write mock structs, fake trait backends, or `MOCK_BACKEND` toggles, and never ship unresolved `shortcut:` stubs or leave remote CI runners unverified. Every test exercises real crypto, real loopback networking, real filesystem sandboxes, and real OS/compositor APIs. **Zero `#[ignore]` tests anywhere** (`grep -rn "#\[ignore" crates/` must stay empty): a test that needs a privileged runner, a live desktop session, or hardware is gated at compile time by a `tier-*` Cargo feature and runs for real in its own mandatory CI tier (see *Real CI Tiers* below), never skipped and never silently `return Ok(())`. Watch remote CI (`gh run watch`) to 100% green across Linux, Windows, and macOS before finishing any push or phase. *(Owner rule, 2026-12-03.)*
- Apply **`ponytail` (`full`)** on every coding turn: smallest complete change, no premature "for later" code, `shortcut: <limit>, <when to upgrade>` comments on temporary limits, and end coding replies with 1–2 lines noting anything skipped/not checked and any risk. *(Receipt: missed on `feat/phase-1-detect`, 2026-11-29.)*
- Maintain a **Run Journal** in [docs/journal.md](docs/journal.md): after every run, append a concise entry recording **Before** (what existed), **During** (what was changed/verified), and **End** (final state, tests, and branch/commit). *(User rule, 2026-11-29.)*
- **Commit when tests pass & push completed phases:** Whenever all verification tests pass on a non-`main` topic branch, commit cleanly using Conventional Commits via heredoc (`git commit -F -`, never `-m "..."` with backticks) without waiting for a request; upon completion of a phase, push the verified topic branch to `origin` (never commit or push directly to `main`; PRs only on request). *(User rule, 2026-12-03.)*
- **Phase-start tool, MCP & skill audit:** Whenever starting or going through a phase, inspect every available built-in tool, connected MCP server (`context7`, `gemini-api-docs`, `rea`, `gtk-mcp`, etc.), and installed skill upfront, and actively use the matching ones throughout the phase instead of reinventing workflows or guessing APIs. *(Owner rule, 2026-12-04.)*


## Task Router

| When you are… | Rule that applies | Open before acting |
|---|---|---|
| Starting or going through a phase | Audit all available built-in tools, connected MCP servers, and installed skills first; open matching `SKILL.md` files and query MCP tools (`context7`, etc.) to execute efficiently | [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) + matching skills & MCP schemas |
| Writing, fixing, refactoring, or choosing deps | Read touched code first; write the shortest complete diff; delete bloat; use latest stable crates (`cargo info`/`cargo update`); verify crate APIs via `context7` | `ponytail` + `rust-pro` |
| Adding or changing behavior | Strict TDD with **real** tests (zero mocks): write failing unit/integration test first, watch red, then implement | `test-driven-development` |
| Touching crypto, auth, pairing, IPC, files, or daemon | Verify STRIDE mitigations, ACL enforcement, OS keyring, and path sandboxing | [docs/security/threat-model.md](docs/security/threat-model.md) + `threat-modeling-expert` + `cc-skill-security-review` + `auth-implementation-patterns` |
| Building or styling desktop/mobile/TUI screens or themes | Brand all visible UI/TUI chrome as **Ikshaka**; check the Jobs Map, use native tokens, measure contrast with `color.py`, cover all UI states | [design/README.md](design/README.md) + `ui-design` + `ui-states` + `ui-a11y` |
| Starting a task or saving work in Git | Branch per milestone, Conventional Commits via `git commit -F -` (never commit/push directly to `main`) | `create-branch` + `commit` |
| Finishing a run or completing a phase | Update [docs/plan.md](docs/plan.md) status, append **Before / During / End** to [docs/journal.md](docs/journal.md), commit verified work, push branch to `origin`, and `gh run watch --exit-status` to 100% green across all OS runners | [docs/journal.md](docs/journal.md) + `commit` + `git-pushing` |
| Reviewing changes or a PR | Full plain-English quality & lean review with concrete failure cases | `ponytail-review` |
| Editing CI/CD workflows or packaging | Publish user-facing OS packages/containers/CLI symlinks) wrapping internal crates/daemons; toolchain floor `1.100`, latest stable Action tags, zero warnings, and all gates (`fmt`, `clippy`, `test`, `cargo-deny`, `packaging-lint`) | `ci-cd-and-automation` |

## Real CI Tiers (every tier is a mandatory merge/release gate)

| Tier | Cargo feature | Runs | Real resources exercised |
|---|---|---|---|
| **1 Standard CI** | *(none — default)* | `ubuntu` / `windows` / `macos` GitHub runners, `xvfb-run dbus-run-session` on Linux | Loopback QUIC/TLS, WebDAV/SFTP servers, PTY, filesystem sandboxes, D-Bus session, IPC |
| **2 Privileged** | `tier-privileged` | Linux runner with `sudo`/root | Real FUSE mount (`/dev/fuse`) and `v4l2loopback` virtual-camera end-to-end |
| **3 Desktop-session** | `tier-desktop-session` | Linux runner with a real Wayland compositor + XDG portals + PipeWire | `live_wayland_input_capture_portal_opens_eis`, screen capture, audio, input, clipboard, display, camera permission flows |
| **4 Hardware-in-the-loop** | `tier-hil` | Self-hosted runner with physical camera/mic/display | Physical camera, microphone, display. When hardware is absent the job reports **BLOCKED / NOT EXECUTED** and fails the gate; it never reports a pass. |

Feature-gated tests must keep identical assertions to the real scenario; weakening a gated test to make a tier pass is forbidden.
