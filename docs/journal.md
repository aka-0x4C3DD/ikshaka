# Ikshaka Run Journal

> Append-only chronological record of repository runs and milestone state (`GEMINI.md` Run Journal rule). Each entry records **Before**, **During**, and **End** with verified commands, tests, branches, and commit references.

---

## M1 — Repo Bootstrap, Feasibility ("Grill-Me") & 3-Stage Architecture Plan (`2026-12-06`)

- **Before:** `/home/_0x00syfer/localDisk/projects/ikshaka/` contained only `GEMINI.md` (`6776` bytes) with no `.git` directory and no GitHub repository at `aka-0x4C3DD/ikshaka`. Zero planning, design, or feasibility artifacts existed.
- **During:**
  - Created `.gitignore` covering Rust build outputs, Python virtualenvs, `.agents/`, `.osc/`, `packaging/obs/vendor/`, and temporary files.
  - Initialized Git on `main`, committed `GEMINI.md` and `.gitignore` as `512d437b1caad8cb7e656ccb1955f1dd3b0486d4` (`chore: initialize ikshaka repository with project rules and gitignore`), created public GitHub repository `https://github.com/aka-0x4C3DD/ikshaka`, and pushed `main`.
  - Validated and switched immediately to topic branch `docs/architecture-plan`.
  - Verified all 8 external components (`OpenUI`, `Jev AI`/`Kev`, `Hermes Agent`, `Velociraptor`, `Zeek`, `Suricata`, `OpenTelemetry`, `Open Build Service`) and Rust crate/GitHub Action versions via `cargo info` and `gh release view` (catching `rustls 0.24.0-dev.3` -> `0.23.48`, `redis 2.0.0-rc.5` -> `1.8.3`, `ratatui-canvas 0.0.0` -> `ratatui::widgets::canvas`, `iced` non-default features, `ratatui-image` `chafa-dyn`, `ffmpeg-next` WTFPL -> `gstreamer` MIT/Apache-2.0, and `cargo-deny 0.22.3`).
  - Authored `docs/feasibility/grill-me-analysis.md`, `docs/architecture/system-architecture.md`, `docs/IMPLEMENTATION_PLAN.md`, `docs/plan.md`, `design/README.md` (with `ui-design/scripts/color.py` contrast & OKLCH measurements across Dark/Light/High-Contrast/TUI tokens), and `docs/journal.md`.
  - Verified zero application source code (`Cargo.toml`, `crates/`, `src/`, `*.rs`) exists anywhere in the repository and re-ran `color.py` against all `design/README.md` token pairs.
- **End:** Planning-only Milestone M1 deliverables complete on branch `docs/architecture-plan` (branched from `main` `512d437`) and pushed to `origin` (`aka-0x4C3DD/ikshaka`). Zero runtime code written; M2 (`docs/security-and-testing`) is next.

---

## M1 Remediation Pass — Feasibility & Workspace Count Alignment (`2026-12-06`)

- **Before:** Branch `docs/architecture-plan` (`f2bef39`) held all initial M1 planning files, but Challenger audit identified two factual discrepancies (`TypeSafe-Danger-Zone-Long-Context: true` documented as `64k` instead of `262k`, and a workspace library crate count typo vs. the 12-lib + 2-bin 14-crate workspace table) plus `Hermes Agent` `v0.23.6` vs. `main` version drift.
- **During:**
  - Verified `https://docs.typesafe.ai/models.md` (`64k` per-request / `32k` per-question default for Jev 1.14 / 1.13; `TypeSafe-Danger-Zone-Long-Context: true` raises both limits to `262k` tokens) and `NousResearch/hermes-agent` (`v0.23.6`: `skills-guard-v16`, `48` `terminal_backends/` modules; `main` `2026-12-06`: `skills-guard-v17`, `49` `terminal_backends/` modules; `skills.guard_agent_created=False` and `skills_guard.py` write-API blind spot in both).
  - Updated `docs/feasibility/grill-me-analysis.md` (Jev long-context limits and Hermes `v0.23.6` vs. `main` notes) and `docs/architecture/system-architecture.md` (`12 library crates` and `2 binary targets` = `14` workspace crates total).
  - Re-ran stale-count `grep`, Challenger §5 verification checks, zero-code checks, and `git status` before committing.
- **End:** Remediation committed and pushed on `docs/architecture-plan` (`origin/docs/architecture-plan`), with zero application source code in the repository and all Challenger M1 findings resolved.

---

## M2 — Security Threat Model, Autonomy Boundaries & Real-World Testing Strategy (`2026-12-06`)

- **Before:** Topic branch `docs/architecture-plan` (`6ee8a8a9354eeca0425a119d60817301e8fb2030`) held all M1 planning deliverables with a clean working tree and zero application source code (`Cargo.toml`, `crates/`, `src/`, `*.rs`). Neither `docs/security/threat-model.md` nor `docs/testing/real-world-testing-strategy.md` existed yet.
- **During:**
  - Branched `docs/security-and-testing` from `docs/architecture-plan` (`6ee8a8a9354eeca0425a119d60817301e8fb2030`).
  - Authored `docs/security/threat-model.md` aligned 100% with M1's 14 workspace crates, 11 `ikshaka-core` ports, `EventEnvelope` v1, 13 OpenUI `LibrarySpec` components & `Effect`s, and exact port/protocol pins: covering assets `A1`–`A6`, trust boundaries `TB-1`–`TB-7`, a 6-domain STRIDE matrix, the 5-layer external Rust + OS perimeter closing Hermes's `skills.guard_agent_created=False` / `skills_guard.py` write-API / `HERMES_YOLO_MODE` gaps, the 4-tier blast-radius autonomy matrix with dual Velociraptor certs & instant `AtomicBool` `KillSwitch` (`Ctrl+Shift+K`), browser/SSRF/OpenUI/`AGPL-3.0`/`GPL-2.0` isolation (`cargo-deny 0.22.3`), attack trees, and all 3 M1 carried-forward advisories (Hybrid PII/secret scrubbing + raw-blob block, `<untrusted_telemetry>`/`<untrusted_rss>` framing + Rust ground-truth `ApprovalPrompt`, bounded Stage 2 concurrency + `HumanReviewBacklog` outage degradation).
  - Authored `docs/testing/real-world-testing-strategy.md` defining zero-mock, zero-`#[ignore]`, `cargo nextest --retries 0`, and `--features lancedb` invariants across all 5 pipeline stages, Linux/macOS/Windows asymmetries (Zeek Unix-binary vs cross-platform WS/JSON; Suricata `unix_stream`/PCAP/`eve.json`/WinDivert), all 4 `GEMINI.md` CI tiers (`Standard`, `tier-privileged`, `tier-desktop-session`, fail-closed `tier-hil` `BLOCKED / NOT EXECUTED`), and the 10-scenario real-world catalog (`ING-01`–`TIERS-3-4`).
  - Updated `docs/plan.md` (M1 & M2 statuses marked `DONE`, Implementation Phases 0–7 kept `DEFERRED / NOT STARTED`) and appended this M2 entry to `docs/journal.md`.
- **End:** Verified zero runtime code (`Cargo.toml`, `crates/`, `src/`, `*.rs`), verified all internal markdown links and M1 identifier consistency, committed cleanly on `docs/security-and-testing`, and pushed to `origin` (`aka-0x4C3DD/ikshaka`); M3 (`ci/readme-and-scaffolding`) is next.


---

## M2 Remediation Pass — Adversarial Bypass & Cross-Platform Tightening (`2026-12-06`)

- **Before:** Topic branch `docs/security-and-testing` (`082079af04048cfcdddd89c2470e3e6f666432dc`) held the initial M2 `docs/security/threat-model.md` and `docs/testing/real-world-testing-strategy.md`. Adversarial Challenger (`challenger_m2_1`) and Reviewer (`reviewer_m2_1`) audits identified specification bypasses in SSRF IPv4-mapped IPv6/CIDR/redirect/socket-pinning rules, Hermes `noexec`/`PYTHONPATH`/sibling-directory/symlink/registry-domain controls, Hybrid image/thumbnail egress & secret-scrubbing patterns, `ING-D1` control-channel isolation, `KillSwitch` in-flight hunt compensation, §6.2 full XML escaping, `STG3-01` PTY `Ctrl+Shift+K` collision handling, `ING-02`/`STG1-01` binary vs FastAPI router boundaries, Windows Tier 1 Suricata MSI requirement, and cross-platform Tier 4 HIL probes.
- **During:**
  - Updated `docs/security/threat-model.md`:
    - §5.1 (`TB-5`, `ST2-I1`): Mandated `Ipv6Addr::to_ipv4_mapped()` unwrapping (`::ffff:0:0/96`), expanded CIDR blocklist (`0.0.0.0/8`, `::/128`, `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`, `100.64.0.0/10`, `64:ff9b::/96`, `192.0.0.0/24`, multicast/reserved), redirect rejection or hop-by-hop re-validation (`301`/`302`/`307`/`308`), and direct `SocketAddr`-pinned dialing.
    - §3 (`TB-4`, `A3`, `ST2-T1`, Attack Tree 1): Documented that `noexec` stops ELF `execve()` only; locked `HERMES_HOME`, `PYTHONPATH`, `PYTHONUSERBASE`, `NODE_OPTIONS`, and `LD_PRELOAD` to the RO env; mounted parent `~/.hermes/` + sibling dirs (`memories/`, `cron/`, `plugins/`, `skills/`, `config.yaml`) and `uv` env `ro`; mandated `O_NOFOLLOW`/`openat2(RESOLVE_BENEATH)`/canonical-root reads on `/scratch` & quarantine; blocked package-registry domains (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io`, `github.com` release/raw downloads) at the sandbox egress proxy.
    - §6.1 (`HYB-I1`): Reconciled `docs/architecture/system-architecture.md` §5.4 and `Jev` `box` by blocking images/thumbnails from Hybrid egress by default unless on-prem OCR + scrubbing + visual redaction runs first AND a per-artifact `ApprovalTicket` authorizes transmission; expanded scrubber (`Basic `, URL `scheme://user:pass@host`, `glpat-`, `ghs_`, `AIza`, `pypi-`, `npm_`), added delimiter sub-tokenization (`=`, `&`, `?`, `/`, `:`, `;`, `,`, quotes) with `>=16`-char auth/query `H >= 3.8` + `>=20`-char `H >= 4.5`, required strict hex `^[0-9a-fA-F]{32,128}$` validation before `EntityKind::FileHash` exemption, and extended pseudonyms to 48–64-bit (`<12hex>`/`<16hex>`) with collision-free bijection checks.
    - §2.1 `ING-D1`, §4.3 `KillSwitch`, & §6.2: Separated `KillSwitch`/`ApprovalGate` onto dedicated un-sheddable internal control channels with per-sensor EPS caps + `redb` critical-queue quota; documented compensating `CancelHunt`/`StopFlow` + `[Undo]` state for in-flight Velociraptor RW RPCs; mandated full XML entity escaping (`&`, `<`, `>`).
  - Updated `docs/testing/real-world-testing-strategy.md`:
    - `STG3-01`: Added Kitty `CSI 107;6u` + legacy-PTY/SSH fallback (`F12` / `Ctrl+X Ctrl+K`) verification for `KillSwitch` in `portable-pty 0.9.0`.
    - `ING-02` & `STG1-01` / §1.1: Clarified Tier 1 loopback `tonic` mTLS + real `velociraptor v0.77.4` binary RBAC check, and upstream `kev.api`/`kev.serve` FastAPI router (`Kev-0.8B` CPU or FastAPI schema responder) in GPU-less Tier 1 vs GPU/MLX/Tier 4 calibration.
    - §2.1 Windows Suricata: Made Suricata Windows MSI provisioning mandatory in Tier 1 Windows CI (`suricata -r <pcap>` -> `eve.json`), keeping live WinDivert in privileged Windows testing.
    - §3 Tier 4 & `TIERS-3-4`: Added explicit cross-platform physical hardware probes (Linux V4L2/ALSA/PipeWire/DRM, macOS `AVFoundation`/CoreGraphics, Windows Media Foundation/DXGI) failing closed with `BLOCKED / NOT EXECUTED: physical hardware missing`.
  - Ran automated verification checks: zero runtime code (`Cargo.toml`, `crates/`, `src/`, `*.rs`), valid internal markdown links, balanced Mermaid fences, M1 crate/port/`EventEnvelope`/OpenUI parity, and Python adversarial bypass regression probe confirming every Challenger/Reviewer case is explicitly addressed.
- **End:** All M2 Challenger findings and Reviewer advisories remediated on `docs/security-and-testing` and pushed to `origin` (`aka-0x4C3DD/ikshaka`); zero runtime code exists in the repository.
