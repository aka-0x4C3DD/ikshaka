# Contributing to Ikshaka

Thank you for contributing to **Ikshaka**. Before opening a branch, issue, or pull request, please read this guide and [`GEMINI.md`](GEMINI.md).

> [!IMPORTANT]
> **Planning-Only Repository Status (`M1–M4+`) — Zero Application Runtime Code Yet.**
> Ikshaka is currently in its planning, architecture, threat-modeling, contributor-documentation, and CI/OBS scaffolding phase. `Cargo.toml`, `Cargo.lock`, `crates/`, `src/`, and `*.rs` files are **intentionally absent and enforced as forbidden by [`.github/workflows/ci.yml`](.github/workflows/ci.yml)** until Phase 0 implementation is explicitly authorized in [`docs/plan.md`](docs/plan.md).

---

## 1. Documentation & Onboarding Map

| Document | Purpose |
|---|---|
| [`README.md`](README.md) | Project overview, 3-stage architecture diagrams, deployment topologies, and quick start |
| [`GEMINI.md`](GEMINI.md) | Authoritative repository rules (latest stable deps, zero mocks, `ponytail full`, CI tiers, Git workflow) |
| [`AGENTS.md`](AGENTS.md) / [`CLAUDE.md`](CLAUDE.md) | Master cross-agent instructions (`CLAUDE.md` imports `@AGENTS.md` on line 1) |
| [`docs/plan.md`](docs/plan.md) | Live milestone (`M1–M4+`) and implementation phase (`0–7`) status tracker |
| [`docs/journal.md`](docs/journal.md) | Chronological **Before / During / End** run journal |
| [`docs/feasibility/grill-me-analysis.md`](docs/feasibility/grill-me-analysis.md) | Primary-source verification of external sensors, AI sidecars (`Kev`, `SemIf-OpenJev`, `Jev`, `Hermes`), and Rust crates |
| [`docs/architecture/system-architecture.md`](docs/architecture/system-architecture.md) | Hexagonal 14-crate DAG, 12 port contracts, `EventEnvelope` v1, Stage 1–3 pipeline, and R3 offline diagnostics |
| [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) | Verified crate/Action/sidecar version pins, Phase 0–7 roadmap, and Tier 1–4 exit gates |
| [`docs/security/threat-model.md`](docs/security/threat-model.md) | Assets `A1–A6`, trust boundaries `TB-1–TB-8`, STRIDE domains, 5-layer Hermes sandbox, and diagnostic scrubbing |
| [`docs/testing/real-world-testing-strategy.md`](docs/testing/real-world-testing-strategy.md) | Zero-mock test invariants, platform asymmetries, and real-world test catalog (`ING-01`–`DIAG-01`, `TIERS-3-4`) |
| [`design/README.md`](design/README.md) | Native Rust `iced`/`ratatui` Jobs Map, WCAG 2.2 AA `color.py` tokens, 14 UI states, and R3 diagnostics UI spec |
| [`packaging/obs/README.md`](packaging/obs/README.md) | Open Build Service (`obs-service-cargo`) offline RPM, DEB, and Arch `PKGBUILD` packaging guide |

---

## 2. Development Environments & Toolchains

### 2.1 Planning-Phase Tools (Active Today)

- **CI-verified tools:** `python` (`3.13+` with `PyYAML`), `yamllint`, `rhysd/actionlint` (`v1.7.12`), `libxml2-utils` (`xmllint`), `librsvg2-bin` (`rsvg-convert`), Node.js `24` + `@mermaid-js/mermaid-cli@12.2.0` (`mmdc`), and OBS linters (`dpkg-dev`, `rpm`, `rpmlint`, `zstd`).
- Note that `yamllint`, `actionlint`, and `mmdc` run unconditionally in GitHub Actions CI even if they are not installed on your local workstation; run what is available locally (Section 5) and verify the full remote CI run via `gh run watch --exit-status`.

### 2.2 Future Rust Workspace Toolchain (Phase 0+)

Once Phase 0 is authorized in [`docs/plan.md`](docs/plan.md):

- **Rust toolchain:** `rustc >= 1.100` (verified `1.100.1`), `rustup` channel `stable`, `rustfmt`, `clippy`, `cargo-nextest`, and `cargo-deny 0.22.3` (`MIT`/`Apache-2.0`/`BSD-*`/`ISC`/`MPL-2.0`/`CC0-1.0`/`Unicode-3.0`; `AGPL-*`, `GPL-*`, and `WTFPL` crates are strictly banned).
- **Always use latest stable pins:** Verify crate and GitHub Action versions with `cargo info`, `cargo update`, or `gh release view` before pinning (no dev/rc/placeholder versions such as `rustls 0.24.0-dev.3`, `redis 2.0.0-rc.5`, or `ratatui-canvas 0.0.0`).
- **Native system dependencies (Linux Tier 1):** `xvfb`, `dbus-x11`, `gnome-keyring`, `suricata` (`8.0.8`), `zeek` (`v9.0.2` / `v8.0.12`), `bubblewrap`, `redis-server`, `libgstreamer1.0-dev`, `libgstreamer-plugins-base1.0-dev`, `libssl-dev`, `protobuf-compiler`, `libwayland-dev`, `libxkbcommon-dev`, `cmake`. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml) for macOS (`brew`) and Windows (`Suricata-8.0.8-1-64bit.msi` + `choco`) equivalents.

### 2.3 Isolated Python `uv` Sidecar Environments

Stage 1 and Stage 2 AI sidecars are process-isolated in separate `uv` virtual environments and never share Python interpreters or compiled Rust linkage:

| Sidecar | Virtualenv | Python & Core Pins | Transport & Runtime Constraints |
|---|---|---|---|
| **Kev** (`jaredpalmer/kev`, `Apache-2.0`) | `.venv-kev` | `Python >=3.12,<3.14`, `torch>=2.6,<2.9` | Local FastAPI `127.0.0.1:8009` (`POST /v1/systemone`, `KEV_API_KEY`); supports `noul`/`choice`/`score` (`8k`/`65k`) |
| **SemIf-OpenJev** (`TheoLeeCJ/SemIf-OpenJev`, `MIT` code + `Apache-2.0` frozen stock weights) | `.venv-semif` | `Python 3.10–3.13`, `torch==2.10.0`, `transformers==5.17.0` | Ikshaka-owned HTTP/UDS adapter on `127.0.0.1:8010` or `0600` UDS (`SEMIF_API_KEY`) wrapping `semif_phase1`; accepts `noul` and `choice<=16` only (`HTTP 422` on `score`/`box`); **`<=4,000`-token default cap (fail-closed, zero truncation)**; offline `calibrate.py` temperature scaling; CPU GGUF `llamacpp`, Apple `mlx`, or CUDA `shared`/`exl3-bridge`; **air-gap requires `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`** |
| **Hermes Agent** (`NousResearch/hermes-agent`, `v0.23.6`, `MIT`) | `.venv-hermes` | `Python 3.14` (`>=3.11,<3.15`) | Headless `hermes acp` JSON-RPC over stdio inside an immutable RO mount / OS sandbox (`TB-4`) |

---

## 3. Coding, Testing & UI Standards

- **`ponytail` (`full`) discipline:** Write the smallest complete change that solves the task. Do not add speculative abstractions or premature "for later" code. Mark any intentional temporary limit with `shortcut: <limit>, <when to upgrade>`, and end coding replies with 1–2 lines noting anything skipped/not checked and any residual risk.
- **Strict TDD:** For behavioral changes, write a failing **real** test first, observe red, then implement the minimal fix to go green.
- **Zero-mock & zero-`#[ignore]` policy:** Mock structs (`struct Mock*`, `struct Fake*`, `struct Stub*`), `MOCK_BACKEND` toggles, and `#[ignore]` attributes (`grep -rn "#\[ignore" crates/` must stay empty) are **strictly forbidden** by [`GEMINI.md`](GEMINI.md) and checked by CI. Tests requiring elevated kernel privileges, a live desktop compositor, or physical hardware are gated at compile time via `tier-*` Cargo features and keep identical assertions to real production behavior:

| CI Tier | Cargo Feature | Environment | Real Resources Exercised |
|---|---|---|---|
| **Tier 1: Standard** | *(none — default)* | `ubuntu` (`xvfb-run dbus-run-session`), `macos`, `windows` | Loopback `tonic` mTLS & OTLP, sidecar endpoints, `suricata -r`/`zeek`, `redb`/`rusqlite`/`duckdb`, `iced_test`, `ratatui` PTY, `quinn`, `DIAG-01` |
| **Tier 2: Privileged** | `tier-privileged` | Linux runner with `sudo`/root | Real `/dev/fuse` mount, `veth` capture, `bubblewrap` RO mounts, `v4l2loopback` |
| **Tier 3: Desktop-Session** | `tier-desktop-session` | Linux Wayland (`sway`) + XDG Portals + PipeWire | `live_wayland_input_capture_portal_opens_eis` (`ashpd` + `reis`), `Screencast`, clipboard, GUI focus/reflow |
| **Tier 4: Hardware-in-the-Loop** | `tier-hil` | Self-hosted `[self-hosted, hil]` runner | Physical camera/mic/display; fails closed as **`BLOCKED / NOT EXECUTED`** if hardware is absent |

- **Native Rust UI & contrast verification:** All visible GUI (`iced`) and TUI (`ratatui`) views must follow [`design/README.md`](design/README.md) (zero Electron/webview/HTML), cover all 14 UI states, and pass WCAG 2.2 AA contrast checks via the `ui-design` skill's `color.py` helper (`>= 4.5:1` normal text, `>= 3.0:1` large text & interactive borders).

---

## 4. Git Workflow, Run Journal & CI Gates

1. **Protected `main` branch:** Never commit or push directly to `main`. Create a descriptive topic branch per milestone or task (e.g., `docs/<slug>`, `feat/<slug>`, `fix/<slug>`).
2. **Conventional Commits via heredoc:** Always commit using `git commit -F -` (never `-m "..."` where backticks trigger shell command substitution):

   ```bash
   git commit -F - <<'EOF'
   docs(m2): add contributor onboarding and issue templates
   EOF
   ```

3. **Status & Run Journal:** Update [`docs/plan.md`](docs/plan.md) and append a concise **Before / During / End** entry to [`docs/journal.md`](docs/journal.md) before completing a milestone or phase.
4. **Watch CI to 100% green:** Push your verified topic branch to `origin` and watch remote GitHub Actions until all jobs succeed across Linux, macOS, and Windows:

   ```bash
   gh run watch --exit-status
   ```

   Pull requests are opened only on request; use [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

---

## 5. Local Verification Commands

Run these checks from the repository root before committing (mirroring [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
# 1. Planning-only boundary guard (while Cargo.toml is absent)
test ! -f Cargo.toml && test ! -d crates && test ! -d src
! find . -maxdepth 5 -name '*.rs' -not -path './.git/*' | grep -q .

# 2. Markdown relative links across root, design/, docs/, packaging/, and .github/
python3 - <<'PY'
import pathlib, re
link_re = re.compile(r'!?\[[^\]]*\]\(([^)]+)\)')
md_files = (
    list(pathlib.Path(".").glob("*.md"))
    + list(pathlib.Path("design").rglob("*.md"))
    + list(pathlib.Path("docs").rglob("*.md"))
    + list(pathlib.Path("packaging").rglob("*.md"))
    + list(pathlib.Path(".github").rglob("*.md"))
)
broken = []
for md in md_files:
    stripped = re.sub(r'```.*?```', '', md.read_text(encoding="utf-8"), flags=re.DOTALL)
    for m in link_re.finditer(stripped):
        t = m.group(1).strip().split()[0]
        if t.startswith(("http://", "https://", "mailto:", "#")):
            continue
        tp = t.split("#")[0]
        if tp and not (md.parent / tp).resolve().exists():
            broken.append(f"{md}: {t}")
assert not broken, f"Broken links: {broken}"
print(f"Verified {len(md_files)} markdown files with 0 broken relative links.")
PY

# 3. SVG XML & PNG banner parity (requires libxml2-utils, librsvg2-bin)
xmllint --noout docs/assets/ikshaka-banner.svg packaging/obs/_service packaging/obs/_constraints
TMP_PNG="$(mktemp --suffix=.png)" && rsvg-convert -w 1280 -h 360 docs/assets/ikshaka-banner.svg -o "$TMP_PNG" && rm -f "$TMP_PNG"

# 4. YAML & GitHub Actions lint (installed in CI; run locally if available)
yamllint -d "{extends: relaxed, rules: {line-length: disable}}" .github/workflows/ .github/ISSUE_TEMPLATE/
actionlint -color

# 5. Mermaid diagram syntax & render check (installed in CI via @mermaid-js/mermaid-cli@12.2.0)
# Extracts ```mermaid blocks from README.md (>=3) and docs/**/*.md and renders via mmdc

# 6. OBS packaging lint (requires dpkg-dev, rpm, rpmlint on Linux; also runs in CI)
dpkg-parsechangelog -l packaging/obs/debian/changelog
bash -n packaging/obs/PKGBUILD
rpmspec --define "cargo_build :" --define "cargo_install :" --define "dist .fc41" --parse packaging/obs/ikshaka.spec > /dev/null
rpmlint packaging/obs/ikshaka.spec
```

*(UI contrast changes in `design/README.md` or future `ikshaka-ui-core` themes must also pass the `ui-design` skill's `color.py` contrast check.)*

---

## 6. AI Agent Contributors

Automated coding agents (Codex, Claude Code, Gemini, Cursor, Grok) **must** read [`AGENTS.md`](AGENTS.md) and [`GEMINI.md`](GEMINI.md) before planning or editing. Claude Code loads [`CLAUDE.md`](CLAUDE.md), whose first line is `@AGENTS.md`.

---

## 7. Issues, Offline Diagnostics & Security Disclosure

- **Issue & PR Templates:** Use [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml), [`.github/ISSUE_TEMPLATE/feature_request.yml`](.github/ISSUE_TEMPLATE/feature_request.yml), [`.github/ISSUE_TEMPLATE/documentation.yml`](.github/ISSUE_TEMPLATE/documentation.yml), and [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md). Blank public issues are disabled via [`.github/ISSUE_TEMPLATE/config.yml`](.github/ISSUE_TEMPLATE/config.yml).
- **R3 Offline Diagnostic Bundle + Pre-Filled Issue URL Policy:** Ikshaka **never** calls `api.github.com` and **never** stores or embeds GitHub tokens. Bug reporting exports a local archive (`<= 2 MiB` uncompressed / `<= 512 KiB` compressed, with per-report opt-in scrubbed verbose logs defaulting to **OFF**) and constructs a `<= 2,000`-byte pre-filled GitHub Issue URL after mandatory operator inspection in `DiagnosticPreview`.
- **Never post sensitive data in public issues or PRs:** Never paste live API keys (`KEV_API_KEY`, `SEMIF_API_KEY`, `TYPESAFE_API_KEY`, `ghp_`, `sk-`, `AKIA`), internal RFC1918 IPs/hostnames, raw telemetry/`ArtifactVault` blobs, or unscrubbed `verbose_logs.jsonl` into public GitHub issues.
- **Private Security Vulnerability Disclosure:** Do **not** open a public issue for exploitable security vulnerabilities, auth/sandbox bypasses, or credential exposures. Report security issues privately via [GitHub Security Advisories](https://github.com/aka-0x4C3DD/ikshaka/security/advisories/new).

---

## 8. License

Ikshaka is dual-licensed under **`MIT OR Apache-2.0`** (as declared in `packaging/obs/ikshaka.spec` and `packaging/obs/PKGBUILD`). Root `LICENSE-MIT` and `LICENSE-APACHE` license text files will be committed during Phase 0 workspace initialization.
