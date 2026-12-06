## Summary

<!-- Briefly describe what changed and why. -->

## Related Milestone / Issue

- Milestone / Phase: <!-- e.g., M7 or Phase N -->
- Issue / Discussion: <!-- e.g., Closes #123 -->

## Verification Checklist

- [ ] **Topic branch & commits:** Branched from and targeting `main` (never committed/pushed directly to `main`), using Conventional Commits via heredoc (`git commit -F -`).
- [ ] **Planning-only boundary (until Phase 0 is authorized):** Zero `Cargo.toml`, `Cargo.lock`, `crates/`, `src/`, or `*.rs` files added.
- [ ] **2-binary & BYO isolation:** `ikshakad` remains strictly headless (zero desktop GUI/Iced/GTK/Wayland/GStreamer deps), `ikshaka` keeps conventional CLI independent of OpenUI/`ratatui`, and zero Python venvs/weights are bundled.
- [ ] **Zero mocks & zero `#[ignore]` (Phase 0+):** Real protocols/PTY/sandboxes only across Tiers 1–3 (`tier-privileged`, `tier-live-byo`) per [`GEMINI.md`](../GEMINI.md), reporting `PASS` / `FAIL` / `BLOCKED` / `NOT EXECUTED` independently.
- [ ] **Docs, links, Mermaid & lint:** Relative markdown links pass (`.github/**/*.md` included), `README.md` retains `>= 3` valid Mermaid diagrams, and YAML/OBS/CI checks pass ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)).
- [ ] **Security & TUI checks (if applicable):** STRIDE/redaction invariants match [`docs/security/threat-model.md`](../docs/security/threat-model.md); CLI/TUI updates follow [`design/README.md`](../design/README.md) with WCAG 2.2 AA contrast verified via `color.py`.
- [ ] **Status & Run Journal:** [`docs/plan.md`](../docs/plan.md) and [`docs/journal.md`](../docs/journal.md) (**Before / During / End**) updated cleanly.
- [ ] **Remote CI green:** `gh run watch --exit-status` passed 100% across Linux, macOS, and Windows runners.
- [ ] **No sensitive data:** Zero live API keys, credentials, PII, internal hostnames/IPs, or unscrubbed logs included.

## Contributor & AI Agent Compliance

- Follows [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`AGENTS.md`](../AGENTS.md), [`CLAUDE.md`](../CLAUDE.md), and [`GEMINI.md`](../GEMINI.md).
