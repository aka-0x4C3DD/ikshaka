# Ikshaka Native CLI & Ratatui + OpenUI Terminal Design System

**Product Name:** **Ikshaka** (all visible CLI output, Ratatui TUI chrome, and terminal window titles carry **Ikshaka**)
**Target Stack:** Single `ikshaka` binary combining independent conventional CLI commands with an interactive **`ratatui 0.30.2`** + **`crossterm 0.29.0`** + **`ratatui-image 12.0.0`** Terminal UI rendering **`openui-lang 0.1.1`** natively via:
`OpenUI definitions -> Parser (openui-lang) -> Intermediate Representation (IR) -> Component Registry -> Ratatui Renderer -> Native TUI`.
**Strict Boundary:** **Zero Iced, zero GTK, zero Electron, zero webview, zero HTML/CSS, zero desktop graphics dependencies**, and zero OpenUI requirement inside conventional CLI subcommands/automation.
**Methodology Alignment:** Follows the workspace `ui-design` methodology (Jobs Map, single-source state summaries, `color.py`-verified tokens, non-color state redundancy), `ui-states` lifecycle coverage, and WCAG 2.2 AA (`ui-a11y`).

---

## 1. Standing Design Rules & Owner Taste Decisions

1. **Calm & Reassuring Monitoring Baseline:** When no threats or blocked approvals exist, Ikshaka presents calm neutral surfaces and steady green (`#2EA043` dark / `#1A7F37` light) status indicators. Counts of `0` never wear warning or critical alarm colors.
2. **Weight Does Not Mark State:** Alert rows, failed sensor badges, and critical counts use the exact same font weight (`Modifier::BOLD` only on section titles/headers, never to distinguish error rows from healthy rows). State is communicated by color + shape/glyph + text label.
3. **Visual Hierarchy & Terminal Geometry Contract:** Interactive action controls render with clear `[Key] Label` / `BorderType::Rounded` (`8px` conceptual button affordance); cards/panels use `BorderType::Rounded` (`12px` container framing); read-only status badges render as compact inline chips (`[✓ OK]`, `[▲ WARN]`, `[◆ HIGH]`, `[■ CRIT]`, `[○ PAUSED]`) so interactive actions and metadata badges never collide visually.
4. **Accent Acts, State Reports:** Interactive accent blue (`~258°` OKLCH) is strictly reserved for primary actions, active focus borders, and selection highlights—never for healthy/warning/critical status. Status colors (`green`, `amber`, `orange`, `red`) never serve as generic primary controls.
5. **Single-Source State Summaries:** The sticky posture header bar, top count strip, tab counters, and table row badges derive from one shared domain state summary function in `ikshaka-core`/`ikshaka-tui`. Scoped filters (e.g., filtering by one host) **never** suppress global critical alarms or pending approvals outside the filter.
6. **Color-Blind & ANSI Fallback Independence:** Because healthy green vs. warning amber has low luminance contrast (`#2EA043` vs `#D29922` = `1.34:1`; `#1A7F37` vs `#9A6700` = `1.04:1`), **color is never the sole carrier**. Every state pairs color with a distinct glyph (`✓`, `▲`, `◆`, `■`, `⏸`, `○`) and plain-language label, and uses crisp box-drawing borders in both 24-bit TrueColor and 16-color ANSI terminals.

---

## 2. Ikshaka Jobs Map (Screen Architecture)

Every TUI screen exists to answer one explicit operator question and expose one primary action (with matching independent CLI subcommands):

| User Job (Operator's Words) | TUI Surface (`ikshaka`) | Screen's One Question | Primary Action / CLI Equivalent |
|---|---|---|---|
| *"Monitor live security posture at a glance"* | **Operations Deck** | *"Is anything actively threatening us or waiting on my approval right now?"* | **Open Top Escalation / Trigger Kill-Switch (`Ctrl+Shift+K` / `F12`)** · `ikshaka status` |
| *"Triage Stage 1 fast alerts & graph anomalies"* | **Stage 1 Triage & EntityGraph** | *"Why did Stage 1 flag or auto-contain this entity cluster?"* | **Escalate to Stage 2 / Revert Containment** · `ikshaka triage list` |
| *"Review Stage 2 BYO Hermes investigation & dynamic UI"* | **Investigation Workbench (Hermes + OpenUI)** | *"What did Hermes find, and is its proposed response safe?"* | **Send Multimodal Prompt / Approve or Deny Action** · `ikshaka investigate` |
| *"Audit & approve tool, MCP, skill, extension, or containment requests"* | **Approval & Extensions Gate** | *"What exact operation, args, SHA-256, transport, and rollback is requested?"* | **Approve Scoped / Deny & Quarantine / Rollback** · `ikshaka approve` |
| *"Inspect Stage 1–2 shared RSS threat-intel dialogue"* | **Agent Chatboard & RSS Feed** | *"What live CVEs/IoCs are Stage 1 and Stage 2 correlating right now?"* | **Pin IoC to Watchlist / Inject Analyst Note** · `ikshaka chatboard` |
| *"Submit multimodal evidence for analysis"* | **Multimodal Evidence Drawer** | *"What is inside this screenshot, video clip, PCAP, or binary?"* | **Attach & Analyze with Hermes** · `ikshaka inspect <file>` |
| *"Configure connectors, BYO endpoints, security profile & mode"* | **Settings & Policy Guardrails** | *"Which profile (`Strict`/`Balanced`/`Flexible`) and BYO endpoints are active?"* | **Save Policy & Verify Connectors** · `ikshaka profile` |
| *"Report an issue or export scrubbed diagnostics"* | **Diagnostics & Issue Report Modal** *(Settings, Header/Help, or State `#7`)* | *"What exact sanitized data and URL will be saved or copied before I submit?"* | **Preview & Export Local Bundle / Copy Issue URL** · `ikshaka diag export` |

---

## 3. Native Design Tokens & `color.py` Verification

### 3.1 Semantic Token Palette (24-Bit TrueColor Dark / Light / High-Contrast & ANSI Fallback)

| Semantic Token | Dark (Default) | Light | High-Contrast | ANSI 16-Color Fallback | Role |
|---|---|---|---|---|---|
| `bg_canvas` | `#0D1117` | `#F6F8FA` | `#000000` | `Color::Reset` | Terminal backdrop |
| `bg_surface` | `#161B22` | `#FFFFFF` | `#000000` | `Color::Black` | Panels, cards, table rows |
| `bg_elevated` | `#1F242C` | `#FFFFFF` | `#141414` | `Color::DarkGray` | Overlays, approval modals |
| `text_primary` | `#E6EDF3` | `#1F2328` | `#FFFFFF` | `Color::White` | Primary copy & headings |
| `text_muted` | `#8B949E` | `#59636E` | `#FFFFFF` | `Color::Gray` | Timestamps, metadata |
| `border_hairline` | `#30363D` | `#D0D7DE` | `#FFFFFF` | `Color::DarkGray` | Non-interactive block borders |
| `border_control` | `#6E7681` / `#7D8590` | `#6E7781` | `#FFFFFF` | `Color::Gray` | Focusable borders (`>=3:1`) |
| `accent_primary` | `#2F81F7` / `#1F6FEB` | `#0969DA` | `#00FFFF` | `Color::Blue` | Active tab/focus & primary actions |
| `accent_wash` | `#13233A` | `#E8F0FE` | `#003344` | `Color::Blue` | Selected row / active tab fill |
| `accent_wash_fg` | `#58A6FF` | `#0969DA` | `#00FFFF` | `Color::Cyan` | Foreground inside `accent_wash` |
| `accent_fg_on_fill` | `#FFFFFF` | `#FFFFFF` | `#000000` | `Color::White` | Label inside primary button |
| `state_healthy` | `#2EA043` | `#1A7F37` | `#55FF55` | `Color::Green` | Healthy / verified (`✓`) |
| `state_warning` | `#D29922` | `#9A6700` | `#FFFF00` | `Color::Yellow` | Medium / degraded (`▲`) |
| `state_high` | `#DB6D28` | `#BC4C00` | `#FFFF00` | `Color::LightRed` | High / approval pending (`◆`) |
| `state_critical` | `#F85149` | `#CF222E` | `#FF5555` | `Color::Red` | Critical / kill-switch (`■` / `⏸`) |
| `state_neutral` | `#8B949E` | `#59636E` | `#FFFFFF` | `Color::Gray` | Paused / never checked (`○`) |

### 3.2 Verified WCAG 2.2 AA Contrast & OKLCH Hue Drift (`scripts/color.py`)

Every foreground/background pair and OKLCH hue below was directly measured via `ui-design/scripts/color.py`:

- **Dark Theme Contrast:**
  - `text_primary` `#E6EDF3` on `#0D1117`: **`16.02:1`** | on `#161B22`: **`14.64:1`**
  - `text_muted` `#8B949E` on `#0D1117`: **`6.15:1`** | on `#161B22`: **`5.62:1`**
  - `border_control` `#6E7681` on `#0D1117`: **`4.12:1`** | `#7D8590` on `#161B22`: **`4.64:1`** (passes `>=3:1` WCAG 1.4.11)
  - `accent_fg_on_fill` `#FFFFFF` on `#1F6FEB`: **`4.63:1`** (passes `>=4.5:1`)
  - `accent_wash_fg` `#58A6FF` on `#13233A`: **`6.25:1`** (passes `>=4.5:1`)
  - States on `#0D1117`: `#2EA043` **`5.61:1`**, `#D29922` **`7.50:1`**, `#DB6D28` **`5.61:1`**, `#F85149` **`5.65:1`**
  - States on `#161B22`: `#2EA043` **`5.13:1`**, `#D29922` **`6.85:1`**, `#DB6D28` **`5.13:1`**, `#F85149` **`5.16:1`**
- **Light Theme Contrast:**
  - `text_primary` `#1F2328` on `#F6F8FA`: **`14.84:1`** | on `#FFFFFF`: **`15.80:1`**
  - `text_muted` `#59636E` on `#F6F8FA`: **`5.74:1`** | on `#FFFFFF`: **`6.11:1`**
  - `border_control` `#6E7781` on `#F6F8FA`: **`4.27:1`** | on `#FFFFFF`: **`4.55:1`**
  - `accent_fg_on_fill` `#FFFFFF` on `#0969DA`: **`5.19:1`** | `accent_wash_fg` `#0969DA` on `#E8F0FE`: **`4.53:1`**
  - States on `#F6F8FA`: `#1A7F37` **`4.77:1`**, `#9A6700` **`4.57:1`**, `#BC4C00` **`4.73:1`**, `#CF222E` **`5.03:1`**
  - States on `#FFFFFF`: `#1A7F37` **`5.08:1`**, `#9A6700` **`4.87:1`**, `#BC4C00` **`5.03:1`**, `#CF222E` **`5.36:1`**
- **High-Contrast Theme (`#000000`):** `#FFFFFF` **`21.00:1`**, `#FFFF00` **`19.56:1`**, `#00FFFF` **`16.75:1`**, `#55FF55` **`15.82:1`**, `#FF5555` **`6.68:1`**.
- **OKLCH Accent Hue Drift (`<= 8°` Target):** `#2F81F7` (`258.3°`), `#1F6FEB` (`259.7°`), `#13233A` (`257.5°`), `#58A6FF` (`253.3°`), `#0969DA` (`257.5°`), `#E8F0FE` (`261.8°`) — `4.3°` primary/wash spread keeping one cohesive blue family.
- **Re-Verification Command:** Any future token edit must re-run `python3 <ui-design>/scripts/color.py --pairs ...` and assert all text `>=4.5:1` and control borders `>=3:1`.

### 3.3 Terminal Layout Rhythm & Streaming Coalescing

| Category | Terminal Contract | Usage Rules |
|---|---|---|
| **Density & Cell Grid** | Compact `80x24` minimum floor; multi-pane splits at `>=120x36` | `1`-cell inner padding on bordered blocks (`Block::bordered().padding(...)`) |
| **Streaming Cadence** | Coalesced TUI redraws at `<=30 Hz` | Prevents terminal flicker and SSH bandwidth saturation during OpenUI streaming |
| **CLI Independence** | Subcommands emit plain text or `--json` (`stdout`) | Zero ANSI TUI setup or OpenUI initialization during non-interactive CLI runs |

---

## 4. Complete UI States Matrix (14 States)

Every Ikshaka TUI surface implements all 14 lifecycle and domain states without blank views, layout jumps, or raw stack traces:

| # | State | Visual & Behavioral Contract | Plain-Language Copy / Recovery Action |
|---|---|---|---|
| 1 | `first-use` | Explains surface purpose; shows setup guide + primary keybind | *"No telemetry sources connected yet. Configure Suricata, Zeek, Velociraptor, OTLP, or a TOML connector."* -> `[s] Configure Sources` |
| 2 | `empty` | Calm neutral surface, zero alarm colors on `0` counts | *"No open incidents. Stage 1 is monitoring 4 active feeds."* -> `[f] Inspect Feeds` |
| 3 | `filtered-empty` | Distinguishes filter match from empty database; preserves global critical header | *"No alerts match 'host:db-03'. 2 critical alerts remain outside this filter."* -> `[Esc] Clear Filter` |
| 4 | `loading` | Layout-steady loading placeholders; never blocks navigation or Kill-Switch | *"Loading historical graph window (last 15m)..."* |
| 5 | `partial` | Renders available panes immediately; marks degraded sensor/BYO runtime inline | *"Showing live OTLP & Suricata events; Velociraptor connector reconnecting..."* -> `[r] Retry Sensor` |
| 6 | `streaming` | Smooth incremental OpenUI IR & Chatboard append; auto-scroll pauses on manual scrollback | `[g] Jump to Latest` chip when scrolled back |
| 7 | `error` | Plain-language cause + actionable retry; raw trace collapsed behind toggle | *"Stage 1 could not reach BYO /v1/systemone endpoint or rejected an unsupported/oversized request."* -> `[r] Retry` / `[d] View Diagnostics` |
| 8 | `offline` | Preserves cached SQLite/graph snapshot visibly; auto-reconnects QUIC/UDS safely | *"Daemon link offline — showing cached snapshot from 14:22 UTC. Reconnecting..."* -> `[r] Reconnect Now` |
| 9 | `validation` | Inline validation directly under focused field without shifting neighboring blocks | *"Timeout must be between 5 and 300 seconds."* |
| 10 | `permission` / `approval-pending` | High-attention modal showing Rust-grounded op, args digest, target, SHA-256, transport & blast radius | *"BYO Hermes requests isolated MCP 'shodan-lookup' (sha256:9f8a..., Balanced profile)."* -> `[n] Deny & Quarantine` / `[y] Approve Scoped` |
| 11 | `success` | Brief inline confirmation chip; reversible actions show `[u] Undo` | *"Containment applied (TTL 15m) on 203.0.113.42."* -> `[u] Undo Block` |
| 12 | `edge-content` | Unbroken 300-char hostnames/URLs wrap cleanly; tables virtualize 10k+ rows; zero `80x24` clipping | Never overflows terminal width |
| 13 | `busy-action` | Locks trigger action while applying, preventing duplicate submit | *"Applying scoped approval..."* |
| 14 | `kill-switch-active` | Persistent top critical banner (`■ PAUSED — Human Override Active`); Stage 1/2 action keys locked | *"All autonomous containment & BYO Hermes turns halted at 14:25 UTC."* -> `[R] Resume Monitoring` (explicit confirm) |

### 4.1 Diagnostics & Issue Report Modal (R3 Workflow in TUI & CLI)

Reusing the verified semantic tokens in `§3.1`–`§3.2`:

- **Entry Points:** Settings (`[d] Report Issue / Export Diagnostics`), Global Header/Help (`[?] -> [d]`), State `#7 error`, or standalone offline CLI **`ikshaka diag export`** (works even when `ikshakad` is down).
- **Per-Report Opt-In Verbose Log Toggle (Default OFF):** Checkbox **`[ ] Include scrubbed verbose logs (this report only)`** (`Space` to toggle) resets to **OFF (`false`)** on every modal open and CLI run, and is **never persisted globally**. Note: *"Default export includes only system summary and manifest. Ikshaka never uploads bundles automatically or stores GitHub tokens."*
- **Explicit Size-Cap Indicator:** Live readout shows uncompressed bytes vs **`2 MiB`** and estimated compressed archive bytes vs **`512 KiB`** (`○ Verbose logs excluded` when OFF; `▲ Oldest log lines trimmed to fit 2 MiB / 512 KiB cap (truncated: true)` when trimmed).
- **Mandatory Inspection / Preview Step (Gate):** `[e] Export Local Bundle` and `[o] Open Pre-Filled GitHub Issue` stay locked until `DiagnosticPreview` renders:
  1. File list (`manifest.json`, `system_summary.json`, plus `verbose_logs.jsonl` only when opted in) with per-file byte sizes.
  2. `redaction_counts` status chips (`[✓ N secrets scrubbed]`, `[✓ N internal hosts pseudonymized]`, `[✓ 0 raw blobs]`).
  3. Scrollable monospace preview of scrubbed logs and JSON.
  4. Exact target GitHub Issue URL (`<= 2,000` bytes) showing zero verbose log lines or raw telemetry in query parameters.
- **TUI / SSH / Air-Gapped Behavior (`ui-states`):**
  - `[e] Export Local Bundle` writes `0600` `.tar.gz`/`.zip` via `O_NOFOLLOW` and shows `#11 success` with path and SHA-256.
  - Under `SSH_CONNECTION` / `OnPremAirGapped` / headless terminals without a local browser opener, `[o]` suppresses browser launch and surfaces `[c] Copy Pre-Filled Issue URL` alongside the exported archive path.

---

## 5. Accessibility (`ui-a11y`) & Keyboard Navigation

- **WCAG 2.2 AA Contrast & Redundancy:** Minimum `4.5:1` normal text, `3.0:1` borders/graph edges (`color.py`-verified above), and paired color + glyph + text labels across all terminals.
- **Full Keyboard Navigation:** `Tab` / `Shift+Tab` focus cycling with highlighted `accent_primary` borders, `1..7` / `Ctrl+1..7` primary workspace tabs, `h/j/k/l` or arrow navigation, `Esc` to close non-blocking drawers (blocked on pending approval or active archive write until explicit choice).
- **Global Kill-Switch:** `Ctrl+Shift+K` (`CSI 107;6u` via Kitty keyboard enhancement) **and** unambiguous legacy-PTY / SSH fallback (`F12` or `Ctrl+X Ctrl+K`).
- **Responsive Terminal Reflow:** Fully operable at **`80x24`** minimum cells (stacked single-focus layout), expanding cleanly into multi-pane split layouts at **`>=120x36`**.

---

## 6. Modular OpenUI Pipeline -> Native `ratatui` Component Registry (`ikshaka-openui` + `ikshaka-tui`)

Zero HTML/DOM/desktop-GUI components exist. OpenUI is strictly a modular terminal-rendering pipeline inside `ikshaka`:

```
OpenUI definitions (.oui stream)
  └─> Parser (openui-lang 0.1.1)
        └─> Intermediate Representation (OpenUiIr AST + validated schema)
              └─> Component Registry (13 SOC components + Effect Policy Filter)
                    └─> Ratatui Renderer (ratatui 0.30.2 + crossterm 0.29.0)
                          └─> Native TUI (SSH-safe terminal frames)
```

| OpenUI Component | `OpenUiIr` / `ComponentRegistry` Role | `ratatui 0.30.2` Terminal Mapping | Security & `Effect` Policy Rule |
|---|---|---|---|
| `Stack` / `Grid` | Direction, constraints, gap tokens | `ratatui::layout::Layout` (`Vertical`/`Horizontal`) | Layout-only; max nesting depth capped (`32`) |
| `Header` | Title level + subtitle text | `Block::bordered().title(...)` bold header | Static text only; raw control/ANSI escapes stripped |
| `Metric` | Single metric value + state + delta | Bordered `Paragraph` tile | Uses single-source state color + glyph |
| `Badge` | Read-only state label + glyph | Inline `Span` (`[✓ OK]`, `[◆ HIGH]`) | Weight matches healthy peers; color + glyph |
| `AlertCard` | Incident summary + actions | Bordered `Block` with severity edge + key hints | Derived from `EventEnvelope`; untrusted narrative marked |
| `Table` | Virtualized column/row slice | `ratatui::widgets::Table` with stateful row cursor | Virtualized above 100 rows; wraps long tokens cleanly |
| `Timeline` | Chronological timestamped track | `List` with timestamp gutter & status symbols | Read-only chronological event/keyframe track |
| `EntityGraph` | Bounded `petgraph` node/edge projection | `ratatui::widgets::canvas::Canvas` (`Braille`/`Octant`) + node pane | Bounded node cap (`<=250` rendered); interactive inspect only |
| `MediaPreview` | Keyframe / thumbnail handle from `ArtifactVault` | `ratatui_image::StatefulImage` (Kitty/Sixel/halfblock, no `chafa-dyn`) + metadata | Read-only sandboxed `ArtifactVault` handle only |
| `MarkdownBlock` | Safe Markdown AST subset | Styled `Text` / `Paragraph` block | External image URLs disabled; links require `@OpenUrl` gate |
| `ApprovalPrompt` | Rust ground-truth `ApprovalRequest` overlay | Centered `Clear` + `Block` modal with `[y]` / `[n]` + scroll diff | Binds strictly to `(op, args_digest, target, session_id)`; timeout = `Deny` |
| `ChatboardEntry` | Provenance-tagged card (`RSS`, `Stage 1`, `Stage 2`, `Human`) | Colored provenance prefix + wrapped `Paragraph` | Immutable timestamped entry; untrusted RSS text escaped |
| `ActionButton` | Keybound action descriptor | Focusable `[Key] Label` footer action | `@Run`, `@OpenUrl`, and `Effect::Mutation` **must** pass `ApprovalGate` |

> **Native Diagnostics Modal Note:** The **Diagnostics & Issue Report Modal** (`§4.1`) is a native Rust `ratatui` view (not LLM-generated OpenUI) whose URL generator still obeys `ikshaka-policy`'s `https://`, `<= 2,000`-byte, and mandatory preview guarantees.
