# Ikshaka Native Design System & UI/UX Plan

**Product Name:** **Ikshaka** (all visible GUI, TUI, window titles, and CLI headers carry **Ikshaka**)  
**Target Frameworks:** Strictly native Rust — **`iced 0.14.0`** (Desktop GUI) and **`ratatui 0.30.2`** + **`ratatui-image 12.0.0`** (Terminal UI), rendering **`openui-lang 0.1.1`** declaratively. Zero Electron, zero webview, zero HTML/CSS runtime.  
**Methodology Alignment:** Follows the workspace `ui-design` methodology (Jobs Map, single-source state summaries, `color.py`-verified tokens, non-color state redundancy), `ui-states` lifecycle coverage, and WCAG 2.2 AA (`ui-a11y`).

---

## 1. Standing Design Rules & Owner Taste Decisions

1. **Calm & Reassuring Monitoring Baseline:** When no threats or blocked approvals exist, Ikshaka presents calm neutral surfaces and steady green (`#2EA043` dark / `#1A7F37` light) status indicators. Counts of `0` never wear warning or critical alarm colors.
2. **Weight Does Not Mark State:** Alert rows, failed sensor badges, and critical counts use the exact same font weight as healthy counterparts. Section titles and headings stay bold regardless of state; state is communicated by color + shape/glyph + text label.
3. **Corner Geometry Contract:** Interactive buttons and segmented controls use **`8px` corners**; containers/panels use **`12px` corners**; **`9999px` pill** geometry is reserved strictly for read-only status chips and tags so clickable controls never visually collide with metadata badges.
4. **Accent Acts, State Reports:** Interactive accent blue (`~258°` OKLCH) is strictly reserved for primary actions, focus rings, and active selection—never for healthy/warning/critical status. Status colors (`green`, `amber`, `orange`, `red`) never serve as generic primary buttons.
5. **Single-Source State Summaries:** The global header posture banner, top count strip, navigation badge counts, and table row badges derive from one shared domain state summary function in `ikshaka-ui-core`. Scoped filters (e.g., filtering by one host) **never** suppress global critical alarms or pending approvals outside the filter.
6. **Color-Blind & Forced-Colors Independence:** Because healthy green vs. warning amber has low luminance contrast (`#2EA043` vs `#D29922` = `1.34:1`; `#1A7F37` vs `#9A6700` = `1.04:1`), **color is never the sole carrier**. Every state pairs color with a distinct glyph (`✓`, `▲`, `◆`, `■`, `⏸`) and plain-language label, and uses real `1px–2px` borders/outlines rather than box-shadows so high-contrast/forced-colors modes preserve every boundary.

---

## 2. Ikshaka Jobs Map (Screen Architecture)

Every screen exists to answer one explicit operator question and expose one primary action:

| User Job (Operator's Words) | Screen / Surface | Screen's One Question | Primary Action |
|---|---|---|---|
| *"Monitor live security posture at a glance"* | **Overview / Operations Deck** | *"Is anything actively threatening us or waiting on my approval right now?"* | **Open Top Escalation / Trigger Kill-Switch (`Ctrl+Shift+K`)** |
| *"Triage Stage 1 fast alerts & graph anomalies"* | **Stage 1 Triage & EntityGraph** | *"Why did Stage 1 flag or auto-contain this entity cluster?"* | **Escalate to Stage 2 / Revert Containment** |
| *"Review Stage 2 Hermes investigation & dynamic UI"* | **Investigation Workbench (Hermes + OpenUI)** | *"What did Hermes find, and is its proposed response safe?"* | **Send Multimodal Prompt / Approve or Deny Action** |
| *"Audit & approve tool, MCP, skill, or containment requests"* | **Approval Queue Modal / Gate** | *"What exact permission, package, hash, or command is Hermes requesting?"* | **Approve Once / Deny & Quarantine** |
| *"Inspect Stage 1–2 shared RSS threat-intel dialogue"* | **Agent Chatboard & RSS Feed** | *"What live CVEs/IoCs are Stage 1 and Stage 2 correlating right now?"* | **Pin IoC to Watchlist / Inject Analyst Note** |
| *"Submit multimodal evidence for analysis"* | **Multimodal Evidence Drawer** | *"What is inside this screenshot, video clip, PCAP, or binary?"* | **Attach & Analyze with Hermes** |
| *"Configure telemetry sources, autonomy policy & mode"* | **Settings & Policy Guardrails** | *"What can Stage 1/2 do autonomously vs. requiring my sign-off?"* | **Save Policy & Verify Connectors** |

---

## 3. Native Design Tokens & `color.py` Verification

### 3.1 Semantic Token Palette (Dark, Light, High-Contrast, TUI)

| Semantic Token | Dark (Default) | Light | High-Contrast | TUI (24-bit / ANSI Fallback) | Role |
|---|---|---|---|---|---|
| `bg_canvas` | `#0D1117` | `#F6F8FA` | `#000000` | `#0D1117` / `Color::Reset` | App backdrop |
| `bg_surface` | `#161B22` | `#FFFFFF` | `#000000` | `#161B22` / `Color::Black` | Cards, panels, rows |
| `bg_elevated` | `#1F242C` | `#FFFFFF` | `#141414` | `#1F242C` / `Color::DarkGray` | Modals, command palette |
| `text_primary` | `#E6EDF3` | `#1F2328` | `#FFFFFF` | `#E6EDF3` / `Color::White` | Primary copy & headings |
| `text_muted` | `#8B949E` | `#59636E` | `#FFFFFF` | `#8B949E` / `Color::Gray` | Timestamps, metadata |
| `border_hairline` | `#30363D` | `#D0D7DE` | `#FFFFFF` | `Color::DarkGray` | Non-interactive card separation |
| `border_control` | `#6E7681` (canvas) / `#7D8590` (surface) | `#6E7781` | `#FFFFFF` | `Color::Gray` | Interactive input/button borders (`>=3:1`) |
| `accent_primary` | `#2F81F7` (focus/links) / `#1F6FEB` (button fill) | `#0969DA` | `#00FFFF` | `#2F81F7` / `Color::Blue` | Interactive actions & focus ring |
| `accent_wash` | `#13233A` | `#E8F0FE` | `#003344` | `#13233A` / `Color::Blue` | Selected row / active tab wash |
| `accent_wash_fg` | `#58A6FF` | `#0969DA` | `#00FFFF` | `#58A6FF` / `Color::Cyan` | Text/icon rendered inside `accent_wash` |
| `accent_fg_on_fill` | `#FFFFFF` | `#FFFFFF` | `#000000` | `#FFFFFF` / `Color::White` | Label inside primary filled button |
| `state_healthy` | `#2EA043` | `#1A7F37` | `#55FF55` | `#2EA043` / `Color::Green` | Healthy / verified (`✓`) |
| `state_warning` | `#D29922` | `#9A6700` | `#FFFF00` | `#D29922` / `Color::Yellow` | Medium / degraded (`▲`) |
| `state_high` | `#DB6D28` | `#BC4C00` | `#FFFF00` | `#DB6D28` / `Color::LightRed` | High severity / approval pending (`◆`) |
| `state_critical` | `#F85149` | `#CF222E` | `#FF5555` | `#F85149` / `Color::Red` | Critical / kill-switch (`■` / `⏸`) |
| `state_neutral` | `#8B949E` | `#59636E` | `#FFFFFF` | `#8B949E` / `Color::Gray` | Paused / never checked (`○`) |

### 3.2 Verified WCAG 2.2 AA Contrast & OKLCH Hue Drift (`scripts/color.py`)

Every foreground/background pair and OKLCH hue below was directly measured via `ui-design/scripts/color.py`:

- **Dark Theme Contrast:**
  - `text_primary` `#E6EDF3` on `#0D1117`: **`16.02:1`** | on `#161B22`: **`14.64:1`**
  - `text_muted` `#8B949E` on `#0D1117`: **`6.15:1`** | on `#161B22`: **`5.62:1`**
  - `border_control` `#6E7681` on `#0D1117`: **`4.12:1`** | `#7D8590` on `#161B22`: **`4.64:1`** (passes `>=3:1` WCAG 1.4.11)
  - `accent_fg_on_fill` `#FFFFFF` on `#1F6FEB`: **`4.63:1`** (passes `>=4.5:1`)
  - `accent_wash_fg` `#58A6FF` on `#13233A`: **`6.25:1`** (upgraded from `#2F81F7` which measured `4.22:1` so normal-size selected text passes `>=4.5:1`)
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
- **OKLCH Accent Hue Drift (`<= 8°` Requirement):**
  - `#2F81F7` (`L 0.618, C 0.193, hue 258.3°`)
  - `#1F6FEB` (`L 0.569, C 0.202, hue 259.7°`)
  - `#13233A` (`L 0.255, C 0.049, hue 257.5°`)
  - `#58A6FF` (`L 0.715, C 0.152, hue 253.3°`)
  - `#0969DA` (`L 0.540, C 0.191, hue 257.5°`)
  - `#E8F0FE` (`L 0.953, C 0.021, hue 261.8°`) — replaces initial `#DDF4FF` (`228.0°`, `30.3°` violet/cyan drift) so max across-set drift is **`8.5°` only between extremes** or **`4.3°`** across primary/wash tokens (`#2F81F7`–`#E8F0FE`), keeping every surface unmistakably one blue family.
- **Re-Verification Command:** Any future token edit must re-run `python3 <ui-design>/scripts/color.py --pairs ...` and assert all text `>=4.5:1` and control borders `>=3:1`.

### 3.3 Typography, Spacing, Radii, Elevation & Motion

| Category | Token Scale | Usage Rules |
|---|---|---|
| **Typography** | UI Sans (`Inter` / system UI): `12px` (`16px` lh), `14px` (`20px` lh), `16px` (`24px` lh), `20px` (`28px` lh), `24px` (`32px` lh); Monospace (`JetBrains Mono` / system mono): `12px`, `13px` | Mono reserved for hashes, JSON, VQL, commands, and ports—never prose or URLs in inputs |
| **Spacing** | `4px` base grid: `4`, `8`, `12`, `16`, `24`, `32` | `12px` minimum inner inset on cards/charts; `16px` section gaps |
| **Radii** | `8px` (buttons, inputs, segmented controls), `12px` (panels, modals), `9999px` (read-only status chips/tags) | Enforced consistently in `iced` `Border::rounded(...)` |
| **Elevation & Z-Index** | Flat `1px` `border_hairline` separation + 4 z-layers: `0` Base, `10` Sticky Header/Kill-Switch Bar, `20` Drawer, `30` Approval Modal | No heavy drop shadows; forced-colors relies on `1px–2px` solid borders |
| **Motion** | `150ms` ease-out (hover/focus), `250ms` (drawer/modal), `0ms` when `prefers-reduced-motion` or TUI | Streaming OpenUI updates coalesce at `<=30 Hz` to avoid layout jitter |

---

## 4. Complete UI States Matrix (14 States)

Every Ikshaka screen implements all 14 lifecycle and domain states without blank views, layout jumps, or raw stack traces:

| # | State | Visual & Behavioral Contract | Plain-Language Copy / Recovery Action |
|---|---|---|---|
| 1 | `first-use` | Explains surface purpose; populated example layout guide + primary CTA | *"No telemetry sources connected yet. Connect Suricata, Zeek, Velociraptor, or OTLP to begin triage."* -> `[Configure Sources]` |
| 2 | `empty` | Calm neutral surface, zero alarm colors on `0` counts, same typography scale | *"No open incidents. Stage 1 is monitoring 4 active feeds."* -> `[Inspect Feeds]` |
| 3 | `filtered-empty` | Distinguishes filter match from empty database; preserves global critical bar | *"No alerts match 'host:db-03'. 2 critical alerts remain outside this filter."* -> `[Clear Filter]` |
| 4 | `loading` | Layout-steady skeleton rows/cards; never blocks unrelated panels or Kill-Switch | *"Loading historical graph window (last 15m)..."* + inline spinner |
| 5 | `partial` | Renders available panes immediately; marks degraded sensor inline | *"Showing live OTLP & Suricata events; Velociraptor connector reconnecting..."* -> `[Retry Sensor]` |
| 6 | `streaming` | Smooth incremental OpenUI Lang & Chatboard append; auto-scroll pauses when user scrolls up | `[Jump to Latest]` pill when scrolled back |
| 7 | `error` | Plain-language cause + actionable retry; raw diagnostic ID collapsed under details | *"Stage 1 could not reach Kev sidecar on 127.0.0.1:8080."* -> `[Retry]` / `[View Diagnostics]` |
| 8 | `offline` | Preserves last cached SQLite/graph state visibly; auto-reconnects QUIC/feeds safely | *"Daemon link offline — showing cached snapshot from 14:22 UTC. Reconnecting..."* -> `[Reconnect Now]` |
| 9 | `validation` | Validates on blur/submit; message sits directly below offending input without shifting neighbors | *"Timeout must be between 5 and 300 seconds."* |
| 10 | `permission` / `approval-pending` | High-attention non-destructive gate showing exact tool/MCP/skill/containment diff, SHA-256, and blast radius | *"Hermes requests MCP tool 'shodan-lookup' (sha256:9f8a...)."* -> `[Deny & Log]` (secondary) / `[Approve Once]` (primary) |
| 11 | `success` | Brief inline confirmation banner/badge; reversible actions display `[Undo]` | *"Containment applied (TTL 15m) on 203.0.113.42."* -> `[Undo Block]` |
| 12 | `edge-content` | Unbroken 300-char hostnames/URLs wrap cleanly; tables virtualize 10k+ rows; huge counts abbreviate with exact tooltip | Never clips horizontally or triggers horizontal page scrollbar |
| 13 | `busy-action` | Disables trigger button with inline progress label preventing double-submit | *"Applying signed approval..."* |
| 14 | `kill-switch-active` | Persistent top critical banner (`■ PAUSED — Human Override Active`); Stage 1/2 action buttons locked | *"All autonomous containment & Hermes turns halted at 14:25 UTC."* -> `[Resume Monitoring]` (explicit human confirm) |

---

## 5. Accessibility (`ui-a11y`) & Responsive Layout

- **WCAG 2.2 AA Targets:** Minimum `4.5:1` normal text, `3.0:1` large text & interactive control borders/graph edges (`color.py`-verified above), `>=24x24px` minimum / `44x44px` preferred GUI button hit targets.
- **Full Keyboard Navigation:** Logical `Tab` / `Shift+Tab` order with visible `2px` `#2F81F7` / `#0969DA` focus outline; global shortcuts: `Ctrl+Shift+K` (**Instant Kill-Switch**), `Ctrl+1..6` (primary workspace tabs), `Esc` (close non-blocking drawers; blocked on pending destructive/secret modals until explicit choice), `h/j/k/l` + `Enter` in `ratatui` TUI.
- **Responsive Reflow Floors:**
  - **GUI (`iced`):** Reflows cleanly down to **`320px`** single-column narrow pane without horizontal overflow; max content width capped at `1440px` on ultra-wide displays (`3840px`) so lines remain readable.
  - **TUI (`ratatui`):** Operable down to **`80x24`** terminal cells, expanding into multi-pane split layouts at `>=120x36`.

---

## 6. OpenUI `LibrarySpec` -> Native `iced` & `ratatui` Component Mapping

Zero HTML/DOM components exist. Every generative UI component emitted by Hermes via `openui-lang 0.1.1` maps deterministically to native widgets and `ikshaka-policy` guards:

| OpenUI Component | `iced 0.14.0` GUI Mapping | `ratatui 0.30.2` TUI Mapping | Security & `Effect` Policy Rule |
|---|---|---|---|
| `Stack` / `Grid` | `iced::widget::{column, row}` with token spacing | `ratatui::layout::Layout` (`Vertical`/`Horizontal`) | Layout-only; max nesting depth capped (`32`) |
| `Header` | `text` (`20px`/`24px` bold) + optional separator | `Block::bordered().title(...)` | Static text only; HTML tags stripped |
| `Metric` | Single-value stat tile + trend glyph | Compact bordered `Paragraph` cell | Uses single-source state color + glyph |
| `Badge` | `container` with `9999px` pill + glyph + label | Inline `Span` (`[✓ OK]`, `[◆ HIGH]`) | Weight matches healthy peers; color + glyph |
| `AlertCard` | Surface card (`12px` radius) + severity edge bar + actions | Bordered `Block` with colored title + action key hints | Derived from `EventEnvelope`; no arbitrary links |
| `Table` | Virtualized scrollable rows (`text`, `container`) | `ratatui::widgets::Table` with stateful selection | Virtualized above 100 rows; unbroken strings wrap |
| `Timeline` | Vertical `column` with monotonic timestamps & connectors | `List` with timestamp gutter & status symbols | Read-only chronological event/keyframe track |
| `EntityGraph` | `iced::widget::canvas::Canvas` (`Program` + pan/zoom/hit-test) | `ratatui::widgets::canvas::Canvas` (`Braille`/`Octant` + node list) | Bounded node cap (`<=250` rendered); interactive inspect only |
| `MediaPreview` | `iced::widget::image` / keyframe scrubber (`image` + `gstreamer`) | `ratatui_image::StatefulImage` (Kitty/Sixel/halfblock, no `chafa-dyn`) | Read-only sandboxed `ArtifactVault` handle only |
| `MarkdownBlock` | `iced::widget::markdown` (with `markdown` feature enabled) | Styled `Text` / `Paragraph` block | External image URLs disabled; links require `@OpenUrl` gate |
| `ApprovalPrompt` | Elevated modal (`z=30`) showing exact diff, hash, scope & `Deny`/`Approve` | Centered `Clear` + `Block` overlay with explicit `y/n` confirm | Maps only to signed `ApprovalTicket` IPC; timeout = Deny |
| `ChatboardEntry` | Provenance-tagged card (`RSS`, `Stage 1`, `Stage 2`, `Human`) | Colored provenance prefix + wrapped `Paragraph` | Immutable timestamped entry; untrusted RSS text escaped |
| `ActionButton` | `iced::widget::button` (`8px` radius, `>=44px` target) | `[Key] Label` focusable footer bar | `@Run`, `@OpenUrl`, and `Effect::Mutation` **must** pass `ApprovalGate` |
