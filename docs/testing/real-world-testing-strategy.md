# Ikshaka Real-World Testing Strategy & Cross-Platform SOC CI Tiers

**Status:** Verified Testing Strategy Baseline (`M7`, `2026-12-06`, Zero Application Code)
**Scope:** Zero-mock, zero-`#[ignore]` real-world verification contract across all **15** planned workspace crates (**13 library crates** + **`ikshakad`** headless daemon + **`ikshaka`** CLI/Ratatui+OpenUI TUI), all **15 `ikshaka-core` ports**, all 3 pipeline stages, Linux/macOS/Windows platforms, and the **3 SOC-native `GEMINI.md` CI Tiers** (`Tier 1`, `tier-privileged`, `tier-live-byo`).
**Baseline Alignment:** [`GEMINI.md`](../../GEMINI.md), [`docs/architecture/system-architecture.md`](../architecture/system-architecture.md), [`docs/IMPLEMENTATION_PLAN.md`](../IMPLEMENTATION_PLAN.md), [`docs/security/threat-model.md`](../security/threat-model.md), and [`design/README.md`](../../design/README.md).

---

## 1. Non-Negotiable Testing & Reporting Invariants

Ikshaka validates **real headless daemon behavior, real PTY CLI/Ratatui+OpenUI terminals, real OS sandboxes/namespaces, and real external protocols**—treating Ikshaka strictly as a headless cybersecurity platform rather than a desktop GUI application:

1. **Zero Mocks & Zero Fake Backends (`GEMINI.md`):**
   - Forbidden: `Mock*`, `Fake*`, or `Stub*` Rust trait implementations for any of the **15 `ikshaka-core` ports**, as well as `MOCK_BACKEND` environment toggles.
   - *BYO Wire Nuance:* Because Ikshaka bundles zero Python runtimes or model weights, Tier 1 cross-platform tests exercise **real** out-of-process loopback HTTP/UDS endpoints implementing `POST /v1/systemone` (including upstream `kev.api` / `kev.serve` Pydantic validation and `/v1/systemone` capability/overflow contracts) and **real** out-of-process stdio JSON-RPC `agent-client-protocol` / `rmcp` MCP test harnesses—never Rust trait mocks. Live BYO Hermes, live Velociraptor (`v0.77.4`), and live external collectors run end-to-end in **Tier 3 Self-Hosted Live BYO Integration Lab**.
2. **Zero `#[ignore]` Rule (`GEMINI.md`):**
   - `grep -rn "#\[ignore" crates/` **must return zero matches** at all times.
   - Tests requiring privileged Linux kernel capabilities or dedicated live BYO lab infrastructure are gated at compile time via Cargo features (`tier-privileged`, `tier-live-byo`)—never skipped silently or marked `#[ignore]`.
3. **Zero Desktop GUI / Camera / Display Dependencies:**
   - **Zero** Iced, GTK, Wayland (`sway`/`cage`), X11 (`xvfb-run`), XDG Portals (`ashpd`/`reis`), PipeWire, `v4l2loopback`, or physical camera/microphone/display tests or runner dependencies exist anywhere in CI.
4. **Independent Tier Result Visibility (`PASS` / `FAIL` / `BLOCKED` / `NOT EXECUTED`):**
   - Every CI run reports **Tier 1**, **Tier 2**, and **Tier 3** outcomes independently in `$GITHUB_STEP_SUMMARY` and logs, explicitly distinguishing **`PASS`**, **`FAIL`**, **`BLOCKED`**, and **`NOT EXECUTED`**.
   - Never substitute mocks or fake a `PASS` when infrastructure is missing; Tier 3 missing lab infra does **not** block ordinary Tier 1 pull requests, but **fails** release qualification (`v*` tags / explicit release dispatch) as **`BLOCKED / NOT EXECUTED`**.
5. **Zero Weakened Assertions & Zero Retry Masking:**
   - `tier-*` feature-gated tests preserve identical security/functional assertions to production paths; CI runs `cargo nextest run --retries 0`, binds dynamic loopback ports (`127.0.0.1:0`) and temp `0600` UDS sockets, and uploads first-failure logs/dumps on failure.

---

## 2. Three SOC-Native Zero-Mock CI Tiers

| CI Tier | Cargo Feature | Runner Environment | Scope & Cadence | Real Resources & Security Boundaries Exercised |
|---|---|---|---|---|
| **Tier 1: Standard Cross-Platform CI** | *(none — default)* | `ubuntu-latest`, `macos-latest`, `windows-latest` (**no X11/Wayland/GPU/camera/display deps**) | Every PR & commit | Actual `ikshakad` daemon startup & `ikshaka` CLI execution; `/v1/system` API; loopback mTLS, `quinn` QUIC, & `0600` UDS IPC; real `portable-pty` CLI + `ratatui` + `ikshaka-openui` rendering, streaming, state updates, and keyboard navigation; offline PCAP replay (`suricata -r`, `zeek -r` + TOML mappers); OS `keyring` test credentials; `/v1/systemone` & ACP/MCP wire compatibility; `ikshaka-extensions` quarantine/pin/rollback; `DIAG-01` offline diagnostics. |
| **Tier 2: Privileged Linux Integration CI** | `--features tier-privileged` | Linux runner with `sudo` / capabilities | Every PR & push on Linux (`ci-gate` mandatory) | Real Linux OS sandboxing & namespaces (`bubblewrap` mount/net/pid/user ns, kernel `EROFS` RO enforcement); hardened container isolation (`docker`/`podman` non-root, `--cap-drop=ALL`, `no-new-privileges`, cgroup limits); real `veth` network pairs; live packet capture & ingestion (`suricata -i veth0`, `zeek -i veth0`); FS/net/process isolation & privilege-escalation boundaries; daemon-collector-tool integration. |
| **Tier 3: Self-Hosted Live BYO Integration Lab** | `--features tier-live-byo` | Dedicated `[self-hosted, linux, soc-lab]` runner | Scheduled runs & mandatory release qualification (`v*` / explicit dispatch) | Real BYO Hermes Agent (Local sandbox, Hardened Container, Remote SSH/mTLS ACP); real Velociraptor (`v0.77.4`) E2E fleet query/hunt; actual external security-tool & collector interoperability; full E2E ingestion -> triage -> investigation -> containment workflows; real ACP/MCP authorization enforcement across `Strict`/`Balanced`/`Flexible`. **Explicitly outputs `BLOCKED` / `NOT EXECUTED` and exits non-zero on release qualification if lab infra is unavailable** (never blocks ordinary Tier 1 PRs). |

---

## 3. Stage-by-Stage & Crate Verification Matrix (`15` Crates)

| Stage / Crates | Real Runtimes, Protocols & Fixtures Exercised | Platform Scope | CI Tier(s) |
|---|---|---|---|
| **Foundation**<br>`ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, `ikshaka-policy`, `ikshaka-sandbox`, `ikshaka-extensions` | `redb 5.0.1` crash/SIGKILL recovery; `rusqlite 0.43.0` WAL + FTS5 hash-chained audit ledger; BYO external sink NDJSON/OTLP export + optional `--features analytics-duckdb` & `--features vector-lancedb`; `keyring 4.2.0` (`dbus-run-session` SecretService / macOS Keychain / Windows Credential Manager) + `zeroize`; `Strict`/`Balanced`/`Flexible` profiles & exact-bound `(op, args_digest, target, session_id)` `ApprovalGate` + `AtomicBool` `KillSwitch`; `ikshaka-extensions` quarantine -> SHA-256/lockfile inspect -> pin -> audit -> rollback; `DiagnosticScrubber` + `DiagnosticBundleBuilder` (`<= 2 MiB`/`<= 512 KiB`, Zip-Slip/symlink check, zero GitHub API/tokens). | Linux, macOS, Windows *(Linux kernel namespace & container hardening in Tier 2)* | Tier 1 & Tier 2 |
| **Ingestion**<br>`ikshaka-ingest` | Unprivileged `suricata -r <pcap>` -> `unix_stream` / `eve.json` / `redis 1.8.3` Streams; unprivileged `zeek -r <pcap> LogAscii::use_json=T` (Unix) + Zeek 9.0 `Cluster::listen_websocket()` (all OS); loopback `tonic 0.14.9` mTLS `:0` Velociraptor `api.proto`; loopback OTLP gRPC & HTTP (`0.33.1`); declarative TOML mappers (Falco, Wazuh, osquery, Sysmon JSONL / TLS Syslog / Webhook / OCSF-ECS) + `0600` UDS collector. | Linux, macOS, Windows *(Zeek binary `cfg(unix)`; WS/JSON/TOML all OS)* | Tier 1 & Tier 2 (`veth` live capture) |
| **Stage 1**<br>`ikshaka-graph`, `ikshaka-triage` | `petgraph 0.8.3` sliding-window scoring on attack PCAPs; pure-Rust `POST /v1/systemone` over loopback TCP (`127.0.0.1:0`) & `0600` UDS verifying System-1 primitives (`noul`/`choice`/`score`), `<=4k`/`<=6k`/`<=48k` token caps, `HTTP 422` capability guards, `System1Degraded` + `HumanReviewBacklog` saturation, and `pii_scrubbed` Hybrid egress. | Linux, macOS, Windows | Tier 1 & Tier 3 (live BYO `/v1/systemone`) |
| **Stage 2**<br>`ikshaka-chatboard`, `ikshaka-investigate` | Loopback HTTP RSS/Atom fixtures -> `feed-rs 3.1.0` -> FTS5 + Stage 1 IoC refresh; `AgentTransport` (`Local`, `Container`, `Remote`) wire protocol via `agent-client-protocol 5.6.1` + `rmcp 3.12.1` `ikshaka-mcp`; `O_NOFOLLOW` host reads; connect-time SSRF/IMDS/redirect/`SocketAddr`-pinning proxy. | Linux, macOS, Windows | Tier 1, Tier 2 (OS ns + container isolation), Tier 3 (real BYO Hermes E2E) |
| **Stage 3 & Binaries**<br>`ikshaka-openui`, `ikshaka-tui`, `ikshaka-daemon` (`ikshakad`), `ikshaka-cli` (`ikshaka`) | Actual `ikshakad` startup + `/v1/system` API + `0600` UDS + `quinn 0.11.12` loopback mTLS; `ikshaka` independent CLI subcommands (proving zero OpenUI/TUI initialization); `OpenUI -> openui-lang 0.1.1 Parser -> IR -> Component Registry -> Ratatui Renderer` (`59/59 + 12/12` fixtures, `Effect` gate, streaming deltas, `EntityGraph <=250` nodes, 14 states, `80x24` & `120x36` `TestBackend` + `portable-pty 0.9.0`, Kitty `CSI 107;6u` & `F12` Kill-Switch); pure-Rust `image 0.25.10` / PCAP / ELF + sandboxed external `ffmpeg` / graceful fallback; `color.py` WCAG 2.2 AA check; `DIAG-01` (`<= 2,000`-byte URL + SSH copyable fallback + zero `api.github.com` calls). | Linux, macOS, Windows | Tier 1 & Tier 3 |

---

## 4. Concrete Real-World Test Scenario Catalog (`ING-01`–`DIAG-01`, `TIER2-01`, `TIER3-01`)

### 4.1 `ING-01` — Real PCAP Replay (`Suricata`, `Zeek`) & Declarative TOML Collectors
- **Crates / Tier / OS:** `ikshaka-ingest`, `ikshaka-core` | **Tier 1** | Linux, macOS, Windows *(Zeek binary replay on Unix; Zeek WS/JSON/TOML on all OS)*.
- **Real Inputs:** `tests/fixtures/pcaps/c2_beacon_dns_http.pcap` (with `12s` skewed timestamp) + `tests/fixtures/collectors/{falco,wazuh,osquery}.jsonl` mapped via `connectors/*.toml`, plus TLS Syslog & `0600` UDS events.
- **Pass/Fail Criteria:** Every record normalizes into `EventEnvelope` v1 (`schema_version == 1`, UUIDv7 `event_id`, valid `integrity_sha256`); skewed events keep original `source_ts` and set `clock_skew_warn` without dropping.

### 4.2 `ING-02` — Velociraptor mTLS gRPC, Dual-Certificate RBAC & Pluggable `ContainmentActuator`
- **Crates / Tier / OS:** `ikshaka-ingest`, `ikshaka-policy` | **Tier 1** (loopback `tonic 0.14.9` mTLS `api.proto` + loopback HTTP webhook `ContainmentActuator`) & **Tier 3** (live `velociraptor v0.77.4` E2E) | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Untrusted cert fails mTLS handshake; `ikshaka-ingest-ro.crt` attempting `CreateHunt` returns `PERMISSION_DENIED`; built-in RW cert and pluggable external webhook `ContainmentActuator` pass `dry_run_healthcheck`, reject missing/drifted `ApprovalTicket` or `ProtectedAssets` targets, execute `apply` only with an exact-bound ticket + `KillSwitch == false`, and cleanly invoke `rollback_or_compensate` (`CancelHunt` / webhook revert) on `[u] Undo` or mid-flight `KillSwitch`.

### 4.3 `ING-03` — OTLP `:4317/:4318` Dual Ingestion & Priority Backpressure Shedding
- **Crates / Tier / OS:** `ikshaka-ingest`, `ikshaka-bus`, `ikshaka-storage` | **Tier 1** | Linux, macOS, Windows.
- **Pass/Fail Criteria:** `10,000` `info` records interleaved with `50` `critical` alerts through `capacity = 256` channels yield zero OOM/panic, emit `TelemetryShed` on `P2` drops, and persist **50/50 (100%)** `P0` alerts in `redb`.

### 4.4 `STG1-01` — `petgraph` Anomaly Clustering + BYO `POST /v1/systemone` Wire & Capability Guard
- **Crates / Tier / OS:** `ikshaka-graph`, `ikshaka-triage` | **Tier 1** (loopback FastAPI `/v1/systemone` responder) & **Tier 3** (live BYO System-1 endpoint) | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Subgraph condensation keeps wire payloads within configured endpoint token limits (`<=4k` SemIf fail-closed, `<=6k` `Kev<=9B`, `<=48k` `Kev-27B`/`Jev`); unsupported primitives (`score`/`box`/`17` options against SemIf profile) fail closed locally/`HTTP 422`; uncalibrated profiles lock Tier 1 autonomous containment to `Human-Approved`; ambiguous/high-blast windows persist `EscalateStage2` atomically to `redb`.

### 4.5 `STG1-02` — Prolonged System-1 Outage & `HumanReviewBacklog` Stress Test
- **Crates / Tier / OS:** `ikshaka-triage`, `ikshaka-investigate`, `ikshaka-bus`, `ikshaka-policy` | **Tier 1** | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Blackholed `/v1/systemone` triggers `System1Degraded`, suspends autonomous Tier 1 containment **fail-closed** (`0` blocks executed), keeps `critical`/`high` clusters pinned while spilling `medium` bursts to `redb`, updates `#5 partial` / `#7 error`, and drains idempotently on recovery.

### 4.6 `SEC-01` — Hybrid PII/Secret Scrubbing, Image Gate & Hard Raw-Blob Egress Block
- **Crates / Tier / OS:** `ikshaka-policy`, `ikshaka-triage`, `ikshaka-storage` | **Tier 1** | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Outbound Hybrid TLS proxy inspection captures zero raw `AKIA`/`glpat-`/`ghs_`/`AIza`/`pypi-`/`npm_`/`Basic `/`user:pass@`/`eyJ`/entropy secrets, zero RFC1918/internal hostnames, deterministic 48–64-bit pseudonyms with bijection collision protection, strict hex `FileHash` validation, and zero bytes sent for unredacted `raw_ref` blobs or unapproved thumbnails.

### 4.7 `STG2-01` — 3-Transport ACP/MCP Wire, Asymmetric Chatboard Co-Scoring, `Strict`/`Balanced`/`Flexible` Profiles & `ikshaka-extensions` Rollback
- **Crates / Tier / OS:** `ikshaka-investigate`, `ikshaka-sandbox`, `ikshaka-extensions`, `ikshaka-chatboard`, `ikshaka-triage`, `ikshaka-policy` | **Tier 1** | Linux, macOS, Windows.
- **Real Inputs & Execution:** Out-of-process stdio JSON-RPC `agent-client-protocol 5.6.1` + `rmcp 3.12.1` harness simulating `skill_manage`, symlink `/scratch/note.txt -> /proc/self/environ`, `pypi.org` SSRF/IMDS (`::ffff:169.254.169.254`, redirect hop, DNS rebind), `score_with_stage1` batch co-scoring + `propose_ioc_watchlist` (tightening TTL IoC vs. unapproved alert suppression), `Strict`/`Balanced`/`Flexible` profile checks, exact-bound `(op, args_digest, target, session_id)` ticket tampering test, and `ikshaka-extensions` install + rollback.
- **Pass/Fail Criteria:** `HERMES_YOLO_MODE` stripped, `HERMES_HOME`/`PYTHONPATH`/`LD_PRELOAD` locked; `O_NOFOLLOW` blocks symlink escape; SSRF proxy blocks IMDS/RFC1918/redirect/DNS-rebind; `score_with_stage1` persists calibrated `stage1` cards onto `ChatboardHub` and TTL IoC watchlist proposals tighten Stage 1 within rate caps while unapproved suppression/whitelisting is rejected fail-closed pending Stage 3 `ApprovalTicket`; argument drift or expired/revoked ticket fails closed (`Deny`); `Strict` requires approval for Tier 1 TTL containment while `Balanced` permits calibrated low-risk read/TTL within floor; extension installs strictly into isolated non-core directory with SHA-256 verification and clean rollback to prior version.

### 4.8 `SEC-02` — Untrusted-Data Framing & Rust Ground-Truth `ApprovalPrompt`
- **Crates / Tier / OS:** `ikshaka-chatboard`, `ikshaka-openui`, `ikshaka-policy` | **Tier 1** | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Adversarial RSS & telemetry strings escape and wrap inside `<untrusted_rss>` / `<untrusted_telemetry>`; `ApprovalPrompt` displays Rust ground truth (`exact_command_or_vql`, `canonical_args_digest`, `artifact_sha256`, `blast_radius_tier`, `active_profile`) separately from quarantined LLM narrative; injected `@OpenUrl http://169.254.169.254/...` opens zero TCP sockets.

### 4.9 `STG3-01` — Real `ikshakad` + `/v1/system`, Independent CLI, Modular `OpenUI -> Ratatui` PTY & `KillSwitch`
- **Crates / Tier / OS:** `ikshaka-openui`, `ikshaka-tui`, `ikshaka-daemon`, `ikshaka-cli` | **Tier 1** | Linux, macOS, Windows.
- **Real Inputs & Execution:** Spawn real `ikshakad` bound to `0600` UDS + loopback `quinn 0.11.12` mTLS (`:0`) + `/v1/system` HTTP/UDS control endpoint; invoke independent CLI commands (`ikshaka status --json`, `ikshaka profile set Strict`, `ikshaka kill`); run `ratatui::backend::TestBackend` (`80x24` & `120x36`) + `portable-pty 0.9.0` exercising `OpenUI -> openui-lang 0.1.1 -> IR -> Component Registry -> Ratatui Renderer` across all 59/59 + 12/12 fixtures, streaming updates, `EntityGraph <=250` nodes, 14 UI states, `image 0.25.10`/PCAP/ELF + video metadata fallback (plus external `ffmpeg` keyframe when available), and `Ctrl+Shift+K` (`CSI 107;6u`) + `F12` `KillSwitch`.
- **Pass/Fail Criteria:** `ikshakad` runs with zero GUI/X11/Wayland/TUI linkage; conventional CLI exits cleanly without initializing OpenUI or TUI; `/v1/system` returns live health JSON; all 14 UI states + `color.py` tokens render cleanly with zero `80x24` overflow; both `CSI 107;6u` and `F12` assert `KillSwitch` `AtomicBool`, abort active turns, and lock `#14 kill-switch-active`.

### 4.10 `DIAG-01` — Offline Diagnostic Bundle Scrubbing, Size Caps, Mandatory Preview & Pre-Filled Issue URL
- **Crates / Tier / OS:** `ikshaka-core`, `ikshaka-policy`, `ikshaka-openui`, `ikshaka-tui`, `ikshaka-daemon`, `ikshaka-cli` | **Tier 1** | Linux, macOS, Windows.
- **Pass/Fail Criteria:** Loopback HTTP monitor records **0** `api.github.com` calls; OS `keyring` holds **0** GitHub tokens; default export omits `verbose_logs.jsonl` (`include_verbose_logs == false` resets per report); `DiagnosticScrubber` leaves **0** raw secrets, internal IPs/hostnames, or `ArtifactVault`/`cmdline` leaks; `.tar.gz`/`.zip` respect `<= 2 MiB`/`<= 512 KiB` caps (`truncated == true`), flat `0644` paths, `0600` file perms, and `O_NOFOLLOW` symlink rejection; `DiagnosticPreview` gates export and `<= 2,000`-byte `bug_report.yml` URL; `portable-pty` (`SSH_CONNECTION=1`) displays copyable URL + archive path; `ikshaka diag export` works with `ikshakad` stopped.

### 4.11 `TIER2-01` — Privileged Linux Sandboxing, Container Hardening & Live `veth` Capture (`tier-privileged`)
- **Crates / Tier / OS:** `ikshaka-sandbox`, `ikshaka-ingest`, `ikshaka-investigate`, `ikshaka-policy` | **Tier 2** (`--features tier-privileged`) | Linux (`sudo`/capabilities).
- **Real Inputs & Execution:**
  1. Real Linux `bubblewrap` / mount+net+pid+user namespace sandbox rejecting write probes to `~/.hermes/skills/`, `config.yaml`, and sibling dirs (`EROFS`) and blocking unauthorized network egress inside unshared netns.
  2. Real hardened Docker/Podman container test verifying non-root UID, dropped capabilities (`CapEff == 0`), `no-new-privileges`, cgroup memory/PID limits, and explicit volume/network restrictions.
  3. Real `veth` pair (`veth-ik0` <-> `veth-ik1`) + live `suricata -i` / `zeek -i` packet injection -> `ikshakad` normalization + privilege-escalation boundary probes.
- **Pass/Fail Criteria:** Every isolation boundary holds at the kernel level (zero mocks/simulations); live `veth` traffic normalizes end-to-end into `EventEnvelope` v1.

### 4.12 `TIER3-01` — Self-Hosted Live BYO Integration Lab (`tier-live-byo`)
- **Crates / Tier / OS:** Workspace E2E | **Tier 3** (`--features tier-live-byo`) | Dedicated `[self-hosted, linux, soc-lab]` runner.
- **Real Inputs & Execution:** Real BYO Hermes Agent connected across Local sandbox, hardened Container, and Remote SSH/mTLS ACP; real `velociraptor v0.77.4` server + agent; live Suricata/Zeek/OTLP/TOML collectors; live BYO `/v1/systemone` endpoint; full E2E attack injection -> Stage 1 -> Chatboard RSS -> Stage 2 Hermes investigation -> `ikshaka-mcp` & `ikshaka-extensions` approval -> reversible containment -> `KillSwitch` drill.
- **Pass/Fail Criteria:** Full E2E workflow succeeds within active `SecurityProfile` boundaries. If the dedicated self-hosted lab runner or required external BYO tools/binaries are absent, Tier 3 prints **`BLOCKED / NOT EXECUTED: live BYO lab infrastructure unavailable`** and **exits non-zero (`FAIL`) on release qualification**—never faking a `PASS` and never blocking ordinary Tier 1 PRs.

---

## 5. Failure Artifact Capture & Independent Tier Reporting

Every Tier 1–3 CI run writes an independent per-tier status table (`PASS`, `FAIL`, `BLOCKED`, `NOT EXECUTED`) to `$GITHUB_STEP_SUMMARY` and preserves first-failure diagnostics (`if: failure()`):
- `cargo nextest` JUnit XML & secret-scrubbed `tracing` JSON logs.
- `ratatui` `TestBackend` & `portable-pty` terminal cell dumps (`STG3-01`, `DIAG-01`).
- Offline/live `suricata` `eve.json`, `zeek` logs, `bubblewrap`/container audit logs, and ACP JSON-RPC stderr transcripts.
