# Ikshaka Feasibility & "Grill-Me" External Component Stress-Test

**Status:** Verified Planning Baseline (`2026-12-06`)
**Scope:** Public-source verification, compatibility stress-test, throughput/hardware math, license isolation, and Go/No-Go mitigations for all eight external components plus Rust ecosystem dependencies.
**Toolchain Floor Verified:** `rustc 1.100.1`, `cargo 1.100.1`, `gh 2.106.1`.

---

## Executive Summary & Go/No-Go Matrix

Every named external component in Ikshaka is viable **only** under explicit architectural constraints. None of the eight works safely as a naive plug-and-play dependency:

| # | Component | Verdict | Primary Blocking Risk | Mandatory Ikshaka Mitigation |
|---|---|---|---|---|
| 1 | **OpenUI** (`thesysdev/openui`) | **Conditional Go** | Zero official Rust renderer; JS/TS/Swift only | Pure-Rust pipeline (`OpenUI definitions -> openui-lang 0.1.1 Parser -> IR -> Component Registry -> ratatui 0.30.2 Renderer -> Native TUI`) inside `ikshaka` binary; conventional CLI stays independent of OpenUI; Rust `Effect` policy filter; zero Iced/GTK/WebView/Electron |
| 2 | **Jev AI, Kev & SemIf-OpenJev** (`typesafe.ai` / `jaredpalmer/kev` / `TheoLeeCJ/SemIf-OpenJev`) | **Conditional Go** | Jev is closed cloud-only SaaS; Kev `<=9B` validated only to `8k` tokens (`27B` needs `>=80 GB` GPU), text/JSON-only, not SOC-trained; `SemIf-OpenJev` has no upstream HTTP server, pins `torch==2.10.0` + `transformers==5.17.0` (conflicts with Kev), enforces a `4,096`-token fail-closed cap, emits uncalibrated raw softmax with `10/36` option-order flips, supports `noul`/`choice<=16` only, and invokes `AutoTokenizer` under `llamacpp` | **100% BYO System-1 only over `POST /v1/systemone` (`ikshaka-triage`)** — zero bundled Python venvs or model weights inside Ikshaka. Operators connect any compatible endpoint: cloud **Jev** (Hybrid), self-hosted **Kev** (`kev.serve` with HF/custom weights), or an external `/v1/systemone`-wrapped **SemIf-OpenJev** / custom System-1 server (enforcing `<=4k` SemIf fail-closed / `<=6k` `Kev<=9B` / `<=48k` `Kev-27B`+Jev caps, `noul`/`choice<=16` guards, offline calibration, and `petgraph` pre-filtering) |
| 3 | **Hermes Agent** (`NousResearch/hermes-agent v0.23.6`) | **Conditional Go** | `ui-tui` is TypeScript/React/Ink (violates R3); `skills.guard_agent_created` defaults `False`; `skills_guard.py` has low-severity write-API blind spot | **100% BYO 3-Transport Hermes (`ikshaka-investigate`)** — zero bundled Hermes runtime or code forks. Supports Local (Ikshaka OS-sandboxed RO mounts via `ikshaka-sandbox`), Container (hardened non-root Docker/Podman, `--cap-drop=ALL`), and Remote (authenticated SSH / mTLS ACP gateway with explicit zero claim of remote-host OS sandboxing); unified Rust policy (`Strict`/`Balanced`/`Flexible`), `ikshaka-mcp` gateway, and isolated tool/MCP/skill quarantine->pin->rollback (`ikshaka-extensions`) |
| 4 | **Velociraptor** (`Velocidex/velociraptor v0.77.4`) | **Conditional Go** | `AGPL-3.0` license; no native OTLP; endpoint agents run as `root`/`SYSTEM` | Strictly isolate over gRPC protobuf wire (`api/proto/api.proto`, `tonic 0.14.9` mTLS `:8001`); never link Go/AGPL code; enforce `DISABLE_DANGEROUS_API_CALLS` & split read-only vs. response RBAC roles |
| 5 | **Zeek** (`zeek/zeek v9.0.2` / `v8.0.12`) | **Conditional Go** | **No native Windows production core**; Zeek 9.0 removes `Broker::listen_websocket()`; no native OTLP | Treat Zeek as first-class on Linux/macOS/remote sensors via JSON logs (`LogAscii::use_json=T`), ZeroMQ (8.1+/9.0 default), or `Cluster::listen_websocket()`; optional remote forwarder on Windows; extensible declarative TOML/JSONL/Syslog/Webhook/OCSF-ECS & `0600` UDS/mTLS collector ingestion for additional tools |
| 6 | **Suricata** (`OISF/suricata suricata-8.0.8`) | **Conditional Go** | `GPL-2.0` license; live capture needs `CAP_NET_RAW`/`CAP_NET_ADMIN` or Windows Admin + Npcap/WinDivert; no native OTLP | Run strictly as external OS process (never link `libsuricata`); ingest via EVE JSON `unix_stream` / file / `redis 1.8.3`; use `suricata -r <pcap>` unprivileged in Tier 1 CI |
| 7 | **OpenTelemetry** (`opentelemetry-proto 0.33.1`) | **Go** | `security-rule` semantic conventions (`v1.45.0`) are `stability: development`; `tonic`/`prost` version lockstep | Embed Rust OTLP gRPC (`:4317`) + HTTP (`:4318`) collector via `opentelemetry-proto 0.33.1`; normalize immediately into internal versioned `EventEnvelope` v1; align `tonic 0.14.9` + `prost 0.14.6` |
| 8 | **Open Build Service** (`obs-service-cargo v7.3.0`) | **Conditional Go** | Build workers have zero internet access; Debian Stable / Ubuntu LTS / openSUSE Leap lack `rustc >= 1.100` | Vendor Rust crates via `cargo_vendor` (`vendor.tar.zst`); split OBS output into `ikshaka-daemon` (`ikshakad` headless), `ikshaka-cli` (`ikshaka` CLI + Ratatui/OpenUI TUI), and `ikshaka` meta-package with zero desktop/GUI/GStreamer deps; link OBS `devel:languages:rust` or toolchain backport repos |

---

## 1. Component-by-Component Verification & Stress-Test

### 1.1 OpenUI (`thesysdev/openui` & Rust Ecosystem)
- **Authoritative Sources:**
  - Upstream: [thesysdev/openui](https://github.com/thesysdev/openui) (`MIT`, active `main` pushed `2026-12-05T23:37:17Z`, packages including `@openuidev/lang-core@1.2.1`, `@openuidev/react-lang@1.2.1`, `@openuidev/devtools@0.3.2`).
  - Spec files inspected: `spec/overview.md`, `spec/language.md`, `spec/prompt.md`, `spec/fixtures/1.0/`.
  - Rust crates inspected via `cargo info` & GitHub:
    - [`openui-lang 0.1.1`](https://github.com/wenod/openui-lang) (`MIT`, Edition `2024`, pure Rust, zero JS/DOM/C dependencies).
    - [`openui 0.1.0`](https://github.com/voxell-tech/openui-rs) (`MIT OR Apache-2.0`, MSRV `1.85`, tag `v0.1.0`).
    - [`everruns-openui 0.17.26`](https://github.com/everruns/everruns) (`MIT`, MSRV `1.94.0`, repo release `v0.53.1`).
- **Verified Capabilities:**
  - OpenUI Lang is a line-oriented declarative UI stream (`name = expr`) supporting forward hoisting, `$name` reactive state, `@` functions (`@Count`, `@Sort`, `@Set`, `@Reset`, `@Run`, `@ToAssistant`, `@OpenUrl`), `Query`/`Mutation` statements, and partial-prefix streaming via implicit closing.
  - `openui-lang 0.1.1` passes **59/59** upstream `spec/fixtures/1.0` program conformance tests plus **12/12** interaction cases and OpenUI Lang 1.1 rules, providing parser, streaming parser, evaluator, runtime, edit merge, and typed `Effect` variants (`Fetch`, `Wake`, `Event`).
- **Gaps & Stress-Test Findings:**
  1. **Zero Official Rust Renderer:** Upstream `packages/` contains 21 JS/TS/Swift packages (React, Angular, Svelte, Vue, Swift) and zero Rust crates.
  2. **Prompt Generation Gap:** `openui-lang 0.1.1` parses and evaluates OpenUI Lang, but does **not** implement `spec/prompt.md` system-prompt generation from a `LibrarySpec`. (`openui 0.1.0` is explicitly milestone-1 incomplete.)
  3. **Active Effect Risk:** A compromised or hallucinating LLM stream could emit `Effect::Fetch`, `Mutation`, `@Run`, or `@OpenUrl` pointing at internal metadata endpoints or destructive actions.
- **Ikshaka Decision & Mitigation:**
  - Adopt `openui-lang 0.1.1` as the pure-Rust parser inside `ikshaka-openui`, keeping OpenUI strictly as a modular terminal-rendering capability inside the `ikshaka` CLI/TUI binary (never a third GUI binary, and never coupled into conventional CLI commands/automation):
    `OpenUI definitions -> Parser (openui-lang 0.1.1) -> Intermediate Representation (IR) -> Component Registry -> Ratatui Renderer (ratatui 0.30.2 + crossterm 0.29.0) -> Native TUI`.
  - Define an explicit SOC `LibrarySpec` / Component Registry (including `EntityGraph`, `AlertCard`, `ApprovalPrompt`, `ChatboardEntry`, `MediaPreview`) mapped natively to `ratatui 0.30.2` — **zero Iced, zero GTK, zero Electron, zero webview, zero HTML**.
  - Intercept every evaluated `Effect` in a Rust **Effect Policy Filter** before execution: allow read-only `Query` within workspace scope, deny arbitrary external URLs, and route `Mutation` / `@Run` / `@OpenUrl` through `ApprovalGate`.

---

### 1.2 Jev AI (`docs.typesafe.ai/api`), Kev (`jaredpalmer/kev`), and SemIf-OpenJev (`TheoLeeCJ/SemIf-OpenJev`)
- **Authoritative Sources:**
  - TypeSafe Jev API: `https://docs.typesafe.ai/api` and `https://docs.typesafe.ai/models.md` (`POST https://api.typesafe.ai/v1/systemone`, model `jev-latest` -> `jev-1.14.0`).
  - Rust client crates: [`systemone 0.2.0`](https://github.com/lu-zero/systemone) (`MIT`, MSRV `1.88`) and [`typesafe-systemone 0.2.0`](https://github.com/2commits/typesafe-systemone) (`MIT OR Apache-2.0`, MSRV `1.85`).
  - Kev repository: [jaredpalmer/kev](https://github.com/jaredpalmer/kev) (`Apache-2.0`, release `kev-1.0`, pushed `2026-12-03T14:04:52Z`), files `pyproject.toml`, `kev/api.py`, `kev/serve.py`, `docs/model-cards/kev-*.md`.
  - SemIf-OpenJev repository: [TheoLeeCJ/SemIf-OpenJev](https://github.com/TheoLeeCJ/SemIf-OpenJev) (`MIT` code, `master` @ `23cf1f39fc`, `0` releases/tags; `Apache-2.0` frozen stock open weights, zero weights bundled in repo), files `pyproject.toml`, `THIRD_PARTY.md`, `manifests/models.json`, `src/semif_phase1/*`, `benchmarks/calibrate.py`, `exl3-bridge/exl3_runner.py`, `docs/{RESULTS,CALIBRATION,APPLE_SILICON,MLX,REPRODUCE}.md`, and `results/phase1-summary.json`.
- **Verified Capabilities & Benchmarks:**
  - **Jev AI (Cloud SaaS):** Single-pass non-autoregressive probabilistic classifier (`noul` boolean, `choice` classes, `score` numeric/rubric, plus `box` normalized `0..1` image regions in `jev-1.14.0+` with `TypeSafe-Danger-Zone-Images: true`). Vendor-reported pricing: `$0.042 / 1M` input tokens, `$0` output tokens; vendor-reported latency `70–500 ms` (typically `150–500 ms`); default context length for Jev 1.14 / 1.13 is `64k` per-request / `32k` per-question, and sending `TypeSafe-Danger-Zone-Long-Context: true` raises both per-request and per-question context limits to `262k` tokens.
  - **Kev (On-Prem Open-Weight):** Implements wire-compatible `POST /v1/systemone` + `GET /v1/models` (`x-typesafe-request-id`, `KEV_API_KEY` bearer auth) via FastAPI (`kev.serve`), with `KEV_PREFIX_CACHE=4`, `KEV_DATE_FACTS=1`, `KEV_TRUNCATE_STATES=1`. Accepts `JSONContent` (`str | dict | list | int | float | bool | None`, `MAX_OPTIONS = 255`, `MAX_DEPTH = 32`, `MAX_DATES = 128`).
  - **SemIf-OpenJev (Frozen Stock Open-Weight Local/CPU/Apple/EXL3):** Zero-training-required single-pass logit/reranker classifier (`semif-score` / `semif_phase1` supporting `direct`, `serial`, `shared`, and `reranker` modes across `torch`, `mlx`, and `llamacpp` backends—with `reranker` restricted to CUDA `torch`—plus `exl3-bridge` and offline `benchmarks/calibrate.py` temperature scaling). Enforces `trust_remote_code=False`, `allow_nan=False`, and `40`-hex remote HF commit pinning across frozen stock `Apache-2.0` models (`Qwen/Qwen3.5-4B`, `Qwen/Qwen3-Reranker-4B`, `Qwen/Qwen3-0.6B-GGUF`, `openbmb/MiniCPM5-2B-GGUF`, `bartowski/Qwen_Qwen3.5-4B-GGUF`, `turboderp/Qwen3.8-27B-exl3`).

| Model | Base / Weights | Resident / Peak Memory | Latency & Throughput (Vendor Card) | Validated Context (vs. Served Max) | `transfer-v4` Acc (Brier) | `breadth-v1` Acc |
|---|---|---|---|---|---|---|
| **Kev-0.8B** | Qwen3.5-0.8B + LoRA 11.3M + head | Laptop / 4 GB GPU (L4 CUDA or MLX) | Sub-100 ms short CUDA | **8,192** validated (65,536 served) | `0.697` (`0.397`) | `0.586` |
| **Kev-4B** | Qwen3.5-4B + LoRA 33.8M | **14.3 GB** CUDA (`11.9 GB` M5 32 GB MLX) | L40S: `41.5/27.7 ms` short, `145.2/43.0 ms` long (`51.4` rps); H100: `18.1/12.9 ms` short, `89.4/22.5 ms` long (`100.8` rps); M5 MLX 8k: `6.6 s` new / `354 ms` cached | **8,192** validated (`16k` fails at `-3.4 pp` lower bound) | `0.838` (`0.224`) | `0.690` |
| **Kev-9B** | Qwen3.5-9B + LoRA 45.4M | `~22 GB` resident (24 GB GPU class: L40S/H100) | ~24 GB GPU class real-time | **8,192** validated (65,536 served) | `0.852` (`0.199`) | `0.698` |
| **Kev-27B** | Qwen3.8-27B v2 full SFT (`51.3 GB` bf16) | **65.5 GB** resident, **78.7 GB** @ 32k, **87.1 GB peak @ 64k** (H200), or 96–128 GB Mac MLX | H200 @ 64k: `9.4 s` new / `733 ms` cached | **65,536** validated | `0.8887` (`0.154`) | `0.832` |

- **Upstream SemIf-OpenJev Model & Benchmark Summary (`docs/{RESULTS,CALIBRATION,APPLE_SILICON,MLX}.md`, `exl3-bridge/README.md`, `manifests/models.json`, `results/{phase1-summary,raw/calibration/summary,mlx/2026-09-17-bf16-fixed/summary}.json`, `src/semif_phase1/cli.py`):**

| Model / Backend | Weights & License | Memory / Hardware Class | Upstream Verified Metrics | Context & Primitives |
|---|---|---|---|---|
| **SemIf `Qwen/Qwen3.5-4B` (CUDA `shared`)** | Stock frozen BF16 (`Apache-2.0`) | `10.81 GiB` peak CUDA VRAM (`shared` on RTX 3090 24 GB; `8.28 GiB` fresh) | `20.03` dec/s (`shared` batch, `1.05 s` state p50, `6/777` flips vs `2.33` dec/s fresh); `0.813` Authored 144 balanced acc, `0.637` WANLI 256, `0.845` TypeSafe 102 modal agreement (vs `0.883` Jev), `0.806` Every judge-grid (`36` rows); `calibrate.py` OOF ECE `0.208 -> 0.069` (`T=2.50`, WANLI 256), `0.068 -> 0.038` (`T=1.23`, Authored 144), `0.050 -> 0.047` (`T=1.71`, Every154 mixed workload) | `4,096` default `--max-tokens` (fail-closed `ValueError`, zero truncation; Ikshaka budgets `<=4,000`); `noul` & `choice` (`2..16`) only |
| **SemIf `Qwen/Qwen3.5-4B` (Apple `mlx`)** | Stock frozen MLX (`Apache-2.0`) | `~8.6 GB` direct / `12.27 GiB` (`13.18 GB`) `shared` peak MLX unified RAM (Apple M5 24 GB) | `17.24` dec/s (`shared`, `1.21 s` state p50 / `~58 ms` amortized per decision; `~0.26 s` warm direct ~140-token prompt after `~7 s` shader compile); `0.813` Authored 144 balanced acc | `4,096` default `--max-tokens` (fail-closed `ValueError`; Ikshaka budgets `<=4,000`); `noul` & `choice` (`2..16`) only |
| **SemIf `Qwen/Qwen3-Reranker-4B`** | Stock frozen BF16 (`Apache-2.0`) | **CUDA-only GPU** (`~7.63–8.55 GiB` VRAM on RTX 3090; `--mode reranker` exits code `2` on `--backend mlx`/`llamacpp` or `--device mps`/`cpu`) | `1.86` dec/s (`shape777` pair-batch 1, `11.28 s` state p50; pair-batch 4/8 caused `51`–`54/777` flips); `0.625` Authored 144 balanced acc, `0.522` WANLI 256, `0.560` TypeSafe 102 modal agreement (retrieval control only; weaker than direct `Qwen3.5-4B` on general decisions) | `4,096` default `--max-tokens` (fail-closed `ValueError`; Ikshaka budgets `<=4,000`); `reranker` mode (`yes`/`no` log-odds; CUDA-only) |
| **SemIf GGUF (`Qwen3.5-4B-Q4_K_M`, `MiniCPM5-2B-Q4_K_M`, `Qwen3-0.6B-GGUF`)** | Quantized stock GGUF (`Apache-2.0`) | CPU-only (`n_gpu_layers=0`) via `--backend llamacpp`; GGUF files `3.01 GB` / `1.56 GB` / `639 MB` (`[UNVERIFIED / NOT PUBLISHED UPSTREAM]`: runtime CPU RSS) | Compiles & runs CPU-only; browser WebGPU smoke loaded all 3 GGUFs (`0.704–3.271 s` on RTX 3090 Chrome); BF16 base Authored balanced acc `0.813` / `0.686` / `0.440` (`[UNVERIFIED / NOT PUBLISHED UPSTREAM]`: CPU `llamacpp` dec/s throughput & quantized GGUF accuracy) | `4,096` default `--max-tokens` (fail-closed `ValueError`; Ikshaka budgets `<=4,000`); `noul` & `choice` (`2..16`) only; requires `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1` |
| **SemIf `turboderp/Qwen3.8-27B-exl3` (`exl3-bridge`)** | Quantized stock EXL3 5.00 bpw (`Apache-2.0` Qwen base + upstream `turboderp` terms) | CUDA-only GPU (`--gpu-split 22.5` GiB on single 24 GB RTX 3090; `~18.56 GiB` checkpoint) | `0.9579` (`0.958`) Authored 144 balanced acc; `0.8443` `shape777` argmax agreement (`121` flips vs 4B BF16) (`[UNVERIFIED / NOT PUBLISHED UPSTREAM]`: aggregate wall-latency summary & accuracy `>4,096` tokens) | `16,384` default `--cache-size` in `exl3_runner.py` (`len(ids) + 8 > args.cache_size` -> `refused_over_cache_budget`; Ikshaka budgets `<=4,000` default); `noul` & `choice` (`2..16`) only |

  - *[UNVERIFIED / NOT PUBLISHED UPSTREAM]:* CPU `llamacpp` dec/s throughput & runtime CPU RSS, quantized GGUF accuracy, 27B EXL3 aggregate wall-latency summary (raw JSONL rows record per-row `total_seconds` only), accuracy `>4,096` tokens, and SOC telemetry accuracy + calibrated temperature `T` are not published upstream and must be benchmarked locally in Phase 2 (`benchmarks/calibrate.py`) before any Tier 1 autonomous opt-in.

- **Gaps & Throughput/Math Stress-Test:**
  1. **Deployment & Primitive Split:** Jev AI is strictly closed-weight cloud SaaS (incompatible with air-gapped on-prem). Kev solves on-prem via Apache-2.0 fine-tuned weights (`noul`/`choice`/`score`), **but** lacks Jev's `box` image primitive. `SemIf-OpenJev` eliminates LoRA/SFT training requirements and adds CPU GGUF (`llamacpp`) + 24 GB `27B-exl3` support, **but** ships **no upstream HTTP server** and supports **`noul` and `choice` (`2..16` options) only** (no `score`, no `box`).
  2. **3-Way External Python Dependency Conflict (Solved by 100% BYO Isolation):** Upstream Kev `pyproject.toml` pins `requires-python = ">=3.12,<3.14"` and `torch>=2.6,<2.9`; `SemIf-OpenJev` pins `Python 3.10–3.13`, `torch==2.10.0`, and `transformers==5.17.0`; whereas Hermes Agent targets Python `3.14`. Bundling Python virtualenvs inside Ikshaka would bloat binaries and create permanent dependency conflicts—so **Ikshaka bundles zero Python runtimes, zero virtual environments, and zero model weights**, communicating strictly over wire protocols (`POST /v1/systemone` for Stage 1 and `hermes acp` over Local/Container/Remote transports for Stage 2).
  3. **Context Window Cliffs:** `kev.serve` accepts up to `65,536` tokens (HTTP 422 above `SERVE_MAX_STATE` unless `KEV_TRUNCATE_STATES=1`), yet models `<=9B` degrade beyond `8,192` tokens (`4B` fails `16k` tolerance). `SemIf-OpenJev` (`semif-score`) defaults to `--max-tokens 4096` with a **fail-closed `ValueError` and zero silent truncation** (`exl3-bridge/exl3_runner.py` defaults `--cache-size 16384` and refuses rows where `len(ids) + 8 > args.cache_size` via `refused_over_cache_budget`; upstream `exl3-bridge/README.md` prose refers to this cap as `--input-budget`, which is not an `exl3_runner.py` CLI flag).
  4. **Raw Firehose Math:** A mid-size SOC producing `5,000–20,000 events/sec` cannot call Stage 1 synchronously per event: even Kev-4B on an H100 (`~100.8` batched states/sec) or SemIf `Qwen3.5-4B` `shared` on RTX 3090 (`20.03` dec/s) / M5 MLX (`17.24` dec/s) would fall 50–1,000x behind raw event rates.
  5. **Domain Calibration, Sensitivity & Air-Gap Tokenizer Lookup:** Neither `Kev 1.0` nor frozen stock `SemIf-OpenJev` is trained on Zeek/Suricata/Velociraptor SOC telemetry. Upstream SemIf stress-testing recorded **`10/36` option-order flips**, **`9/36` wording sensitivity**, and **`1/36` confident (`>0.8`) missing-evidence error** on uncalibrated raw softmax. Additionally, `llamacpp_backend` still calls `transformers.AutoTokenizer.from_pretrained(source)` in `--gguf` mode, which breaks air-gapped enclaves unless the operator's external deployment passes `--model <local-tokenizer-dir>` + `HF_HUB_OFFLINE=1`.
- **Ikshaka Decision & Mitigation:**
  - **Strictly Non-Autoregressive System-1 Wire Boundary (`POST /v1/systemone`):** Stage 1 (`ikshaka-triage`) ships **one pure-Rust `POST /v1/systemone` (+ `GET /v1/models`) client**—never calling general chat/completions LLMs in Stage 1 and never bundling Python sidecars or weights.
  - Place a Rust **deterministic pre-filter + `petgraph 0.8.3` sliding-window graph clusterer** ahead of `/v1/systemone`. Only condensed entity-neighborhood windows sized to the configured endpoint profile (`<=4,000` tokens for `SemIf-OpenJev` fail-closed zero-truncation, `<=6,000` tokens for `Kev-4B/9B`, `<=48,000` tokens for `Kev-27B`/Jev) hit the System 1 endpoint — reducing calls by `>100x` to `~1–20` batched window evaluations/sec.
  - Enforce capability routing (`noul`/`choice`/`score`/`box`) per endpoint profile (e.g., failing closed with local validation / `422` guard if `score`/`box`/`>16` options are configured against a `SemIf-OpenJev` `/v1/systemone` endpoint), inject an explicit `"insufficient"` option + `petgraph` anomaly floors, and lock Tier 1 autonomous containment to `Human-Approved` by default unless the operator attests calibrated SOC weights (`kev.train`/`kev.calibrate` or offline `benchmarks/calibrate.py`).
  - **Operator BYO Deployment Choice:** Operators deploy whichever `/v1/systemone` endpoint fits their environment—Hugging Face/custom **Kev** (`kev.serve`), an external `/v1/systemone`-wrapped **SemIf-OpenJev** (CPU GGUF, Apple Silicon MLX, or single 24 GB GPU `27B-exl3`), or cloud TypeSafe **Jev AI** (`api.typesafe.ai/v1/systemone` behind Hybrid PII scrubbing).

---

### 1.3 Hermes Agent (`NousResearch/hermes-agent v0.23.6`)
- **Authoritative Sources:**
  - Repository: [NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent) (`MIT`, release `v0.23.6` plus upstream `main` checked `2026-12-06`).
  - Files inspected: `pyproject.toml`, `acp_adapter/` (22 modules including `entry.py`, `server.py`, `session.py`, `permissions.py`, `tools.py`, `edit_approval.py`, `elicitation.py`), `terminal_backends/` (`48` modules in `v0.23.6`, `49` modules on `main`), `ui-tui/package.json`, `tools/skill_manager_tool.py`, `tools/skills_guard.py`, `tools/mcp/policy.py`.
  - Rust ACP SDK: [`agent-client-protocol 5.6.1`](https://github.com/agentclientprotocol/rust-sdk) (`Apache-2.0`, MSRV `1.88.0`) + `agent-client-protocol-schema 1.22.0` + [`rmcp 3.12.1`](https://github.com/modelcontextprotocol/rust-sdk) (`Apache-2.0`, MSRV `1.88`).
- **Verified Capabilities:**
  - Targets Python `>=3.11,<3.15` (specifically Python `3.14` with locked `uv.lock`).
  - Provides headless `hermes acp` JSON-RPC over stdio with session management (`NewSession`, `Prompt`, `PermissionResponse`), streaming `AgentMessageChunk`, tool progress events, and fine-grained `request_permission` choices (`allow_once`, `allow_session`, `allow_always`, `deny`, `deny_always`).
  - Includes pluggable `terminal_backends/` (`local`, `docker` with `docker_egress.py` & `docker_ownership.py`, `ssh`, `modal`, `daytona`, `vercel_sandbox`), 60+ built-in tools, and MCP client policy hooks.
- **Critical Gaps & Security Findings:**
  1. **Non-Rust Upstream TUI:** `ui-tui/` (`hermes-tui`) is TypeScript + React + `@hermes/ink` + `nanostores`. Using it directly violates R3 (strict native Rust GUI + TUI).
  2. **Silent Skill-Guard Default (`skills.guard_agent_created=False`):** Verified in `tools/skill_manager_tool.py`: `_guard_agent_created_enabled()` defaults to `False` (`"opt-in — terminal() runs the same code ungated"`).
  3. **Static Scanner Write-API Blind Spot (`skills_guard.py`):** Release `v0.23.6` ships `SCANNER_VERSION = "skills-guard-v16"` while upstream `main` (`2026-12-06`) advances to `SCANNER_VERSION = "skills-guard-v17"`, and both explicitly note: *"Known gap: language write APIs (`open(..., 'w')`, `Path.write_text`, `shutil.copy*`, `fs.writeFileSync`) aimed at agent-config files surface only the low `*_ref` finding."* (`skills.guard_agent_created=False` by default in both `v0.23.6` and `main`.) An autonomous Stage 2 agent with terminal access could rewrite its own config or drop unapproved skills if filesystem boundaries are writable.
- **Ikshaka Decision & Mitigation:**
  - **100% BYO Agent Runtime, Never Forked:** Never bundle Hermes, Python virtualenvs, model weights, or `ui-tui/`. Connect headlessly via `agent-client-protocol 5.6.1` across **3 plug-and-play deployment modes**:
    1. **Local binary/process:** Wrapped by `ikshaka-sandbox` (Linux `bubblewrap`/namespaces, macOS Seatbelt, Windows AppContainer/Job Objects) with read-only `~/.hermes/` & sibling mounts, isolated credentials, and controlled network egress.
    2. **Containerised (Docker/Podman):** Hardened isolation (`--cap-drop=ALL`, non-root UID, `no-new-privileges`, cgroup CPU/RAM/PID limits, explicit volume/network permissions, `docker_egress.py` alignment).
    3. **Remote (SSH / authenticated mTLS ACP):** Short-lived scoped credentials, session isolation, and Ikshaka's `ikshaka-mcp` capability gateway (**no claim of sandboxing the remote host OS itself**).
  - **Unified Governance & Isolated Extensions (`ikshaka-policy`, `ikshaka-extensions`):** Enforce `Strict` / `Balanced` / `Flexible` security profiles, risk-based approvals bound to `(operation, arguments_digest, target, session_id)` (never `allow_always` for tool installs or high-blast actions), and full quarantine → inspection → pin → install → audit → rollback lifecycle outside Ikshaka core.

---

### 1.4 Velociraptor (`Velocidex/velociraptor v0.77.4`)
- **Authoritative Sources:**
  - Repository: [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) (`AGPL-3.0`, release `v0.77.4`, pushed `2026-12-04T17:41:55Z`).
  - Files & precedent: `LICENSE`, `api/proto/api.proto`, [Velocidex/pyvelociraptor](https://github.com/Velocidex/pyvelociraptor).
- **Verified Capabilities:**
  - Exposes `service API` over gRPC + mTLS (default `:8001`) with `Query(VQLCollectorArgs) -> stream VQLResponse`, `WatchEvent(EventRequest) -> stream EventResponse` (JSONL), `CollectArtifact`, `CreateHunt`, `GetHuntResults`, `VFSListDirectory`, `VFSGetBuffer`, `VFSDownloadFile`, `GetClient`, `ListClients`, `PushEvents`, `SetUserRoles`, and `Check`.
- **Gaps & Stress-Test Findings:**
  1. **AGPL-3.0 License Contagion Risk:** Linking Velociraptor Go packages or embedding server internals would taint Ikshaka's MIT/Apache-2.0 core. Following upstream's own `pyvelociraptor` precedent, communicating strictly over the published `api.proto` gRPC wire boundary preserves license isolation.
  2. **No Native OTLP:** Emits VQL/JSONL rows, not OTLP protobufs.
  3. **High-Privilege Endpoint Blast Radius:** Velociraptor endpoint agents run as `root`/`SYSTEM`. Giving Stage 1 or Stage 2 unconstrained `Query`/`CollectArtifact`/`CreateHunt` API access allows arbitrary remote code execution across the fleet.
- **Ikshaka Decision & Mitigation:**
  - Copy only the wire schema (`api/proto/api.proto`) for `tonic 0.14.9` + `tonic-build` client generation in `ikshaka-ingest`, strictly over mTLS `:8001`.
  - Provision **two distinct Velociraptor API identities**: a read-only analyst/ingestion client certificate with `DISABLE_DANGEROUS_API_CALLS` (VQL event streaming & VFS read-only), and a separate response client certificate unlocked **only** when `ApprovalGate` or an explicit autonomy policy authorizes a scoped artifact/quarantine hunt.

---

### 1.5 Zeek (`zeek/zeek v9.0.2` / `v8.0.12`)
- **Authoritative Sources:**
  - Repository: [zeek/zeek](https://github.com/zeek/zeek) (`BSD-3-Clause`, `COPYING`, `NEWS`, `doc/install.rst`; releases `v9.0.2` and `v8.0.12`).
- **Verified Capabilities:**
  - Emits structured JSON logs (`LogAscii::use_json = T`) for `conn.log`, `dns.log`, `http.log`, `ssl.log`, `weird.log`, `notice.log`.
  - ZeroMQ is required in Zeek 8.0 and the default cluster backend in Zeek 8.1+/9.0 (with CURVE encryption and `zeek_cluster_zeromq_log_push_drops_total` drop telemetry).
  - Zeek 9.0 replaces legacy `Broker::listen_websocket()` with `Cluster::listen_websocket()` (`ZEEK_WEBSOCKET_*`, `v1/messages/json`).
- **Gaps & Stress-Test Findings:**
  1. **No Native Windows Production Core:** `doc/install.rst` supports Linux and macOS (Homebrew; FreeBSD sunset in 9.0). Native Windows has no production Zeek core.
  2. **API Breaking Change (Zeek 8 vs 9):** Scripts/configs using `Broker::listen_websocket()` break on Zeek 9.0.
  3. **No Native OTLP & Silent HWM Drops:** ZeroMQ high-water-mark drops occur under burst traffic unless monitored via `zeek_cluster_zeromq_log_push_drops_total`.
- **Ikshaka Decision & Mitigation:**
  - Support three Zeek ingestion transports in `ikshaka-ingest`: JSON log file tailing (`notify 9.0.0`), `Cluster::listen_websocket()` (`tokio-tungstenite 0.30.0`), and ZeroMQ bridge — alongside universal JSONL / TLS Syslog / Webhook / OCSF-ECS receivers with declarative TOML field-mapping profiles (Falco, Wazuh, osquery, Sysmon, Tetragon, Auditd) and a `0600` UDS / mTLS `EventEnvelope` BYO collector socket.
  - Document Zeek as first-class on Linux/macOS/remote appliance sensors and optional on Windows (where Suricata Npcap/WinDivert + Velociraptor + OTLP provide local coverage, or remote Linux Zeek sensors stream via WebSocket/TLS).

---

### 1.6 Suricata (`OISF/suricata suricata-8.0.8`)
- **Authoritative Sources:**
  - Repository: [OISF/suricata](https://github.com/OISF/suricata) (`GPL-2.0`, release `suricata-8.0.8`, pushed `2026-12-03`).
  - Docs inspected: `doc/userguide/output/eve/eve-json-output.rst`, `doc/userguide/partials/eve-log.yaml`, `doc/userguide/capture-hardware/`, `doc/userguide/install/windows.rst`.
- **Verified Capabilities:**
  - EVE JSON output supports `filetype: regular` (`eve.json`), `unix_stream`, `unix_dgram`, `syslog`, and `redis` (`list`, `lpush`, `rpush`, `channel`, `publish`, `xadd`, `stream-maxlen`), plus `suricatasc` Unix command socket and `heartbeat` flushing.
  - Cross-platform capture: Linux (`AF_PACKET`, `AF_XDP`, `eBPF`, `DPDK`), Windows (MSYS2 UCRT64 / official MSI with **Npcap** + **WinDivert**), macOS (`libpcap`).
- **Gaps & Stress-Test Findings:**
  1. **GPL-2.0 Linking Boundary:** Linking `libsuricata` in Rust would impose GPL-2.0 across the Rust binary.
  2. **Privilege Boundary:** Live NIC capture requires `CAP_NET_RAW`/`CAP_NET_ADMIN` on Linux or Administrator + WinDivert driver on Windows, whereas `suricata -r <pcap>` runs unprivileged.
  3. **Crate Pitfall:** `cargo info redis` defaults to pre-release `2.0.0-rc.5`; Ikshaka must pin stable `redis 1.8.3`.
- **Ikshaka Decision & Mitigation:**
  - Run Suricata strictly as an external managed OS process or external appliance; consume EVE JSON via `unix_stream` (lowest local latency on Linux/macOS), file tailing (`notify 9.0.0`), or `redis 1.8.3` Streams (`xadd` with `stream-maxlen`).
  - Keep Suricata privileged capture isolated to the Suricata process/container, and exercise `suricata -r <pcap>` unprivileged in Tier 1 CI.

---

### 1.7 OpenTelemetry (`opentelemetry-rust 0.33.1` & `semantic-conventions v1.45.0`)
- **Authoritative Sources:**
  - [open-telemetry/opentelemetry-rust](https://github.com/open-telemetry/opentelemetry-rust) (`Apache-2.0`, `0.33.1`).
  - [open-telemetry/semantic-conventions](https://github.com/open-telemetry/semantic-conventions) (`Apache-2.0`, `v1.45.0`).
- **Verified Capabilities:**
  - `opentelemetry-proto 0.33.1` (`default = ["full"]`: `gen-tonic`, `logs`, `metrics`, `trace`, `with-serde`, MSRV `1.75.0`) enables an embedded Rust OTLP gRPC (`:4317`) and OTLP/HTTP (`:4318`) collector inside `ikshaka-ingest`.
- **Gaps & Stress-Test Findings:**
  1. **Unstable Security SemConv:** `model/security-rule/registry.yaml` in `v1.45.0` is explicitly `stability: development`, and `model/event` is `deprecated` (events moved onto `LogRecord` `EventName`/`event.name`). Coupling Ikshaka's core directly to upstream OTel security attribute names risks breaking changes every minor SemConv release.
  2. **Tonic/Prost Version Alignment:** `opentelemetry-proto 0.33.1` pulls `tonic` + `tonic-prost`; mixing mismatched `tonic`/`prost` versions across Velociraptor and OTLP causes duplicate protobuf trait compile errors.
- **Ikshaka Decision & Mitigation:**
  - Map all incoming OTLP `LogRecord`, `Span`, and `Metric` streams at the ingestion adapter edge into Ikshaka's versioned internal `EventEnvelope` v1 schema.
  - Lock workspace-wide `tonic 0.14.9` and `prost 0.14.6` in the future root workspace manifest.

---

### 1.8 Open Build Service (`openSUSE/open-build-service` & `obs-service-cargo v7.3.0`)
- **Authoritative Sources:**
  - [openSUSE/open-build-service](https://github.com/openSUSE/open-build-service) (`GPL-2.0`).
  - [openSUSE-Rust/obs-service-cargo](https://github.com/openSUSE-Rust/obs-service-cargo) (`MPL-2.0`, release `v7.3.0`, pushed `2026-11-17`).
- **Verified Capabilities:**
  - `_service` with `cargo_vendor` (`mode="manual"`, `compression="zst"`) creates `vendor.tar.zst` (including `.cargo/config`, `Cargo.lock`, and built-in security/crate audit; `obs-service-cargo_audit` is deprecated) for completely offline OBS workers.
  - Supports `.spec` (RPM), `debian/*` + `.dsc` (DEB), `PKGBUILD` (Arch), and `_constraints` (RAM/disk floors).
- **Critical Blockers & Mitigations:**
  1. **MSRV `rustc >= 1.100` vs. Distro Toolchains:** Stock Debian Stable, Ubuntu LTS, and openSUSE Leap `rustc` packages are far older than `GEMINI.md`'s `1.100` floor (and behind optional feature crates like `lancedb 1.95.0`). **Mitigation:** Configure OBS project `prjconf` / repository links against `devel:languages:rust` (openSUSE/SLE) and toolchain backport repositories or vendored `rustup` bootstrapper profiles for Debian/Ubuntu targets; enforce `obs-packaging-lint` in CI.
  2. **100% Headless Packaging Split & Zero Bundled AI/GUI Deps:** Keeping Ikshaka 100% pure-Rust, BYO-first, and free of Iced/GTK/Wayland/Vulkan/GStreamer means OBS offline builds (`ikshaka-daemon`, `ikshaka-cli`, and `ikshaka` meta-package) need **zero desktop graphics or multimedia C libraries** and **zero bundled Python sidecars/model weights**. Storage stays lean by default (`SQLite` + `redb` + `zstd`), gating embedded `duckdb`/`lancedb` and `video-gstreamer` behind optional off-by-default Cargo features (`analytics-duckdb`, `vector-lancedb`, `video-gstreamer`).
  3. **Memory/Disk Exhaustion:** Keeping optional heavy C++ analytics (`duckdb`/`lancedb`) out of default builds and omitting any desktop GUI crates drastically shrinks OBS `vendor.tar.zst` size and compile RAM, while `_constraints` keeps `8 GB` RAM / `20 GB` disk as safe headroom.

---

## 2. Verified Rust Crate & Ecosystem Pitfalls (`2026-12-06`)

Direct `cargo info` and `gh release list` checks caught concrete dependency traps before a single line of `Cargo.toml` is written:

| Trap Discovered | Wrong Default / Assumption | Verified Fix |
|---|---|---|
| **`rustls` pre-release default** | `cargo info rustls` resolves `0.24.0-dev.3` | Pin **`rustls 0.23.48`** (`Apache-2.0 OR ISC OR MIT`, MSRV `1.71`) |
| **`redis` RC default** | `cargo info redis` resolves `2.0.0-rc.5` | Pin **`redis 1.8.3`** (`BSD-3-Clause`, MSRV `1.88`) |
| **`ratatui-canvas` placeholder** | `ratatui-canvas` is an empty `0.0.0` crate | Use built-in **`ratatui::widgets::canvas`** from **`ratatui 0.30.2`** |
| **`ratatui-image` C-library pull** | Default features include `chafa-dyn` (`pkg-config` + `libchafa`) | Set `default-features = false` and enable `["image-defaults", "crossterm", "tokio"]` on **`ratatui-image 12.0.0`** |
| **Mandatory C video library pull** | Linking `gstreamer` or `ffmpeg-next` (`WTFPL`) into headless `ikshakad` / `ikshaka` | Pure-Rust media core + sandboxed external `ffmpeg`/`ffprobe` if on `PATH`; `gstreamer` (`MIT OR Apache-2.0`) gated strictly as optional `video-gstreamer` feature (never `ffmpeg-next` `WTFPL`) |
| **Heavy embedded analytics bloat** | Compiling `duckdb`, `arrow`, `lancedb`, `tantivy`, `sqlx` in default headless builds | Default to lean `rusqlite 0.43.0` + `redb 5.0.1` + `zstd 0.14.5` + BYO external sinks; drop `tantivy`/`sqlx`; gate `duckdb`/`lancedb` behind optional off-by-default Cargo features |

---

## 3. System-Wide Capacity & Latency Budget Summary

| Pipeline Stage | Input Rate (Mid SOC) | Processing Budget | Output Rate | Key Bottleneck & Control |
|---|---|---|---|---|
| **Ingestion** (`ikshaka-ingest`) | `10,000–50,000` raw events/sec | `< 5 ms` parse + normalize | `10,000–50,000` `EventEnvelope`/sec | Bounded `tokio` channels + priority drop of low-severity metrics before alerts; declarative TOML + core 4 adapters |
| **Stage 1 Pre-Filter + `petgraph`** | `10,000–50,000` envelopes/sec | `< 10 ms` sliding window update | `1–20` candidate windows/sec | Deterministic dedup + entity degree/beaconing heuristics prevent System 1 saturation |
| **Stage 1 System 1 (BYO `/v1/systemone`)** | `1–20` condensed windows/sec | `15–150 ms` (GPU) / `~50–58 ms` amortized/decision (`SemIf` `shared` 3090/M5 MLX; `~0.26–1.05 s`/state) / `70–500 ms` (Jev) | `0.1–2` escalations/sec | Strict endpoint caps (`<=4k` SemIf fail-closed, `6k–8k` `Kev<=9B`, `48k–64k` `Kev-27B`/Jev); operator-deployed BYO endpoint |
| **Stage 2 Deep Investigation (BYO Hermes ACP)** | `0.1–2` escalated incidents/sec (burst-queued) | `5–90 s` multi-turn forensic loop | Action proposals + OpenUI stream | Durable `redb` outbox + concurrent session cap + risk-based `ApprovalGate` (`Strict`/`Balanced`/`Flexible`) |
| **Stage 3 Oversight** (`ikshaka` CLI + `ratatui`/OpenUI) | `10–30 Hz` coalesced terminal deltas | `< 16 ms` TUI frame budget | Instant human command / kill-switch | `AtomicBool` kill-switch bypasses AI queues; virtualized TUI tables for 10k+ rows |
