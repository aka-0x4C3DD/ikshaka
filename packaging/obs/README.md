# Ikshaka Open Build Service (OBS) Packaging

This directory scaffolds offline, reproducible Linux distribution builds for **Ikshaka** across **RPM** (openSUSE Tumbleweed/Leap, Fedora, RHEL), **DEB** (Debian, Ubuntu), and **Arch Linux (`PKGBUILD`)** using Open Build Service (`obs-service-cargo` `v7.3.0`).

> **Current Status (`M1–M7`):** Packaging manifests are validated in CI (`xmllint`, `dpkg-parsechangelog`, `bash -n`, `rpmspec`, `rpmlint`). Full binary builds begin once Phase 0–6 introduces the Rust Cargo workspace (`Cargo.toml`, `crates/`).

## Split Linux Packages (Zero Desktop GUI Dependencies)

| Package | Contents | Intended Deployment Profile(s) |
|---|---|---|
| **`ikshaka-daemon`** | Headless `ikshakad` binary (`zero` GUI/Wayland/X11/Iced/GTK/Vulkan/GStreamer deps) | **Production SOC Server** (`daemon` only, CLI optional) |
| **`ikshaka-cli`** | Unified `ikshaka` CLI + `ratatui`/`crossterm` TUI + native OpenUI terminal renderer | **Remote Analyst Console** (attaches to remote `ikshakad` via QUIC mTLS) |
| **`ikshaka`** | Convenience meta-package installing `ikshaka-daemon` + `ikshaka-cli` | **Remote SSH Administration** & **Analyst Workstation** |

## Layout

| File | Purpose |
|---|---|
| `_service` | `obs_scm` + `set_version` + `tar` + `recompress` (`zst`) + `cargo_vendor` (`compression=zst`, `update=true`) |
| `_constraints` | Requests `>= 8 GB` RAM, `>= 20 GB` disk, and `4` processors for offline Rust/C++ native builds |
| `ikshaka.spec` | Split RPM specification (`ikshaka`, `ikshaka-daemon`, `ikshaka-cli`) using `%autosetup -a1`, `%{cargo_build}`, `%{cargo_install}` |
| `debian/control` | Split Debian/Ubuntu control file (`ikshaka-daemon`, `ikshaka-cli`, `ikshaka` meta-package; headless `Build-Depends` only) |
| `debian/rules` | Unpacks `vendor.tar.zst`, builds `--frozen --offline --release --bin ikshakad --bin ikshaka`, stages split packages |
| `debian/changelog` | RFC 2822 Debian changelog (`ikshaka (0.1.0-1) unstable`) |
| `debian/compat` | Debhelper compatibility level `13` |
| `debian/source/format` | `3.0 (quilt)` |
| `ikshaka.dsc` | OBS `debtransform` descriptor for `ikshaka`, `ikshaka-daemon`, `ikshaka-cli` |
| `PKGBUILD` | Split Arch Linux recipe (`pkgbase=ikshaka`, `pkgname=('ikshaka-daemon' 'ikshaka-cli' 'ikshaka')`) |

## Toolchain & OBS Project Requirements

1. **Rust Toolchain Floor (`rustc >= 1.100`):** Link your OBS project repository against `devel:languages:rust` (openSUSE) or the target distro's Rust toolchain backport so `rustc >= 1.100` and `cargo-packaging` are available inside offline OBS workers.
2. **Offline Vendoring (`cargo_vendor`):** OBS workers have zero network access during `%build`. Run `osc service manualrun` (or `osc service localrun`) when cutting a release to generate `ikshaka-<ver>.tar.zst` and `vendor.tar.zst` (ignored by Git via `.gitignore`).
3. **100% BYO AI Sidecar & Sensor Independence:** Stage 1 (`POST /v1/systemone` for `Jev`, `Kev`, or external `SemIf-OpenJev`) and Stage 2 (`hermes acp` via Local/Container/Remote transports) plus external sensors (`Velociraptor`, `Suricata`, `Zeek`) are completely decoupled from `ikshaka-daemon` and `ikshaka-cli`. Zero Python virtual environments or model weights are bundled or vendored into `vendor.tar.zst`.
4. **Minimal Headless System Libraries:** Only `openssl`, `protobuf`, `cmake`, and `zstd` are required in `BuildRequires` / `Build-Depends`. Desktop graphics (`iced`, `gtk`, `wayland`, `xkbcommon`, `vulkan`, `Mesa`), `gstreamer`, and `duckdb`/`lancedb` are omitted from default builds.
