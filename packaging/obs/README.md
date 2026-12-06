# Ikshaka Open Build Service (OBS) Packaging

This directory scaffolds offline, reproducible Linux distribution builds for **Ikshaka** (`ikshakad` daemon + `ikshaka` CLI/GUI/TUI) across **RPM** (openSUSE Tumbleweed/Leap, Fedora, RHEL), **DEB** (Debian, Ubuntu), and **Arch Linux (`PKGBUILD`)** using Open Build Service (`obs-service-cargo` `v7.3.0`).

> **Current Status (`M3–M5`):** Packaging manifests are validated in CI (`xmllint`, `dpkg-parsechangelog`, `bash -n`, `rpmlint`). Full binary builds begin once Phase 0–6 introduces the Rust Cargo workspace (`Cargo.toml`, `crates/`).

## Layout

| File | Purpose |
|---|---|
| `_service` | `obs_scm` + `set_version` + `tar` + `recompress` (`zst`) + `cargo_vendor` (`compression=zst`, `update=true`) |
| `_constraints` | Requests `>= 8 GB` RAM, `>= 20 GB` disk, and `4` processors for offline Rust/C++ native builds |
| `ikshaka.spec` | RPM specification using `%autosetup -a1`, `%{cargo_build}`, and `%{cargo_install}` |
| `debian/control` | Debian/Ubuntu source & binary metadata (`debhelper (>= 13)`, `rustc >= 1.100~`, Wayland/Vulkan/GStreamer/Protobuf dev libs) |
| `debian/rules` | Unpacks `vendor.tar.zst`, writes offline `.cargo/config.toml`, builds `--frozen --offline --release --bins` |
| `debian/changelog` | RFC 2822 Debian changelog (`ikshaka (0.1.0-1) unstable`) |
| `debian/compat` | Debhelper compatibility level `13` |
| `debian/source/format` | `3.0 (quilt)` |
| `ikshaka.dsc` | OBS `debtransform` descriptor referencing `ikshaka-0.1.0.tar.zst` and `vendor.tar.zst` |
| `PKGBUILD` | Arch Linux offline `cargo build --frozen --offline` recipe |

## Toolchain & OBS Project Requirements

1. **Rust Toolchain Floor (`rustc >= 1.100`):** Link your OBS project repository against `devel:languages:rust` (openSUSE) or the target distro's Rust toolchain backport so `rustc >= 1.100` and `cargo-packaging` are available inside offline OBS workers.
2. **Offline Vendoring (`cargo_vendor`):** OBS workers have zero network access during `%build`. Run `osc service manualrun` (or `osc service localrun`) when cutting a release to generate `ikshaka-<ver>.tar.zst` and `vendor.tar.zst` (ignored by Git via `.gitignore`).
3. **Decoupled Python Sidecars:** `kev` (`.venv-kev`, `Python >=3.12,<3.14`), `semif-openjev` (`.venv-semif`, `Python 3.10–3.13` + `torch==2.10.0` + `transformers==5.17.0` with local pre-staged model/tokenizer directories), and `hermes-agent` (`.venv-hermes`, `Python 3.14`) run in strictly isolated `uv` virtualenvs/sandboxes outside the compiled Rust binaries and are never vendored into `vendor.tar.zst`.
4. **System Native Libraries:** Matches the planned workspace crates in `docs/IMPLEMENTATION_PLAN.md` (`iced 0.14.0` Wayland/X11/xkbcommon/Vulkan/GL/fontconfig/freetype, `gstreamer 0.25.4`, `tonic`/`prost` `protobuf`, `openssl`, `dbus`, `cmake`, `zstd`).
