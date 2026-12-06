Name:           ikshaka
Version:        0.1.0
Release:        1%{?dist}
Summary:        3-stage security monitoring, fast triage, and human-governed response system
License:        MIT OR Apache-2.0
URL:            https://github.com/aka-0x4C3DD/ikshaka
Source0:        %{name}-%{version}.tar.zst
Source1:        vendor.tar.zst

ExclusiveArch:  x86_64 aarch64

BuildRequires:  cargo >= 1.100
BuildRequires:  rust >= 1.100
BuildRequires:  cargo-packaging
BuildRequires:  zstd
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  cmake
BuildRequires:  pkgconf-pkg-config
BuildRequires:  protobuf-devel
BuildRequires:  openssl-devel
BuildRequires:  dbus-1-devel
BuildRequires:  wayland-devel
BuildRequires:  wayland-protocols-devel
BuildRequires:  libxkbcommon-devel
BuildRequires:  fontconfig-devel
BuildRequires:  freetype2-devel
BuildRequires:  Mesa-libGL-devel
BuildRequires:  vulkan-devel
BuildRequires:  gstreamer-devel
BuildRequires:  gstreamer-plugins-base-devel

%description
Ikshaka is a modular 3-stage security monitoring, fast triage, deep AI
investigation, and human-governed response system built around a hexagonal
Rust core and native Rust GUI (iced) and TUI (ratatui) frontends.

%prep
%autosetup -a1

%build
%{cargo_build}

%install
%{cargo_install}
install -Dm0755 target/release/ikshakad %{buildroot}%{_bindir}/ikshakad
install -Dm0755 target/release/ikshaka %{buildroot}%{_bindir}/ikshaka

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%{_bindir}/ikshakad
%{_bindir}/ikshaka

%changelog
* Sun Dec 06 2026 Ikshaka Maintainers <maintainers@ikshaka.invalid> - 0.1.0-1
- Initial Open Build Service RPM specification scaffolding for Ikshaka.
