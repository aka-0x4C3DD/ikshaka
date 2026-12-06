Name:           ikshaka
Version:        0.1.0
Release:        1%{?dist}
Summary:        3-stage security monitoring, fast triage, and response meta-package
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

Requires:       %{name}-daemon = %{version}-%{release}
Requires:       %{name}-cli = %{version}-%{release}

%description
Ikshaka is a modular, pure-Rust 3-stage security monitoring, fast triage, deep
AI investigation, and human-governed response system. This meta-package installs
both the headless ikshaka-daemon backend and the ikshaka-cli terminal console.

%package daemon
Summary:        Headless Rust backend daemon for Ikshaka security operations

%description daemon
Headless backend daemon (ikshakad) for Ikshaka security telemetry ingestion,
graph triage, BYO System-1 / Hermes ACP governance, policy enforcement, and
storage with zero desktop GUI or graphics dependencies.

%package cli
Summary:        CLI and native Ratatui OpenUI terminal console for Ikshaka

%description cli
Unified CLI automation and interactive Ratatui TUI binary (ikshaka) with
integrated native OpenUI terminal rendering over local IPC or QUIC mTLS.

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

%files daemon
%license LICENSE-MIT LICENSE-APACHE
%{_bindir}/ikshakad

%files cli
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%{_bindir}/ikshaka

%changelog
* Sun Dec 06 2026 Ikshaka Maintainers <maintainers@ikshaka.invalid> - 0.1.0-1
- Split OBS RPM packaging into ikshaka-daemon, ikshaka-cli, and headless ikshaka meta-package.
