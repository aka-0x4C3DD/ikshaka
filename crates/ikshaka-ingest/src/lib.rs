#![forbid(unsafe_code)]
//! Modular and declarative ingestion plane for Ikshaka.
//!
//! Normalizes wire-isolated sensors (`Velociraptor`, `Suricata`, `Zeek`, `OTLP`, and
//! declarative `connectors/*.toml` streams) into sealed canonical `EventEnvelope` v1
//! messages with per-source rate limiting, mTLS helpers, and classic PCAP tooling.

pub(crate) mod actuator_guard;
pub mod declarative;
pub mod error;
pub mod normalize;
pub mod otlp;
pub mod pcap_util;
pub mod rate_limit;
pub mod suricata;
pub mod tls;
pub mod velociraptor;
pub mod zeek;

pub use error::IngestError;
pub use normalize::{
    EntityExtractionInput, IngestDispatcher, NormalizationInput, extract_entities, normalize_event,
    normalize_mitre_tactics, parse_severity, severity_to_bus_priority,
};
pub use pcap_util::{
    PcapPacket, TcpFlags, build_ethernet_ipv4_tcp_segment, build_ethernet_ipv4_udp_dns_query,
    build_ethernet_ipv4_udp_dns_response, parse_pcap_bytes, read_pcap_file,
    verify_packet_checksums, write_pcap_bytes, write_pcap_file,
};
pub use rate_limit::{
    RateDecision, RateLimitConfig, SourceRateLimiter, check_frame_bytes, check_line_bytes,
    emit_telemetry_shed_if_needed,
};
pub use tls::{
    LoopbackMtlsPki, build_mtls_client_config, build_mtls_server_config, build_root_cert_store,
    build_tls_acceptor, build_tls_connector, ensure_ring_crypto_provider, load_certs_from_file,
    load_certs_from_pem, load_private_key_from_file, load_private_key_from_pem,
    tonic_client_mtls_config, tonic_server_mtls_config,
};
