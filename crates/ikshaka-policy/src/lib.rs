#![forbid(unsafe_code)]
//! Ikshaka security policy engine: `Strict`/`Balanced`/`Flexible` profiles, exact-bound
//! `ApprovalGate`, lock-free `AtomicKillSwitch`, `ContainmentCoordinator`, Hybrid egress
//! redaction/pseudonymization, XML framing, SSRF/OpenUI `Effect` filter, and offline R3
//! diagnostic scrubber & symlink-safe exporter.

pub mod diagnostics;
pub mod framing;
pub mod gate;
pub mod profile;
pub mod redaction;

pub use diagnostics::{
    DiagnosticBundleBuilder, DiagnosticScrubber, PolicyDiagnosticExporter, verify_no_residual_leaks,
};
pub use framing::{
    EgressPolicyConfig, MAX_OPENUI_GRAPH_NODES, MAX_OPENUI_NESTING_DEPTH, MAX_REDIRECT_HOPS,
    OpenUiPolicyFilter, frame_untrusted_rss, frame_untrusted_telemetry,
    resolve_and_pin_socket_addr, strip_ansi_and_control, validate_connect_addrs,
    validate_egress_ip, validate_egress_url, validate_redirect_hop, xml_escape,
};
pub use gate::{AtomicKillSwitch, ContainmentCoordinator, PolicyApprovalGate};
pub use ikshaka_core::validate_human_operator_id;
pub use profile::{
    ActionPolicyContext, BALANCED_CONFIDENCE_FLOOR, BALANCED_MAX_TTL_SECS,
    FLEXIBLE_CONFIDENCE_FLOOR, PolicyDecision, ProtectedAssets, RuntimePolicyAttestation,
    SecurityProfileEngine,
};
pub use redaction::{
    HybridEgressGate, PseudonymKind, RedactedHybridPayload, SecretScrubber, SessionPseudonymizer,
    is_internal_ip, is_strict_file_hash, shannon_entropy,
};
