use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::transport::{
    Certificate as TonicCertificate, ClientTlsConfig, Identity as TonicIdentity, ServerTlsConfig,
};
use zeroize::Zeroizing;

use crate::error::IngestError;

/// Ensures the `rustls` `ring` crypto provider is installed as the process default and returns it.
pub fn ensure_ring_crypto_provider() -> Arc<CryptoProvider> {
    // `rustls 0.23.48` marked `ring::default_provider` deprecated due to lack of PQ support;
    // Ikshaka intentionally pins `ring` over `aws-lc-rs` C/CMake build requirements.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    Arc::new(provider)
}

/// Parses one or more X.509 certificates from PEM-encoded bytes.
pub fn load_certs_from_pem(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, IngestError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| IngestError::Tls(format!("invalid certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(IngestError::Tls(
            "no certificates found in PEM input".to_owned(),
        ));
    }
    Ok(certs)
}

/// Parses the first private key from PEM-encoded bytes (PKCS#8, PKCS#1, or SEC1).
pub fn load_private_key_from_pem(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>, IngestError> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| IngestError::Tls(format!("invalid private key PEM: {e}")))
}

/// Loads X.509 certificates from a PEM file on disk.
pub fn load_certs_from_file(path: &Path) -> Result<Vec<CertificateDer<'static>>, IngestError> {
    let bytes = std::fs::read(path)?;
    load_certs_from_pem(&bytes)
}

/// Loads a private key from a PEM file on disk, scrubbing temporary file bytes on drop.
pub fn load_private_key_from_file(path: &Path) -> Result<PrivateKeyDer<'static>, IngestError> {
    let bytes = Zeroizing::new(std::fs::read(path)?);
    load_private_key_from_pem(&bytes)
}

/// Builds a `rustls::RootCertStore` from PEM-encoded CA certificate(s).
pub fn build_root_cert_store(ca_pem: &[u8]) -> Result<RootCertStore, IngestError> {
    let ca_certs = load_certs_from_pem(ca_pem)?;
    let mut store = RootCertStore::empty();
    let (added, ignored) = store.add_parsable_certificates(ca_certs);
    if added == 0 {
        return Err(IngestError::Tls(format!(
            "failed to add any CA certificates to RootCertStore (ignored={ignored})"
        )));
    }
    Ok(store)
}

/// Builds a `rustls::ServerConfig` using `ring` requiring client mTLS certs signed by `client_ca_pem`.
pub fn build_mtls_server_config(
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<Arc<ServerConfig>, IngestError> {
    let provider = ensure_ring_crypto_provider();
    let server_certs = load_certs_from_pem(server_cert_pem)?;
    let server_key = load_private_key_from_pem(server_key_pem)?;
    let client_roots = Arc::new(build_root_cert_store(client_ca_pem)?);

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(client_roots, provider.clone())
            .build()
            .map_err(|e| IngestError::Tls(format!("build mTLS client verifier: {e}")))?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| IngestError::Tls(format!("protocol versions: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| IngestError::Tls(format!("server cert/key mismatch: {e}")))?;

    Ok(Arc::new(config))
}

/// Builds a `rustls::ClientConfig` using `ring` with client mTLS identity and pinned `server_ca_pem`.
pub fn build_mtls_client_config(
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    server_ca_pem: &[u8],
) -> Result<Arc<ClientConfig>, IngestError> {
    let provider = ensure_ring_crypto_provider();
    let client_certs = load_certs_from_pem(client_cert_pem)?;
    let client_key = load_private_key_from_pem(client_key_pem)?;
    let server_roots = build_root_cert_store(server_ca_pem)?;

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| IngestError::Tls(format!("protocol versions: {e}")))?
        .with_root_certificates(server_roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| IngestError::Tls(format!("client cert/key mismatch: {e}")))?;

    Ok(Arc::new(config))
}

/// Wraps a `ServerConfig` into a `tokio_rustls::TlsAcceptor`.
pub fn build_tls_acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}

/// Wraps a `ClientConfig` into a `tokio_rustls::TlsConnector`.
pub fn build_tls_connector(config: Arc<ClientConfig>) -> TlsConnector {
    TlsConnector::from(config)
}

/// Builds a `tonic::transport::ServerTlsConfig` enforcing mTLS against `client_ca_pem`.
pub fn tonic_server_mtls_config(
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: &[u8],
) -> ServerTlsConfig {
    let _ = ensure_ring_crypto_provider();
    ServerTlsConfig::new()
        .identity(TonicIdentity::from_pem(server_cert_pem, server_key_pem))
        .client_ca_root(TonicCertificate::from_pem(client_ca_pem))
}

/// Builds a `tonic::transport::ClientTlsConfig` presenting mTLS identity and pinning `server_ca_pem`.
pub fn tonic_client_mtls_config(
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    server_ca_pem: &[u8],
    domain_name: impl Into<String>,
) -> ClientTlsConfig {
    let _ = ensure_ring_crypto_provider();
    ClientTlsConfig::new()
        .domain_name(domain_name)
        .ca_certificate(TonicCertificate::from_pem(server_ca_pem))
        .identity(TonicIdentity::from_pem(client_cert_pem, client_key_pem))
}

/// Ephemeral `rcgen` X.509 mTLS PKI bundle for real loopback mTLS tests (CA, server, RO/RW, untrusted).
#[derive(Debug, Clone)]
pub struct LoopbackMtlsPki {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub ro_client_cert_pem: String,
    pub ro_client_key_pem: String,
    pub rw_client_cert_pem: String,
    pub rw_client_key_pem: String,
    pub untrusted_client_cert_pem: String,
    pub untrusted_client_key_pem: String,
}

impl LoopbackMtlsPki {
    /// Generates a fresh CA, loopback server cert (`localhost`/`127.0.0.1`/`::1`),
    /// `ikshaka-ingest-ro`, `ikshaka-ingest-rw`, and an untrusted client certificate.
    pub fn generate(cn_prefix: &str) -> Result<Self, IngestError> {
        let ca_key = KeyPair::generate()
            .map_err(|e| IngestError::Tls(format!("generate CA keypair: {e}")))?;
        let mut ca_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| IngestError::Tls(format!("CA params: {e}")))?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{cn_prefix}-ca"));
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| IngestError::Tls(format!("self-sign CA: {e}")))?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate()
            .map_err(|e| IngestError::Tls(format!("generate server keypair: {e}")))?;
        let mut srv_params = CertificateParams::new(vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
            "::1".to_owned(),
        ])
        .map_err(|e| IngestError::Tls(format!("server params: {e}")))?;
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        srv_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        let srv_cert = srv_params
            .signed_by(&srv_key, &issuer)
            .map_err(|e| IngestError::Tls(format!("sign server cert: {e}")))?;

        let (ro_cert_pem, ro_key_pem) = Self::issue_client_cert(&issuer, "ikshaka-ingest-ro")?;
        let (rw_cert_pem, rw_key_pem) = Self::issue_client_cert(&issuer, "ikshaka-ingest-rw")?;
        let (untrusted_cert_pem, untrusted_key_pem) =
            Self::generate_untrusted_client_cert("rogue-client")?;

        Ok(Self {
            ca_cert_pem: ca_cert.pem(),
            ca_key_pem: ca_key.serialize_pem(),
            server_cert_pem: srv_cert.pem(),
            server_key_pem: srv_key.serialize_pem(),
            ro_client_cert_pem: ro_cert_pem,
            ro_client_key_pem: ro_key_pem,
            rw_client_cert_pem: rw_cert_pem,
            rw_client_key_pem: rw_key_pem,
            untrusted_client_cert_pem: untrusted_cert_pem,
            untrusted_client_key_pem: untrusted_key_pem,
        })
    }

    fn issue_client_cert(
        issuer: &Issuer<'_, &KeyPair>,
        common_name: &str,
    ) -> Result<(String, String), IngestError> {
        let key = KeyPair::generate()
            .map_err(|e| IngestError::Tls(format!("generate client keypair: {e}")))?;
        let mut params = CertificateParams::new(vec![common_name.to_owned()])
            .map_err(|e| IngestError::Tls(format!("client params: {e}")))?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let cert = params
            .signed_by(&key, issuer)
            .map_err(|e| IngestError::Tls(format!("sign client cert: {e}")))?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// Generates a self-signed client certificate outside this PKI's trust root.
    pub fn generate_untrusted_client_cert(
        common_name: &str,
    ) -> Result<(String, String), IngestError> {
        let rogue_ca_key = KeyPair::generate()
            .map_err(|e| IngestError::Tls(format!("generate rogue CA key: {e}")))?;
        let mut rogue_ca_params = CertificateParams::new(Vec::<String>::new())
            .map_err(|e| IngestError::Tls(format!("rogue CA params: {e}")))?;
        rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        rogue_ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        rogue_ca_params
            .distinguished_name
            .push(DnType::CommonName, "untrusted-ca");
        let _rogue_ca = rogue_ca_params
            .self_signed(&rogue_ca_key)
            .map_err(|e| IngestError::Tls(format!("self-sign rogue CA: {e}")))?;
        let rogue_issuer = Issuer::from_params(&rogue_ca_params, &rogue_ca_key);
        Self::issue_client_cert(&rogue_issuer, common_name)
    }
}
