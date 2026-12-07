use ikshaka_core::CoreError;
use keyring::{Entry, Error as KeyringError};
use zeroize::Zeroizing;

use crate::fs_util::require_non_blank;

const FORBIDDEN_GITHUB_IDENTIFIERS: &[&str] = &[
    "github",
    "gh_token",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "api.github.com",
];

const FORBIDDEN_GITHUB_SECRET_MARKERS: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "api.github.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialScope {
    SystemOne,
    VelociraptorPin,
    QuicAcp,
    RssFeed,
    Custom(String),
}

/// OS keyring wrapper (`Secret Service` / `Keychain` / `Credential Manager`) using `Zeroizing` buffers
/// and strictly enforcing the R3 zero-GitHub-token invariant.
#[derive(Debug, Clone)]
pub struct KeyringStore {
    namespace: String,
}

impl Default for KeyringStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyringStore {
    pub fn new() -> Self {
        Self {
            namespace: "ikshaka".to_owned(),
        }
    }

    pub fn with_namespace(namespace: impl Into<String>) -> Result<Self, CoreError> {
        let namespace = namespace.into();
        require_non_blank("namespace", &namespace)?;
        reject_github_identifier("namespace", &namespace)?;
        Ok(Self { namespace })
    }

    pub fn service_name(&self, scope: &CredentialScope) -> String {
        match scope {
            CredentialScope::SystemOne => format!("{}.systemone", self.namespace),
            CredentialScope::VelociraptorPin => format!("{}.velociraptor", self.namespace),
            CredentialScope::QuicAcp => format!("{}.quic_acp", self.namespace),
            CredentialScope::RssFeed => format!("{}.rss", self.namespace),
            CredentialScope::Custom(svc) => svc.clone(),
        }
    }

    pub fn store_secret(
        &self,
        scope: &CredentialScope,
        key: &str,
        secret: &Zeroizing<String>,
    ) -> Result<(), CoreError> {
        let service = self.service_name(scope);
        self.store_raw(&service, key, secret)
    }

    pub fn get_secret(
        &self,
        scope: &CredentialScope,
        key: &str,
    ) -> Result<Zeroizing<String>, CoreError> {
        let service = self.service_name(scope);
        self.get_raw(&service, key)
    }

    pub fn delete_secret(&self, scope: &CredentialScope, key: &str) -> Result<(), CoreError> {
        let service = self.service_name(scope);
        self.delete_raw(&service, key)
    }

    pub fn store_raw(
        &self,
        service: &str,
        key: &str,
        secret: &Zeroizing<String>,
    ) -> Result<(), CoreError> {
        validate_service_and_key(service, key)?;
        if secret.is_empty() {
            return Err(CoreError::Validation {
                field: "secret".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        let lower_secret = Zeroizing::new(secret.to_ascii_lowercase());
        for marker in FORBIDDEN_GITHUB_SECRET_MARKERS {
            if lower_secret.contains(marker) {
                return Err(CoreError::PolicyViolation {
                    rule: "R3-zero-github-token".to_owned(),
                    reason: format!(
                        "refusing to store secret containing forbidden marker `{marker}`"
                    ),
                });
            }
        }
        let entry = Entry::new(service, key).map_err(|e| map_keyring_err(service, key, e))?;
        entry
            .set_password(secret.as_str())
            .map_err(|e| map_keyring_err(service, key, e))
    }

    pub fn get_raw(&self, service: &str, key: &str) -> Result<Zeroizing<String>, CoreError> {
        validate_service_and_key(service, key)?;
        let entry = Entry::new(service, key).map_err(|e| map_keyring_err(service, key, e))?;
        let raw = entry
            .get_password()
            .map_err(|e| map_keyring_err(service, key, e))?;
        Ok(Zeroizing::new(raw))
    }

    pub fn delete_raw(&self, service: &str, key: &str) -> Result<(), CoreError> {
        validate_service_and_key(service, key)?;
        let entry = Entry::new(service, key).map_err(|e| map_keyring_err(service, key, e))?;
        entry
            .delete_credential()
            .map_err(|e| map_keyring_err(service, key, e))
    }
}

fn validate_service_and_key(service: &str, key: &str) -> Result<(), CoreError> {
    require_non_blank("service", service)?;
    require_non_blank("key", key)?;
    reject_github_identifier("service", service)?;
    reject_github_identifier("key", key)?;
    Ok(())
}

fn reject_github_identifier(field: &str, value: &str) -> Result<(), CoreError> {
    let lower = value.to_ascii_lowercase();
    for forbidden in FORBIDDEN_GITHUB_IDENTIFIERS {
        if lower.contains(forbidden) {
            return Err(CoreError::PolicyViolation {
                rule: "R3-zero-github-token".to_owned(),
                reason: format!(
                    "R3 prohibits storing or reading `{forbidden}` credentials in `{field}`"
                ),
            });
        }
    }
    Ok(())
}

fn map_keyring_err(service: &str, key: &str, err: KeyringError) -> CoreError {
    match err {
        KeyringError::NoEntry => CoreError::NotFound {
            entity: "credential".to_owned(),
            id: format!("{service}/{key}"),
        },
        KeyringError::Invalid(field, reason) => CoreError::Validation { field, reason },
        other => CoreError::Storage(format!("keyring error for `{service}/{key}`: {other}")),
    }
}
