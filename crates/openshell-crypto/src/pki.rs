// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Backend-owned keys with rcgen used for certificate encoding and policy.

mod issuer;
pub use issuer::issuer_from_der;

/// [`issuer_from_der`] for the first `CERTIFICATE` block of a PEM document.
pub fn issuer_from_pem(
    pem_text: &str,
    key: KeyPair,
) -> Result<rcgen::Issuer<'static, KeyPair>, rcgen::Error> {
    let block = pem::parse_many(pem_text)
        .map_err(|_| rcgen::Error::CouldNotParseCertificate)?
        .into_iter()
        .find(|block| block.tag() == "CERTIFICATE")
        .ok_or(rcgen::Error::CouldNotParseCertificate)?;
    issuer_from_der(block.contents(), key)
}

use std::sync::Arc;

/// Backend-owned signing key.
///
/// Signatures use the declared rcgen algorithm's
/// encoding (DER ECDSA or raw Ed25519/RSA). Retain provider resources for the
/// full key lifetime; failed operations must never fall back to another backend.
pub trait SigningKey: Send + Sync {
    /// Certificate signing algorithm.
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm;
    /// Algorithm-specific public key bytes expected by rcgen remote keys.
    fn public_key_raw(&self) -> &[u8];
    /// Sign an unhashed message.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error>;
    /// Export PKCS#8 DER, or return an error for non-exportable keys.
    fn export_pkcs8_der(&self) -> Result<Vec<u8>, rcgen::Error>;
}

/// Owns a backend key and implements rcgen's signing contract directly.
/// Private key export remains a separate, fallible backend operation.
pub struct KeyPair {
    backend: Arc<dyn SigningKey>,
}
impl rcgen::PublicKeyData for KeyPair {
    fn der_bytes(&self) -> &[u8] {
        self.backend.public_key_raw()
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.backend.algorithm()
    }
}
impl rcgen::SigningKey for KeyPair {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.backend.sign(message)
    }
}

impl KeyPair {
    /// Wrap an independently implemented key without selecting crypto.
    pub fn new(key: Box<dyn SigningKey>) -> Result<Self, rcgen::Error> {
        let backend: Arc<dyn SigningKey> = Arc::from(key);
        Ok(Self { backend })
    }
    /// Import PEM through the selected backend.
    pub fn from_pem(pem: &str) -> Result<Self, rcgen::Error> {
        crate::default_context().backend().import_keypair_pem(pem)
    }
    /// Import PKCS#8 DER through the selected backend.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, rcgen::Error> {
        crate::default_context().backend().import_keypair_der(der)
    }
    /// Export the private key in PKCS#8 DER format, if permitted.
    pub fn serialize_der(&self) -> Result<Vec<u8>, rcgen::Error> {
        self.backend.export_pkcs8_der()
    }
    /// Export the private key in PKCS#8 PEM format, if permitted.
    pub fn serialize_pem(&self) -> Result<String, rcgen::Error> {
        let line_ending = if cfg!(target_family = "windows") {
            pem::LineEnding::CRLF
        } else {
            pem::LineEnding::LF
        };
        Ok(pem::encode_config(
            &pem::Pem::new("PRIVATE KEY", self.serialize_der()?),
            pem::EncodeConfig::new().set_line_ending(line_ending),
        ))
    }
    /// Public key in `SubjectPublicKeyInfo` DER format.
    #[must_use]
    pub fn public_key_der(&self) -> Vec<u8> {
        rcgen::PublicKeyData::subject_public_key_info(self)
    }
    /// Public key in `SubjectPublicKeyInfo` PEM format.
    #[must_use]
    pub fn public_key_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("PUBLIC KEY", self.public_key_der()),
            pem::EncodeConfig::new().set_line_ending(if cfg!(target_family = "windows") {
                pem::LineEnding::CRLF
            } else {
                pem::LineEnding::LF
            }),
        )
    }
    /// Signing algorithm.
    #[must_use]
    pub fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.backend.algorithm()
    }
}

/// The certificate key algorithm of the cryptography profile.
pub static PROFILE_ALGORITHM: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;

/// Generate the profile's P-384 certificate key.
pub fn generate_keypair() -> Result<KeyPair, rcgen::Error> {
    generate_keypair_for(PROFILE_ALGORITHM)
}
/// Generate a key through the selected backend.
pub fn generate_keypair_for(
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> Result<KeyPair, rcgen::Error> {
    crate::default_context()
        .backend()
        .generate_keypair(algorithm)
}
/// Encoded certificate and public issuance parameters, with no private key.
/// Parameters are retained because rcgen 0.14 separates certificates and issuers.
#[derive(Clone, Debug)]
pub struct Certificate {
    inner: rcgen::Certificate,
    params: rcgen::CertificateParams,
}
impl Certificate {
    /// DER certificate bytes.
    #[must_use]
    pub fn der(&self) -> &rustls::pki_types::CertificateDer<'static> {
        self.inner.der()
    }
    /// PEM certificate text.
    #[must_use]
    pub fn pem(&self) -> String {
        self.inner.pem()
    }
    /// Move the public issuer parameters and backend key into an issuer.
    #[must_use]
    pub fn into_issuer(self, key: KeyPair) -> rcgen::Issuer<'static, KeyPair> {
        rcgen::Issuer::new(self.params, key)
    }
}

/// Encode and sign a certificate using its backend-owned key.
pub fn self_signed(
    params: rcgen::CertificateParams,
    key: &KeyPair,
) -> Result<Certificate, rcgen::Error> {
    let params = prepare_params(params, key)?;
    let inner = params.self_signed(key)?;
    Ok(Certificate { inner, params })
}
/// Encode and sign a certificate using the backend-owned issuer key.
pub fn signed_by(
    params: rcgen::CertificateParams,
    key: &KeyPair,
    issuer: &Certificate,
    issuer_key: &KeyPair,
) -> Result<Certificate, rcgen::Error> {
    signed_by_issuer(
        params,
        key,
        &rcgen::Issuer::from_params(&issuer.params, issuer_key),
    )
}
/// Encode and sign using an issuer loaded from a persisted CA or generated locally.
pub fn signed_by_issuer(
    params: rcgen::CertificateParams,
    key: &KeyPair,
    issuer: &rcgen::Issuer<'_, impl rcgen::SigningKey>,
) -> Result<Certificate, rcgen::Error> {
    let params = prepare_params(params, key)?;
    let inner = params.signed_by(key, issuer)?;
    Ok(Certificate { inner, params })
}

/// A generated certificate and its backend-owned private key.
pub struct CertifiedKey {
    /// Generated self-signed certificate.
    pub cert: Certificate,
    /// Backend-owned key used to sign it.
    pub key_pair: KeyPair,
}
/// Generate a P-384 certificate and key with a leaf lifetime, for local fixtures.
pub fn generate_simple_self_signed(
    names: impl Into<Vec<String>>,
) -> Result<CertifiedKey, rcgen::Error> {
    let key_pair = generate_keypair()?;
    let mut params = rcgen::CertificateParams::new(names)?;
    LEAF_LIFETIME.apply(&mut params);
    let cert = self_signed(params, &key_pair)?;
    Ok(CertifiedKey { cert, key_pair })
}

/// How long a certificate is valid and when its issuer renews it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifetime {
    /// From issuance to `notAfter`.
    pub validity: std::time::Duration,
    /// Renew once less than this remains before `notAfter`.
    pub renew_before: std::time::Duration,
}

/// Tolerance for clock skew between an issuer and its relying parties, such
/// as a sandbox VM whose clock trails the host that issued its certificates.
pub const BACKDATE: std::time::Duration = std::time::Duration::from_hours(1);

/// A certificate authority `OpenShell` runs: three years, renewed with a year left.
pub const CA_LIFETIME: Lifetime = Lifetime {
    validity: std::time::Duration::from_hours(3 * 365 * 24),
    renew_before: std::time::Duration::from_hours(365 * 24),
};

/// A server or client certificate such a CA issues: one year, renewed with 30
/// days left. This matches the Helm chart's cert-manager defaults.
pub const LEAF_LIFETIME: Lifetime = Lifetime {
    validity: std::time::Duration::from_hours(365 * 24),
    renew_before: std::time::Duration::from_hours(30 * 24),
};

impl Lifetime {
    /// Set `notBefore` slightly before now and `notAfter` one validity later.
    pub fn apply(&self, params: &mut rcgen::CertificateParams) {
        self.apply_at(params, std::time::SystemTime::now());
    }

    /// [`Self::apply`] at an explicit issuance time.
    pub fn apply_at(&self, params: &mut rcgen::CertificateParams, now: std::time::SystemTime) {
        let now = time::OffsetDateTime::from(now);
        params.not_before = now - BACKDATE;
        params.not_after = now + self.validity;
    }

    /// Whether a certificate is expired, not yet valid, or within its renewal
    /// window at `now`.
    #[must_use]
    pub fn renewal_due(&self, certificate: &CertificateInfo, now: std::time::SystemTime) -> bool {
        now < certificate.not_before || now + self.renew_before >= certificate.not_after
    }
}

/// Public facts read from a certificate without verifying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub not_before: std::time::SystemTime,
    pub not_after: std::time::SystemTime,
    /// The subject key is an EC P-384 key, the profile's certificate key.
    pub profile_key: bool,
    /// The certificate is signed with ECDSA P-384 SHA-384.
    pub profile_signature: bool,
}

impl CertificateInfo {
    /// Both the key and the signature follow the profile.
    #[must_use]
    pub fn follows_profile(&self) -> bool {
        self.profile_key && self.profile_signature
    }
}

/// Read a DER certificate's validity and algorithms. Parsing does not establish trust.
pub fn inspect(der: &[u8]) -> Result<CertificateInfo, rcgen::Error> {
    use x509_parser::oid_registry::{
        OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_SIG_ECDSA_WITH_SHA384,
    };
    let invalid = || rcgen::Error::CouldNotParseCertificate;
    let (rest, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
    if !rest.is_empty() {
        return Err(invalid());
    }
    let spki = cert.public_key();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok());
    let time = |value: &x509_parser::time::ASN1Time| {
        let seconds = value.timestamp();
        let offset = std::time::Duration::from_secs(seconds.unsigned_abs());
        if seconds >= 0 {
            std::time::UNIX_EPOCH.checked_add(offset)
        } else {
            std::time::UNIX_EPOCH.checked_sub(offset)
        }
        .ok_or_else(invalid)
    };
    Ok(CertificateInfo {
        not_before: time(&cert.validity().not_before)?,
        not_after: time(&cert.validity().not_after)?,
        profile_key: spki.algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
            && curve.as_ref() == Some(&OID_NIST_EC_P384),
        profile_signature: cert.signature_algorithm.algorithm == OID_SIG_ECDSA_WITH_SHA384,
    })
}

/// Read the first certificate of a PEM bundle; see [`inspect`].
pub fn inspect_pem(pem_text: &str) -> Result<CertificateInfo, rcgen::Error> {
    let block = pem::parse_many(pem_text)
        .map_err(|_| rcgen::Error::CouldNotParseCertificate)?
        .into_iter()
        .find(|block| block.tag() == "CERTIFICATE")
        .ok_or(rcgen::Error::CouldNotParseCertificate)?;
    inspect(block.contents())
}

// Preserve rcgen's default serial and key-ID derivation while routing hashing
// through the selected backend, including builds without rcgen's crypto feature.
fn prepare_params(
    mut params: rcgen::CertificateParams,
    key: &KeyPair,
) -> Result<rcgen::CertificateParams, rcgen::Error> {
    let hash = |bytes: &[u8]| crate::sha256(bytes).map_err(|_| rcgen::Error::RemoteKeyError);
    if params.serial_number.is_none() {
        let digest = hash(key.backend.public_key_raw())?;
        let mut serial = digest[..20].to_vec();
        serial[0] &= 0x7f;
        params.serial_number = Some(serial.into());
    }
    // rcgen defaults to SHA-256 with built-in crypto enabled, or an empty
    // pre-specified ID without it. Compare with its default rather than gating
    // on our own backend feature: another dependency may enable rcgen crypto.
    let derive =
        params.key_identifier_method == rcgen::CertificateParams::default().key_identifier_method;
    if !derive
        && !matches!(
            params.key_identifier_method,
            rcgen::KeyIdMethod::PreSpecified(_)
        )
    {
        return Err(rcgen::Error::UnsupportedSignatureAlgorithm);
    }
    if derive {
        params.key_identifier_method =
            rcgen::KeyIdMethod::PreSpecified(hash(&key.public_key_der())?[..20].to_vec());
    }
    Ok(params)
}
