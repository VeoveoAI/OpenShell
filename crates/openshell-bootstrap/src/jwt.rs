// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Gateway-minted JWT signing-key generation.
//!
//! The gateway mints per-sandbox identity tokens (see PR 2 of the
//! per-sandbox identity series, issue #1354) signed with an ML-DSA-87
//! key generated once at gateway init and persisted alongside the
//! existing PKI bundle. The signing key never leaves the gateway; the
//! public key plus its `kid` are consumed by the gateway's own validator
//! and any external verifiers.

use miette::{IntoDiagnostic, Result, WrapErr};
use openshell_crypto::jws;

/// All PEM-encoded material needed to mint and validate sandbox JWTs.
///
/// The signing key stays in the gateway process. The public key is shared
/// across gateway replicas (so any replica can validate a JWT minted by
/// any other replica). The `kid` is published in every minted JWT's
/// header so the validator can pick the right key after a future rotation.
pub struct JwtKeyMaterial {
    /// PKCS#8 PEM-encoded ML-DSA-87 private key (RFC 9881 seed form).
    pub signing_key_pem: String,
    /// `SubjectPublicKeyInfo` PEM-encoded ML-DSA-87 public key (RFC 9881).
    pub public_key_pem: String,
    /// The public key's RFC 7638 JWK thumbprint. Every minted JWT carries it
    /// as `kid`, so a rotation can add a second key without breaking
    /// in-flight tokens.
    pub kid: String,
}

/// Generate a fresh ML-DSA-87 JWT signing key.
///
/// The PEM forms are those `openshell_crypto::jws` reads: `PRIVATE KEY` for
/// signing and `PUBLIC KEY` for verification.
pub fn generate_jwt_key() -> Result<JwtKeyMaterial> {
    let (key, pkcs8) = jws::SigningKey::generate()
        .into_diagnostic()
        .wrap_err("failed to generate ML-DSA-87 JWT signing key")?;
    let public_key_pem = key
        .verifying_key()
        .into_diagnostic()
        .wrap_err("failed to derive the ML-DSA-87 JWT verification key")?
        .spki_pem();
    Ok(JwtKeyMaterial {
        signing_key_pem: jws::pkcs8_pem(&pkcs8).to_string(),
        public_key_pem,
        kid: key.key_id().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_jwt_key_produces_parseable_pem() {
        let material = generate_jwt_key().expect("generate_jwt_key");
        assert!(material.signing_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(material.public_key_pem.contains("BEGIN PUBLIC KEY"));
        let signing = jws::SigningKey::from_pkcs8_pem(material.signing_key_pem.as_bytes())
            .expect("ML-DSA-87 signing key");
        let verifying = jws::VerifyingKey::from_spki_pem(material.public_key_pem.as_bytes())
            .expect("ML-DSA-87 verification key");
        assert_eq!(signing.key_id(), material.kid);
        assert_eq!(verifying.key_id(), material.kid);
        // An RFC 7638 SHA-256 thumbprint, base64url without padding.
        assert_eq!(material.kid.len(), 43);
    }

    #[test]
    fn generated_keys_are_unique() {
        let a = generate_jwt_key().expect("generate_jwt_key");
        let b = generate_jwt_key().expect("generate_jwt_key");
        assert_ne!(
            a.kid, b.kid,
            "fresh keypairs must produce distinct public keys"
        );
        assert_ne!(a.signing_key_pem, b.signing_key_pem);
    }
}
