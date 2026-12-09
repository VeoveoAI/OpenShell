// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The SSH algorithms of every sandbox SSH connection.
//!
//! The sandbox SSH server and the gateway's exec client offer only these, so
//! a peer that supports none of them is refused during key exchange. Clients
//! that use the system `ssh` need OpenSSH 9.9 or later for the key exchange.
//! SSH itself is dependency-owned (`russh`); see `openshell-crypto/CRYPTO.md`.

pub use crate::ssh_host_key::HOST_KEY_ALGORITHM;

/// Hybrid ML-KEM-768 and X25519 key exchange with SHA-256 (RFC 9370 style,
/// `draft-ietf-sshm-mlkem-hybrid-kex`). The only key exchange offered.
pub const KEX_ALGORITHM: &str = "mlkem768x25519-sha256";

/// The only cipher offered, in both directions.
pub const CIPHER: &str = "aes256-gcm@openssh.com";

/// MACs offered. AES-GCM authenticates itself, so a MAC is negotiated only
/// for a cipher outside this profile, which is never selected.
pub const MACS: &[&str] = &["hmac-sha2-512-etm@openssh.com"];

#[cfg(feature = "ssh")]
mod russh_profile {
    use std::borrow::Cow;

    use russh::keys::{Algorithm, EcdsaCurve, PrivateKey};
    use russh::{Preferred, cipher, kex, mac};

    /// The host key algorithm, as `russh` names it.
    pub const HOST_KEY: Algorithm = Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    };

    const KEX: &[kex::Name] = &[
        kex::MLKEM768X25519_SHA256,
        // Extension markers, not key exchanges: RFC 8308 negotiation and the
        // strict key exchange that closes the Terrapin attack.
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_SUPPORT_AS_SERVER,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
    ];
    const HOST_KEYS: &[Algorithm] = &[HOST_KEY];
    const CIPHERS: &[cipher::Name] = &[cipher::AES_256_GCM];
    const MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM];

    /// The algorithms for a `russh` client or server configuration.
    #[must_use]
    pub fn preferred() -> Preferred {
        Preferred {
            kex: Cow::Borrowed(KEX),
            key: Cow::Borrowed(HOST_KEYS),
            host_key_certificates: Cow::Borrowed(&[]),
            cipher: Cow::Borrowed(CIPHERS),
            mac: Cow::Borrowed(MACS),
            ..Preferred::DEFAULT
        }
    }

    /// Generate a sandbox SSH host key.
    ///
    /// # Errors
    /// Returns an error when key generation fails.
    pub fn generate_host_key<R>(rng: &mut R) -> Result<PrivateKey, russh::keys::ssh_key::Error>
    where
        R: russh::keys::ssh_key::rand_core::CryptoRng + ?Sized,
    {
        PrivateKey::random(rng, HOST_KEY)
    }

    /// Whether `key` is an unencrypted host key of this profile.
    #[must_use]
    pub fn is_profile_host_key(key: &PrivateKey) -> bool {
        key.algorithm() == HOST_KEY && !key.is_encrypted()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn russh_names_match_the_profile() {
            let preferred = preferred();
            assert_eq!(preferred.kex[0].as_ref(), super::super::KEX_ALGORITHM);
            assert!(
                preferred.kex[1..]
                    .iter()
                    .all(|name| name.as_ref().starts_with("ext-info-")
                        || name.as_ref().starts_with("kex-strict-"))
            );
            assert_eq!(
                preferred
                    .key
                    .iter()
                    .map(Algorithm::as_str)
                    .collect::<Vec<_>>(),
                [super::super::HOST_KEY_ALGORITHM]
            );
            assert_eq!(
                preferred
                    .cipher
                    .iter()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>(),
                [super::super::CIPHER]
            );
            assert_eq!(
                preferred
                    .mac
                    .iter()
                    .map(AsRef::as_ref)
                    .collect::<Vec<&str>>(),
                super::super::MACS
            );
        }

        #[test]
        fn generated_host_keys_follow_the_profile() {
            let key = generate_host_key(&mut rand_ssh::rng()).unwrap();
            assert!(is_profile_host_key(&key));
            let ed25519 = PrivateKey::random(&mut rand_ssh::rng(), Algorithm::Ed25519).unwrap();
            assert!(!is_profile_host_key(&ed25519));
        }
    }
}

#[cfg(feature = "ssh")]
pub use russh_profile::{HOST_KEY, generate_host_key, is_profile_host_key, preferred};
