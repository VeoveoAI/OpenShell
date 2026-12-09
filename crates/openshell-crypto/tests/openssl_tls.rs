// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "openssl")]

mod common;

use common::init_openssl;
use openshell_crypto::{OpenSsl, ProtocolBackend, jws, pki, tls};

#[test]
fn native_tls_library_is_available_for_linkage_check() {
    // The backend uses Rustls for TLS and libcrypto for primitives. Exercise
    // libssl explicitly so Linux's --as-needed linker retains both native
    // libraries for CI's dynamic-linkage assertion on this test executable.
    let _context = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls())
        .unwrap()
        .build();
}

#[test]
fn tls_and_jws_are_refused_because_the_profile_is_unavailable() {
    init_openssl();
    // rustls-openssl 0.4.1 has no MLKEM1024, so the backend offers no suite or
    // group and every facade builder fails instead of negotiating less.
    let provider = OpenSsl.tls_provider();
    assert!(provider.cipher_suites.is_empty() && provider.kx_groups.is_empty());
    assert!(std::ptr::eq(
        tls::configuration_provider().secure_random,
        provider.secure_random
    ));
    for error in [
        tls::try_client_builder().unwrap_err(),
        tls::try_server_builder().unwrap_err(),
        tls::try_client_builder_with_protocol_versions(&[&rustls::version::TLS12]).unwrap_err(),
        tls::try_server_builder_with_protocol_versions(&[&rustls::version::TLS12]).unwrap_err(),
    ] {
        assert!(
            matches!(error, rustls::Error::General(ref message) if message == "no usable cipher suites configured")
        );
    }
    assert_eq!(
        jws::SigningKey::generate().unwrap_err(),
        jws::JwsError::Unsupported
    );
    assert_eq!(
        jws::VerifyingKey::from_public_key(&[0; jws::PUBLIC_KEY_LEN]).unwrap_err(),
        jws::JwsError::Unsupported
    );
    // Certificate keys remain available for the profile's P-384.
    let key = pki::generate_keypair().unwrap();
    assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
}
