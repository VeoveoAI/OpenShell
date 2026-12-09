// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The AWS-LC backend's TLS and certificate profile.

#![cfg(feature = "aws-lc")]

mod common;

use openshell_crypto::pki;
use rustls::NamedGroup;

fn server(cert: &pki::CertifiedKey) -> rustls::ServerConfig {
    openshell_crypto::tls::try_server_builder()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der().unwrap())
                .into(),
        )
        .unwrap()
}

fn roots(cert: &pki::CertifiedKey) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    roots
}

const SERVER_GROUPS: [NamedGroup; 3] = [
    NamedGroup::MLKEM1024,
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp384r1,
];
const CLIENT_GROUPS: [NamedGroup; 5] = [
    NamedGroup::MLKEM1024,
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp384r1,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
];

fn groups(provider: &rustls::crypto::CryptoProvider) -> Vec<NamedGroup> {
    provider.kx_groups.iter().map(|g| g.name()).collect()
}

fn suites(provider: &rustls::crypto::CryptoProvider) -> Vec<rustls::CipherSuite> {
    provider
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect()
}

/// A TLS 1.3 server with the profile's suite and only `group`, like GitHub's.
fn classical_server(cert: &pki::CertifiedKey, group: NamedGroup) -> rustls::ServerConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    provider.kx_groups.retain(|g| g.name() == group);
    rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der().unwrap())
                .into(),
        )
        .unwrap()
}

/// A TLS 1.3 client with the profile's suite and only `offered` groups.
fn client_offering(cert: &pki::CertifiedKey, offered: &[NamedGroup]) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    provider.kx_groups.retain(|g| offered.contains(&g.name()));
    assert_eq!(groups(&provider).len(), offered.len());
    rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(cert))
        .with_no_client_auth()
}

#[test]
fn provider_is_the_profile() {
    let provider = openshell_crypto::tls::provider();
    assert_eq!(
        suites(&provider),
        [rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]
    );
    assert_eq!(groups(&provider), SERVER_GROUPS);
}

#[test]
fn clients_add_the_classical_groups_last_and_servers_keep_the_profile() {
    let client = openshell_crypto::tls::client_provider();
    assert_eq!(
        suites(&client),
        [rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]
    );
    assert_eq!(groups(&client), CLIENT_GROUPS);
    assert_eq!(groups(&openshell_crypto::tls::provider()), SERVER_GROUPS);

    // The builders apply the split; the process default stays strict, since
    // servers built without an explicit provider take it.
    let cert = pki::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let builder = openshell_crypto::tls::try_client_builder()
        .unwrap()
        .with_root_certificates(roots(&cert))
        .with_no_client_auth();
    assert_eq!(groups(builder.crypto_provider()), CLIENT_GROUPS);
    assert_eq!(groups(server(&cert).crypto_provider()), SERVER_GROUPS);
    assert_eq!(
        groups(openshell_crypto::tls::ensure_default_provider()),
        SERVER_GROUPS
    );

    let https = openshell_crypto::tls::try_https_client_config([cert.cert.der().clone()]).unwrap();
    assert_eq!(groups(https.crypto_provider()), CLIENT_GROUPS);
    assert_eq!(https.alpn_protocols, [b"http/1.1".to_vec()]);
    let (client, _) = common::handshake(https, server(&cert), "localhost").unwrap();
    assert_eq!(
        openshell_crypto::tls::negotiated(&client)
            .unwrap()
            .group
            .as_deref(),
        Some("MLKEM1024")
    );
}

#[test]
fn client_reaches_a_classical_only_server_through_hello_retry() {
    let cert = pki::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    for (group, name) in [
        (NamedGroup::X25519, "X25519"),
        (NamedGroup::secp256r1, "secp256r1"),
    ] {
        let client = openshell_crypto::tls::try_client_builder()
            .unwrap()
            .with_root_certificates(roots(&cert))
            .with_no_client_auth();
        let (client, server) =
            common::handshake(client, classical_server(&cert, group), "localhost").unwrap();
        // The first key share is ML-KEM-1024; the server asks for its group.
        assert_eq!(
            client.handshake_kind(),
            Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
        );
        let connections: [&rustls::CommonState; 2] = [&client, &server];
        for connection in connections {
            let negotiated = openshell_crypto::tls::negotiated(connection).unwrap();
            assert_eq!(negotiated.version, "1.3");
            assert_eq!(negotiated.group.as_deref(), Some(name));
            assert_eq!(negotiated.cipher.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
        }
    }
}

#[test]
fn servers_refuse_clients_with_only_classical_groups() {
    let cert = pki::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    for offered in [
        &[NamedGroup::X25519][..],
        &[NamedGroup::secp256r1],
        &[NamedGroup::X25519, NamedGroup::secp256r1],
    ] {
        let error = common::handshake(client_offering(&cert, offered), server(&cert), "localhost")
            .unwrap_err();
        assert!(
            matches!(
                error,
                rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
            ),
            "{offered:?}: {error:?}"
        );
    }
}

#[test]
fn facade_connections_negotiate_the_profile_and_refuse_tls12() {
    let cert = pki::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let client = openshell_crypto::tls::try_client_builder()
        .unwrap()
        .with_root_certificates(roots(&cert))
        .with_no_client_auth();
    let (client, server_connection) =
        common::handshake(client, server(&cert), "localhost").unwrap();
    // The client's first key share is the server's first group: no retry.
    assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
    let connections: [&rustls::CommonState; 2] = [&client, &server_connection];
    for connection in connections {
        let negotiated = openshell_crypto::tls::negotiated(connection).unwrap();
        assert_eq!(negotiated.version, "1.3");
        assert_eq!(negotiated.group.as_deref(), Some("MLKEM1024"));
        assert_eq!(negotiated.cipher.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
    }

    // A peer offering only a classical group settles on secp384r1.
    let mut classical = openshell_crypto::tls::provider();
    classical
        .kx_groups
        .retain(|group| group.name() == NamedGroup::secp384r1);
    let client = rustls::ClientConfig::builder_with_provider(classical.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(&cert))
        .with_no_client_auth();
    let (client, _) = common::handshake(client, server(&cert), "localhost").unwrap();
    assert_eq!(
        openshell_crypto::tls::negotiated(&client)
            .unwrap()
            .group
            .as_deref(),
        Some("secp384r1")
    );

    // A TLS 1.2-only peer, or one without the profile's groups, is refused.
    let tls12 = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots(&cert))
    .with_no_client_auth();
    assert!(common::handshake(tls12, server(&cert), "localhost").is_err());
    let mut x25519 = rustls::crypto::aws_lc_rs::default_provider();
    x25519
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    let x25519 = rustls::ClientConfig::builder_with_provider(x25519.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots(&cert))
        .with_no_client_auth();
    assert!(common::handshake(x25519, server(&cert), "localhost").is_err());
}

#[test]
fn certificates_are_p384_with_bounded_lifetimes() {
    let cert = pki::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    assert_eq!(cert.key_pair.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
    let info = pki::inspect(cert.cert.der()).unwrap();
    assert!(info.follows_profile());
    let validity = info.not_after.duration_since(info.not_before).unwrap();
    assert_eq!(
        validity,
        pki::LEAF_LIFETIME.validity + pki::BACKDATE,
        "leaf validity"
    );

    let now = std::time::SystemTime::now();
    let days = |n: u64| std::time::Duration::from_hours(24 * n);
    assert!(!pki::LEAF_LIFETIME.renewal_due(&info, now));
    assert!(pki::LEAF_LIFETIME.renewal_due(&info, now + days(336)));
    assert!(!pki::LEAF_LIFETIME.renewal_due(&info, now + days(334)));
    // Not yet valid: before the backdated start.
    assert!(pki::LEAF_LIFETIME.renewal_due(&info, now - pki::BACKDATE - days(1)));

    let mut params = rcgen::CertificateParams::new(vec!["ca".to_string()]).unwrap();
    pki::CA_LIFETIME.apply_at(&mut params, now);
    let p256 = pki::generate_keypair_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let legacy = pki::self_signed(params, &p256).unwrap();
    let legacy = pki::inspect_pem(&legacy.pem()).unwrap();
    assert!(!legacy.profile_key && !legacy.profile_signature);
    assert!(!pki::CA_LIFETIME.renewal_due(&legacy, now));
    assert!(pki::CA_LIFETIME.renewal_due(&legacy, now + days(731)));
}
