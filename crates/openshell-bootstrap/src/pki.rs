// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::jwt::{JwtKeyMaterial, generate_jwt_key};
use miette::{IntoDiagnostic, Result, WrapErr};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, KeyUsagePurpose, SanType, string::Ia5String,
};
use std::net::IpAddr;

/// All PEM-encoded materials produced by [`generate_pki`].
#[allow(clippy::struct_field_names)]
pub struct PkiBundle {
    pub ca_cert_pem: String,
    #[allow(dead_code)]
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    /// PKCS#8 PEM ML-DSA-87 private key for minting per-sandbox JWTs.
    pub jwt_signing_key_pem: String,
    /// SPKI PEM ML-DSA-87 public key, paired with `jwt_signing_key_pem`.
    pub jwt_public_key_pem: String,
    /// The public key's RFC 7638 thumbprint, the `kid` of every minted JWT.
    pub jwt_key_id: String,
}

/// Default SANs always included on the server certificate.
///
/// Covers the host aliases used by every supported runtime: Kubernetes service DNS,
/// `host.docker.internal` for Docker Desktop and rootless Docker on Linux,
/// and `host.containers.internal` for Podman containers reaching their host.
pub const DEFAULT_SERVER_SANS: &[&str] = &[
    "openshell",
    "openshell.openshell.svc",
    "openshell.openshell.svc.cluster.local",
    "localhost",
    "openshell.localhost",
    "*.openshell.localhost",
    "host.docker.internal",
    "host.containers.internal",
    "127.0.0.1",
    "::1",
];

/// Server and client certificates issued by the gateway CA.
pub struct LeafCertificates {
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

/// Generate a complete PKI bundle: CA, server cert, and client cert.
///
/// `extra_sans` are additional Subject Alternative Names to add to the server
/// certificate (e.g. the remote host's IP or hostname for remote deployments).
///
/// Every key is P-384 and every certificate expires: the CA after
/// [`openshell_crypto::pki::CA_LIFETIME`] and the server and client
/// certificates after [`openshell_crypto::pki::LEAF_LIFETIME`]. `generate-certs`
/// renews them before they expire.
pub fn generate_pki(extra_sans: &[String]) -> Result<PkiBundle> {
    // --- CA ---
    let ca_key = openshell_crypto::pki::generate_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate CA key")?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .into_diagnostic()
        .wrap_err("failed to create CA params")?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::OrganizationName, "openshell");
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "openshell-ca");
    openshell_crypto::pki::CA_LIFETIME.apply(&mut ca_params);

    let ca_cert = openshell_crypto::pki::self_signed(ca_params, &ca_key)
        .into_diagnostic()
        .wrap_err("failed to self-sign CA certificate")?;
    let ca_cert_pem = ca_cert.pem();
    let ca_key_pem = ca_key.serialize_pem().into_diagnostic()?;
    let leaves = issue_leaves_with(&ca_cert.into_issuer(ca_key), extra_sans)?;

    // --- JWT signing key (ML-DSA-87, used to mint per-sandbox identity tokens) ---
    let JwtKeyMaterial {
        signing_key_pem: jwt_signing_key_pem,
        public_key_pem: jwt_public_key_pem,
        kid: jwt_key_id,
    } = generate_jwt_key().wrap_err("failed to generate JWT signing key")?;

    Ok(PkiBundle {
        ca_cert_pem,
        ca_key_pem,
        server_cert_pem: leaves.server_cert_pem,
        server_key_pem: leaves.server_key_pem,
        client_cert_pem: leaves.client_cert_pem,
        client_key_pem: leaves.client_key_pem,
        jwt_signing_key_pem,
        jwt_public_key_pem,
        jwt_key_id,
    })
}

/// Issue fresh server and client certificates from an existing CA, keeping
/// the CA and therefore every client's trust in it.
pub fn issue_leaves(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    extra_sans: &[String],
) -> Result<LeafCertificates> {
    let ca_key = openshell_crypto::pki::KeyPair::from_pem(ca_key_pem)
        .into_diagnostic()
        .wrap_err("failed to import CA key")?;
    let issuer = openshell_crypto::pki::issuer_from_pem(ca_cert_pem, ca_key)
        .into_diagnostic()
        .wrap_err("failed to load CA certificate")?;
    issue_leaves_with(&issuer, extra_sans)
}

fn issue_leaves_with(
    issuer: &rcgen::Issuer<'_, openshell_crypto::pki::KeyPair>,
    extra_sans: &[String],
) -> Result<LeafCertificates> {
    // --- Server cert ---
    let server_key = openshell_crypto::pki::generate_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate server key")?;
    let server_sans = build_server_sans(extra_sans);
    let mut server_params = CertificateParams::new(Vec::<String>::new())
        .into_diagnostic()
        .wrap_err("failed to create server cert params")?;
    server_params.subject_alt_names = server_sans;
    server_params.use_authority_key_identifier_extension = true;
    server_params
        .distinguished_name
        .push(DnType::CommonName, "openshell-server");
    openshell_crypto::pki::LEAF_LIFETIME.apply(&mut server_params);

    let server_cert = openshell_crypto::pki::signed_by_issuer(server_params, &server_key, issuer)
        .into_diagnostic()
        .wrap_err("failed to sign server certificate")?;

    // --- User client cert (CLI only; sandboxes use bearer identity) ---
    let client_key = openshell_crypto::pki::generate_keypair()
        .into_diagnostic()
        .wrap_err("failed to generate client key")?;
    let mut client_params = CertificateParams::new(Vec::<String>::new())
        .into_diagnostic()
        .wrap_err("failed to create client cert params")?;
    client_params.use_authority_key_identifier_extension = true;
    client_params
        .distinguished_name
        .push(DnType::CommonName, "openshell-client");
    client_params
        .distinguished_name
        .push(DnType::OrganizationalUnitName, "openshell-user");
    openshell_crypto::pki::LEAF_LIFETIME.apply(&mut client_params);

    let client_cert = openshell_crypto::pki::signed_by_issuer(client_params, &client_key, issuer)
        .into_diagnostic()
        .wrap_err("failed to sign client certificate")?;

    Ok(LeafCertificates {
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem().into_diagnostic()?,
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem().into_diagnostic()?,
    })
}

/// Build the SAN list for the server certificate from defaults + extras.
fn build_server_sans(extra_sans: &[String]) -> Vec<SanType> {
    let mut sans = Vec::new();

    for s in DEFAULT_SERVER_SANS {
        add_san(&mut sans, s);
    }
    for s in extra_sans {
        add_san(&mut sans, s);
    }

    sans
}

/// Add a SAN, automatically choosing `IpAddress` or `DnsName` based on the value.
fn add_san(sans: &mut Vec<SanType>, value: &str) {
    if let Ok(ip) = value.parse::<IpAddr>() {
        sans.push(SanType::IpAddress(ip));
    } else if let Ok(dns) = Ia5String::try_from(value) {
        sans.push(SanType::DnsName(dns));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_pki_produces_valid_pem() {
        let bundle = generate_pki(&["10.0.0.1".to_string(), "myhost.example.com".to_string()])
            .expect("generate_pki failed");

        // All PEM strings should be non-empty and contain PEM markers
        assert!(bundle.ca_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.ca_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.server_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.server_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.client_cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(bundle.client_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.jwt_signing_key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(bundle.jwt_public_key_pem.contains("BEGIN PUBLIC KEY"));
        assert_eq!(bundle.jwt_key_id.len(), 43, "kid is an RFC 7638 thumbprint");
    }

    #[test]
    fn generate_pki_uses_p384_and_bounded_lifetimes() {
        use openshell_crypto::pki::{BACKDATE, CA_LIFETIME, LEAF_LIFETIME, inspect_pem};

        let bundle = generate_pki(&[]).expect("generate_pki failed");
        for (name, pem, lifetime) in [
            ("ca", &bundle.ca_cert_pem, CA_LIFETIME),
            ("server", &bundle.server_cert_pem, LEAF_LIFETIME),
            ("client", &bundle.client_cert_pem, LEAF_LIFETIME),
        ] {
            let info = inspect_pem(pem).expect("certificate");
            assert!(info.follows_profile(), "{name} must be P-384");
            assert_eq!(
                info.not_after.duration_since(info.not_before).unwrap(),
                lifetime.validity + BACKDATE,
                "{name} validity"
            );
        }
        for key in [
            &bundle.ca_key_pem,
            &bundle.server_key_pem,
            &bundle.client_key_pem,
        ] {
            let key = openshell_crypto::pki::KeyPair::from_pem(key).expect("key");
            assert_eq!(key.algorithm(), &rcgen::PKCS_ECDSA_P384_SHA384);
        }
    }

    #[test]
    fn issue_leaves_keeps_the_ca() {
        use rustls::client::danger::ServerCertVerifier as _;
        use x509_parser::pem::parse_x509_pem;

        let bundle = generate_pki(&[]).expect("generate_pki failed");
        let leaves = issue_leaves(&bundle.ca_cert_pem, &bundle.ca_key_pem, &[])
            .expect("issue_leaves failed");
        assert_ne!(leaves.server_cert_pem, bundle.server_cert_pem);
        let der = |pem: &str| -> rustls::pki_types::CertificateDer<'static> {
            parse_x509_pem(pem.as_bytes()).unwrap().1.contents.into()
        };
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der(&bundle.ca_cert_pem)).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            openshell_crypto::tls::configuration_provider(),
        )
        .build()
        .unwrap();
        verifier
            .verify_server_cert(
                &der(&leaves.server_cert_pem),
                &[],
                &rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .expect("reissued server certificate chains to the existing CA");
    }

    #[test]
    fn generate_pki_no_extra_sans() {
        let bundle = generate_pki(&[]).expect("generate_pki failed");
        assert!(bundle.server_cert_pem.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn generate_pki_emits_strict_verifier_extensions() {
        use x509_parser::pem::parse_x509_pem;
        use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};

        let bundle = generate_pki(&[]).expect("generate_pki failed");
        let parse = |pem: &str| -> Vec<u8> {
            parse_x509_pem(pem.as_bytes())
                .expect("valid PEM")
                .1
                .contents
        };
        let ca_der = parse(&bundle.ca_cert_pem);
        let ca = X509Certificate::from_der(&ca_der).expect("valid CA cert").1;
        let ca_key_usage = ca
            .key_usage()
            .expect("readable key usage")
            .expect("CA has a key usage extension");
        assert!(ca_key_usage.value.key_cert_sign());
        assert!(ca_key_usage.value.crl_sign());
        let ca_ski = ca
            .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .expect("readable SKI")
            .expect("CA has a Subject Key Identifier");

        for (name, pem) in [
            ("server", &bundle.server_cert_pem),
            ("client", &bundle.client_cert_pem),
        ] {
            let der = parse(pem);
            let cert = X509Certificate::from_der(&der).expect("valid leaf cert").1;
            let aki = cert
                .get_extension_unique(
                    &x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER,
                )
                .expect("readable AKI")
                .unwrap_or_else(|| panic!("{name} cert has no Authority Key Identifier"));
            let (
                ParsedExtension::AuthorityKeyIdentifier(aki),
                ParsedExtension::SubjectKeyIdentifier(ski),
            ) = (aki.parsed_extension(), ca_ski.parsed_extension())
            else {
                panic!("{name}: unexpected extension shapes");
            };
            let key_id = aki
                .key_identifier
                .as_ref()
                .unwrap_or_else(|| panic!("{name} AKI has no key identifier"));
            assert_eq!(key_id.0, ski.0, "{name} AKI must match the CA SKI");
        }
    }

    #[test]
    fn build_server_sans_includes_defaults_and_extras() {
        let extras = vec!["192.168.1.100".to_string(), "remote.host".to_string()];
        let sans = build_server_sans(&extras);

        // Should have all default SANs + 2 extras
        assert_eq!(sans.len(), DEFAULT_SERVER_SANS.len() + 2);
    }

    #[test]
    fn default_server_sans_include_local_container_hostnames() {
        assert!(DEFAULT_SERVER_SANS.contains(&"host.docker.internal"));
        assert!(DEFAULT_SERVER_SANS.contains(&"host.containers.internal"));
        assert!(DEFAULT_SERVER_SANS.contains(&"127.0.0.1"));
        assert!(DEFAULT_SERVER_SANS.contains(&"::1"));
    }
}
