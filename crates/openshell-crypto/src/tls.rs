// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Rustls adapter. Explicit configurations use this provider. Library callers
//! may retain an embedder's process default; that default is not attested here.
//!
//! The default builders allow TLS 1.3 only. The AWS-LC backend's provider is the
//! cryptography profile: `TLS_AES_256_GCM_SHA384` with `MLKEM1024`,
//! `X25519MLKEM768`, and `secp384r1`, in that order. Servers and the process
//! default accept only those groups. The client builders offer them first and
//! then `X25519` and `secp256r1`, for an outside server that has nothing else.

pub mod spiffe;

use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::CertificateDer;
use std::sync::{Arc, OnceLock};

/// The protocol versions of every first-party TLS configuration: TLS 1.3 only.
pub static PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// What one TLS connection negotiated, named for logs and queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol version, such as `1.3`.
    pub version: String,
    /// The IANA name of the key-exchange group, such as `MLKEM1024`. Absent
    /// when the connection resumed without a key exchange.
    pub group: Option<String>,
    /// The IANA name of the cipher suite, such as `TLS_AES_256_GCM_SHA384`.
    pub cipher: Option<String>,
}

/// Read the negotiated version, group, and suite once the handshake completed.
#[must_use]
pub fn negotiated(connection: &rustls::CommonState) -> Option<Negotiated> {
    let version = match connection.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => "1.3".to_string(),
        rustls::ProtocolVersion::TLSv1_2 => "1.2".to_string(),
        other => format!("{other:?}"),
    };
    Some(Negotiated {
        version,
        group: connection
            .negotiated_key_exchange_group()
            .map(|group| format!("{:?}", group.name())),
        cipher: connection.negotiated_cipher_suite().map(|suite| {
            let name = format!("{:?}", suite.suite());
            name.strip_prefix("TLS13_")
                .map_or_else(|| name.clone(), |rest| format!("TLS_{rest}"))
        }),
    })
}

/// Construct the application's TLS provider without changing the process default.
/// Servers and the process default use it.
#[must_use]
pub fn provider() -> CryptoProvider {
    crate::default_context().backend().tls_provider()
}

/// Construct the application's TLS provider for clients: [`provider`]'s groups
/// first, then the backend's classical groups for outside servers.
#[must_use]
pub fn client_provider() -> CryptoProvider {
    crate::default_context().backend().tls_client_provider()
}

/// Whether [`ensure_default_provider`] installed [`provider`] as the process
/// default, rather than finding one an embedder or dependency installed.
static INSTALLED_DEFAULT: OnceLock<bool> = OnceLock::new();

/// Ensure a provider is available, preserving a host application's existing choice.
///
/// Returns the actual installed provider, including when another thread wins the
/// installation race. Callers must not infer backend identity from this operation.
pub fn ensure_default_provider() -> &'static Arc<CryptoProvider> {
    INSTALLED_DEFAULT.get_or_init(|| {
        CryptoProvider::get_default().is_none() && provider().install_default().is_ok()
    });
    CryptoProvider::get_default().expect("a crypto provider was installed")
}

/// Verification algorithms for custom TLS certificate verifiers.
#[must_use]
pub fn signature_verification_algorithms() -> WebPkiSupportedAlgorithms {
    configuration_provider().signature_verification_algorithms
}

/// Load a TLS signing key through the selected provider's key adapter.
pub fn any_supported_signing_key(
    key: &rustls::pki_types::PrivateKeyDer<'_>,
) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
    configuration_provider()
        .key_provider
        .load_private_key(key.clone_key())
}

/// Provider for `OpenShell` configurations.
///
/// An explicitly selected context
/// wins even if a dependency initialized Rustls first. Otherwise retain an
/// embedder's installed provider, preserving the existing library contract.
#[must_use]
pub fn configuration_provider() -> Arc<CryptoProvider> {
    if crate::explicitly_selected() {
        Arc::new(provider())
    } else {
        ensure_default_provider().clone()
    }
}

/// Provider for `OpenShell` client configurations.
///
/// [`client_provider`] when a context was explicitly selected or this crate
/// installed the process default; otherwise the embedder's installed provider,
/// as [`configuration_provider`] preserves it. Its verification and key-loading
/// algorithms are the same as [`configuration_provider`]'s.
#[must_use]
pub fn client_configuration_provider() -> Arc<CryptoProvider> {
    if crate::explicitly_selected() {
        return Arc::new(client_provider());
    }
    let installed = ensure_default_provider();
    if INSTALLED_DEFAULT.get() == Some(&true) {
        Arc::new(client_provider())
    } else {
        installed.clone()
    }
}

/// Fallible TLS 1.3 client builder using [`client_configuration_provider`].
///
/// Returns a configuration error if the selected provider has no usable cipher
/// suites or key-exchange groups. Does not change providers or protocol policy.
pub fn try_client_builder()
-> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    try_client_builder_with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Fallible client builder preserving an explicit protocol-version policy.
pub fn try_client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(client_configuration_provider())
        .with_protocol_versions(versions)
}

/// A client configuration for an HTTPS library that takes a prepared one.
///
/// With reqwest's `use_preconfigured_tls`, a client reaches outside servers
/// with [`try_client_builder`]'s groups instead of the process default's. The
/// configuration trusts the platform's native roots and `extra_roots`, sends no
/// client certificate, and offers ALPN `http/1.1`.
///
/// Returns an error if the provider cannot build a configuration, an extra root
/// is invalid, or the platform has native roots of which none is usable.
pub fn try_https_client_config(
    extra_roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<rustls::ClientConfig, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    let found = native.certs.len();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if found > 0 && added == 0 {
        return Err(rustls::Error::General(
            "no usable native root certificates".to_string(),
        ));
    }
    for root in extra_roots {
        roots.add(root)?;
    }
    let mut config = try_client_builder()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Fallible TLS 1.3 server builder using the selected configuration provider.
///
/// Returns a configuration error if the selected provider has no usable cipher
/// suites or key-exchange groups. Does not change providers or protocol policy.
pub fn try_server_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    try_server_builder_with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Fallible server builder preserving an explicit protocol-version policy.
pub fn try_server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(configuration_provider())
        .with_protocol_versions(versions)
}

/// Compatibility client builder. Use [`try_client_builder`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the default protocol versions.
#[must_use]
pub fn client_builder() -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    client_builder_with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Compatibility client builder preserving an explicit protocol-version policy.
/// Prefer [`try_client_builder_with_protocol_versions`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the requested protocol versions.
#[must_use]
pub fn client_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    try_client_builder_with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}

/// Compatibility server builder. Use [`try_server_builder`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the default protocol versions.
#[must_use]
pub fn server_builder() -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    server_builder_with_protocol_versions(PROTOCOL_VERSIONS)
}

/// Compatibility server builder preserving an explicit protocol-version policy.
/// Prefer [`try_server_builder_with_protocol_versions`] in runtime code.
///
/// # Panics
/// Panics if the selected provider cannot support the requested protocol versions.
#[must_use]
pub fn server_builder_with_protocol_versions(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier> {
    try_server_builder_with_protocol_versions(versions)
        .expect("selected TLS provider must support the requested protocol versions")
}
