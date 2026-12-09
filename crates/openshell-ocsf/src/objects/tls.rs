// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! OCSF `tls` object.

use serde::{Deserialize, Serialize};

/// OCSF Transport Layer Security (TLS) object.
///
/// OCSF 1.8.0 has no attribute for the key-exchange group; events carry it
/// under `unmapped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    /// Negotiated protocol version, such as `1.3`. Required by the OCSF schema.
    pub version: String,

    /// Negotiated cipher suite IANA name, such as `TLS_AES_256_GCM_SHA384`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,

    /// Server name the client requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

impl Tls {
    /// A TLS object for a negotiated version.
    #[must_use]
    pub fn new(version: impl Into<String>) -> Self {
        Self {
            version: version.into(),
            cipher: None,
            sni: None,
        }
    }

    /// Set the negotiated cipher suite.
    #[must_use]
    pub fn with_cipher(mut self, cipher: impl Into<String>) -> Self {
        self.cipher = Some(cipher.into());
        self
    }

    /// Set the requested server name.
    #[must_use]
    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_omits_unset_fields() {
        let tls = Tls::new("1.3");
        assert_eq!(
            serde_json::to_value(&tls).unwrap(),
            serde_json::json!({"version": "1.3"})
        );
        let tls = tls
            .with_cipher("TLS_AES_256_GCM_SHA384")
            .with_sni("api.example.com");
        assert_eq!(
            serde_json::to_value(&tls).unwrap(),
            serde_json::json!({
                "version": "1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "sni": "api.example.com",
            })
        );
    }
}
