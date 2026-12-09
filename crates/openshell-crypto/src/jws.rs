// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA-87 compact JWS for every token `OpenShell` issues and verifies itself.
//!
//! Tokens use JWS `alg` `ML-DSA-87` and keys are JWK `kty` `AKP` with `pub`
//! ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)). A key's `kid` is its
//! RFC 7638 thumbprint. The selected backend owns key generation, signing, and
//! signature verification; this module owns encodings and claim validation.
//!
//! Claim validation mirrors jsonwebtoken 10's `Validation` so a caller moving
//! from it keeps its required-claim, issuer, audience, expiry, and leeway rules.
//! jsonwebtoken cannot parse an `ML-DSA-87` header: read a header before
//! verification only with [`decode_header`], which does not interpret `alg`.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
pub use zeroize::Zeroizing;

/// The JWS `alg` and JWK `alg` of every token `OpenShell` signs (RFC 9964).
pub const ALGORITHM: &str = "ML-DSA-87";
/// The JWK `kty` of an ML-DSA key (RFC 9964 section 3).
pub const KEY_TYPE: &str = "AKP";
/// The raw ML-DSA-87 public key length, the JWK `pub`.
pub const PUBLIC_KEY_LEN: usize = 2592;

/// `id-ml-dsa-87` (2.16.840.1.101.3.4.3.19), RFC 9881.
const ML_DSA_87_OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// Errors carry no key material, token contents, or signature details.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    /// The key is not an ML-DSA-87 key in the expected encoding.
    #[error("not an ML-DSA-87 key")]
    InvalidKey,
    /// The token is not a compact JWS.
    #[error("not a compact JWS")]
    Malformed,
    /// The header is not `alg` `ML-DSA-87` with at most `kid` and `typ`.
    #[error("the JWS header is not alg ML-DSA-87 with at most kid and typ")]
    UnsupportedHeader,
    /// The header names another key.
    #[error("the JWS names another key")]
    KeyMismatch,
    /// The signature does not verify.
    #[error("the JWS signature does not verify")]
    Signature,
    /// The backend could not sign.
    #[error("signing failed")]
    Signing,
    /// The payload is not a JSON object of the expected claims.
    #[error("the JWS payload is not the expected claims")]
    Claims,
    /// The selected backend does not implement ML-DSA-87.
    #[error("the selected crypto backend does not implement ML-DSA-87")]
    Unsupported,
    /// A claim the validation requires is absent.
    #[error("required claim `{0}` is missing")]
    MissingClaim(String),
    /// A time claim is not a non-negative integer.
    #[error("claim `{0}` has an invalid format")]
    InvalidClaimFormat(String),
    /// `exp` is in the past, beyond the leeway.
    #[error("the token has expired")]
    Expired,
    /// `nbf` is in the future, beyond the leeway.
    #[error("the token is not yet valid")]
    Immature,
    /// `iss` is not an accepted issuer.
    #[error("the token issuer is invalid")]
    InvalidIssuer,
    /// `aud` does not name an accepted audience.
    #[error("the token audience is invalid")]
    InvalidAudience,
    /// `sub` is not the required subject.
    #[error("the token subject is invalid")]
    InvalidSubject,
}

/// A backend-owned ML-DSA-87 signing key.
pub trait Signer: Send + Sync {
    /// The raw 2,592-byte public key.
    fn public_key(&self) -> &[u8];
    /// The key's RFC 7638 thumbprint, written as the `kid` of every token.
    fn key_id(&self) -> &str;
    /// Sign `claims` as a compact JWS whose header is `alg`, this `kid`, and `typ`.
    fn sign(&self, typ: Option<&str>, claims: &Value) -> Result<String, JwsError>;
}

/// A backend-owned ML-DSA-87 verification key.
pub trait Verifier: Send + Sync {
    /// The raw 2,592-byte public key.
    fn public_key(&self) -> &[u8];
    /// The key's RFC 7638 thumbprint.
    fn key_id(&self) -> &str;
    /// Check the header (`alg` ML-DSA-87, at most `kid` and `typ`, a `kid`
    /// naming this key) and the signature, then return the payload bytes.
    fn verify(&self, token: &str) -> Result<Vec<u8>, JwsError>;
}

/// An ML-DSA-87 signing key owned by the selected backend.
#[derive(Clone)]
pub struct SigningKey {
    backend: Arc<dyn Signer>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Wrap an independently implemented key without selecting crypto.
    #[must_use]
    pub fn new(key: Box<dyn Signer>) -> Self {
        Self {
            backend: Arc::from(key),
        }
    }

    /// Generate a key through the selected backend, with its PKCS#8 document
    /// (RFC 9881 seed form).
    pub fn generate() -> Result<(Self, Zeroizing<Vec<u8>>), JwsError> {
        crate::default_context().backend().generate_jws_key()
    }

    /// Import an ML-DSA-87 PKCS#8 private key through the selected backend.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, JwsError> {
        crate::default_context().backend().import_jws_key(der)
    }

    /// Import an ML-DSA-87 PKCS#8 private key from a `PRIVATE KEY` PEM block.
    pub fn from_pkcs8_pem(pem_bytes: &[u8]) -> Result<Self, JwsError> {
        let block = pem::parse(pem_bytes).map_err(|_| JwsError::InvalidKey)?;
        if block.tag() != "PRIVATE KEY" {
            return Err(JwsError::InvalidKey);
        }
        let der = Zeroizing::new(block.into_contents());
        Self::from_pkcs8_der(&der)
    }

    /// The raw 2,592-byte public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.backend.public_key()
    }

    /// The key's RFC 7638 thumbprint, the `kid` of every token it signs.
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.backend.key_id()
    }

    /// The key as a verifier, through the selected backend.
    pub fn verifying_key(&self) -> Result<VerifyingKey, JwsError> {
        VerifyingKey::from_public_key(self.public_key())
    }

    /// Sign `claims` as a compact JWS whose header names this key and `typ`.
    pub fn sign<T: Serialize>(&self, typ: Option<&str>, claims: &T) -> Result<String, JwsError> {
        let claims = serde_json::to_value(claims).map_err(|_| JwsError::Signing)?;
        if !claims.is_object() {
            return Err(JwsError::Claims);
        }
        self.backend.sign(typ, &claims)
    }
}

/// An ML-DSA-87 verification key owned by the selected backend.
#[derive(Clone)]
pub struct VerifyingKey {
    backend: Arc<dyn Verifier>,
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifyingKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Wrap an independently implemented key without selecting crypto.
    #[must_use]
    pub fn new(key: Box<dyn Verifier>) -> Self {
        Self {
            backend: Arc::from(key),
        }
    }

    /// Admit a raw 2,592-byte ML-DSA-87 public key through the selected backend.
    pub fn from_public_key(public_key: &[u8]) -> Result<Self, JwsError> {
        if public_key.len() != PUBLIC_KEY_LEN {
            return Err(JwsError::InvalidKey);
        }
        crate::default_context()
            .backend()
            .jws_verifying_key(public_key)
    }

    /// Admit an ML-DSA-87 `SubjectPublicKeyInfo` (RFC 9881) in DER.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, JwsError> {
        use x509_parser::prelude::FromDer as _;
        let (rest, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(der)
            .map_err(|_| JwsError::InvalidKey)?;
        // RFC 9881: the algorithm identifier has no parameters.
        if !rest.is_empty()
            || spki.algorithm.algorithm.as_bytes() != ML_DSA_87_OID
            || spki.algorithm.parameters.is_some()
            || spki.subject_public_key.unused_bits != 0
        {
            return Err(JwsError::InvalidKey);
        }
        Self::from_public_key(spki.subject_public_key.data.as_ref())
    }

    /// Admit an ML-DSA-87 `PUBLIC KEY` PEM block.
    pub fn from_spki_pem(pem_bytes: &[u8]) -> Result<Self, JwsError> {
        let block = pem::parse(pem_bytes).map_err(|_| JwsError::InvalidKey)?;
        if block.tag() != "PUBLIC KEY" {
            return Err(JwsError::InvalidKey);
        }
        Self::from_spki_der(block.contents())
    }

    /// Admit an `AKP` JWK for `ML-DSA-87`. A `kid`, when present, must be the
    /// key's thumbprint.
    pub fn from_jwk(jwk: &Jwk) -> Result<Self, JwsError> {
        if jwk.kty != KEY_TYPE || jwk.alg != ALGORITHM {
            return Err(JwsError::InvalidKey);
        }
        let public_key = URL_SAFE_NO_PAD
            .decode(&jwk.public_key)
            .map_err(|_| JwsError::InvalidKey)?;
        let key = Self::from_public_key(&public_key)?;
        if jwk.kid.as_deref().is_some_and(|kid| kid != key.key_id()) {
            return Err(JwsError::KeyMismatch);
        }
        Ok(key)
    }

    /// The raw 2,592-byte public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.backend.public_key()
    }

    /// The key's RFC 7638 thumbprint.
    #[must_use]
    pub fn key_id(&self) -> &str {
        self.backend.key_id()
    }

    /// The public key as an `AKP` signature JWK named by its thumbprint.
    #[must_use]
    pub fn to_jwk(&self) -> Jwk {
        Jwk {
            kty: KEY_TYPE.to_string(),
            alg: ALGORITHM.to_string(),
            public_key: URL_SAFE_NO_PAD.encode(self.public_key()),
            kid: Some(self.key_id().to_string()),
            key_use: Some("sig".to_string()),
        }
    }

    /// The public key as an RFC 9881 `SubjectPublicKeyInfo` in DER.
    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        spki_der(self.public_key())
    }

    /// The public key as a `PUBLIC KEY` PEM block.
    #[must_use]
    pub fn spki_pem(&self) -> String {
        pem::encode_config(
            &pem::Pem::new("PUBLIC KEY", self.spki_der()),
            pem::EncodeConfig::new().set_line_ending(line_ending()),
        )
    }

    /// Check the header and signature and return the payload bytes. Claims are
    /// not validated; use [`Self::decode`] for tokens.
    pub fn verify(&self, token: &str) -> Result<Vec<u8>, JwsError> {
        self.backend.verify(token)
    }

    /// Check the header and signature, validate the registered claims, and
    /// deserialize the claims set.
    pub fn decode<T: DeserializeOwned>(
        &self,
        token: &str,
        validation: &Validation,
    ) -> Result<T, JwsError> {
        let Ok(Value::Object(claims)) = serde_json::from_slice(&self.verify(token)?) else {
            return Err(JwsError::Claims);
        };
        validation.validate(&claims, current_timestamp())?;
        serde_json::from_value(Value::Object(claims)).map_err(|_| JwsError::Claims)
    }
}

/// An `AKP` public JWK for `ML-DSA-87` (RFC 9964).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub alg: String,
    /// The raw public key, base64url without padding.
    #[serde(rename = "pub")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
}

/// A JOSE header read without verifying the token or interpreting `alg`.
///
/// Use it only to route a token or choose its key. jsonwebtoken's
/// `decode_header` rejects `ML-DSA-87`; this reader accepts any `alg` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

/// Read a compact JWS header with base64url and serde only.
pub fn decode_header(token: &str) -> Result<Header, JwsError> {
    let mut parts = token.split('.');
    let (Some(header), Some(_), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed);
    };
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| JwsError::Malformed)?;
    let Ok(Value::Object(header)) = serde_json::from_slice::<Value>(&header) else {
        return Err(JwsError::Malformed);
    };
    let string = |name: &str| match header.get(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(JwsError::Malformed),
    };
    Ok(Header {
        alg: string("alg")?.ok_or(JwsError::Malformed)?,
        kid: string("kid")?,
        typ: string("typ")?,
    })
}

/// Registered-claim checks with jsonwebtoken 10's semantics and defaults.
///
/// `exp` is required and checked with 60 seconds of leeway, `nbf` is unchecked,
/// and an `aud` claim is refused unless an accepted audience is configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validation {
    /// Claims among `exp`, `nbf`, `iss`, `aud` and `sub` that must be present.
    /// Other names are ignored, as in jsonwebtoken.
    pub required_spec_claims: BTreeSet<String>,
    /// Seconds of tolerance applied to `exp` and `nbf`.
    pub leeway: u64,
    pub validate_exp: bool,
    pub validate_nbf: bool,
    pub validate_aud: bool,
    pub aud: Option<BTreeSet<String>>,
    pub iss: Option<BTreeSet<String>>,
    pub sub: Option<String>,
}

impl Default for Validation {
    fn default() -> Self {
        Self {
            required_spec_claims: BTreeSet::from(["exp".to_string()]),
            leeway: 60,
            validate_exp: true,
            validate_nbf: false,
            validate_aud: true,
            aud: None,
            iss: None,
            sub: None,
        }
    }
}

impl Validation {
    /// The accepted audiences.
    pub fn set_audience<T: ToString>(&mut self, items: &[T]) {
        self.aud = Some(items.iter().map(ToString::to_string).collect());
    }

    /// The accepted issuers.
    pub fn set_issuer<T: ToString>(&mut self, items: &[T]) {
        self.iss = Some(items.iter().map(ToString::to_string).collect());
    }

    /// The registered claims that must be present.
    pub fn set_required_spec_claims<T: ToString>(&mut self, items: &[T]) {
        self.required_spec_claims = items.iter().map(ToString::to_string).collect();
    }

    /// Validate `claims` at `now` (seconds since the epoch).
    pub fn validate(&self, claims: &Map<String, Value>, now: u64) -> Result<(), JwsError> {
        let exp = numeric_date(claims.get("exp"));
        let nbf = numeric_date(claims.get("nbf"));
        let iss = strings(claims.get("iss"));
        let aud = strings(claims.get("aud"));
        let sub = match claims.get("sub") {
            None | Some(Value::Null) => TryParse::NotPresent,
            Some(Value::String(value)) => TryParse::Parsed(value.as_str()),
            Some(_) => TryParse::FailedToParse,
        };
        for claim in &self.required_spec_claims {
            let present = match claim.as_str() {
                "exp" => matches!(exp, TryParse::Parsed(_)),
                "nbf" => matches!(nbf, TryParse::Parsed(_)),
                "iss" => matches!(iss, TryParse::Parsed(_)),
                "aud" => matches!(aud, TryParse::Parsed(_)),
                "sub" => matches!(sub, TryParse::Parsed(_)),
                _ => continue,
            };
            if !present {
                return Err(JwsError::MissingClaim(claim.clone()));
            }
        }
        if self.validate_exp || self.validate_nbf {
            if self.validate_exp && matches!(exp, TryParse::FailedToParse) {
                return Err(JwsError::InvalidClaimFormat("exp".to_string()));
            }
            if self.validate_nbf && matches!(nbf, TryParse::FailedToParse) {
                return Err(JwsError::InvalidClaimFormat("nbf".to_string()));
            }
            if let TryParse::Parsed(exp) = exp
                && self.validate_exp
                && exp < now.saturating_sub(self.leeway)
            {
                return Err(JwsError::Expired);
            }
            if let TryParse::Parsed(nbf) = nbf
                && self.validate_nbf
                && nbf > now.saturating_add(self.leeway)
            {
                return Err(JwsError::Immature);
            }
        }
        if let (TryParse::Parsed(sub), Some(expected)) = (&sub, self.sub.as_deref())
            && *sub != expected
        {
            return Err(JwsError::InvalidSubject);
        }
        if let (TryParse::Parsed(iss), Some(accepted)) = (&iss, &self.iss)
            && !iss.intersects(accepted)
        {
            return Err(JwsError::InvalidIssuer);
        }
        if !self.validate_aud {
            return Ok(());
        }
        // RFC 7519 section 4.1.3: a principal not named by a present `aud`
        // must reject the token.
        match (&aud, &self.aud) {
            (TryParse::Parsed(Strings::Multiple(values)), None) if values.is_empty() => Ok(()),
            (TryParse::Parsed(_), None) => Err(JwsError::InvalidAudience),
            (TryParse::Parsed(aud), Some(accepted)) if !aud.intersects(accepted) => {
                Err(JwsError::InvalidAudience)
            }
            _ => Ok(()),
        }
    }
}

/// A claim as jsonwebtoken reads it: absent, parsed, or present but malformed.
enum TryParse<T> {
    Parsed(T),
    FailedToParse,
    NotPresent,
}

/// `iss` and `aud`: one string or an array of strings.
enum Strings<'a> {
    Single(&'a str),
    Multiple(BTreeSet<&'a str>),
}

impl Strings<'_> {
    fn intersects(&self, accepted: &BTreeSet<String>) -> bool {
        match self {
            Self::Single(value) => accepted.contains(*value),
            Self::Multiple(values) => values.iter().any(|value| accepted.contains(*value)),
        }
    }
}

fn strings(value: Option<&Value>) -> TryParse<Strings<'_>> {
    match value {
        None | Some(Value::Null) => TryParse::NotPresent,
        Some(Value::String(value)) => TryParse::Parsed(Strings::Single(value)),
        Some(Value::Array(values)) => values
            .iter()
            .map(Value::as_str)
            .collect::<Option<BTreeSet<_>>>()
            .map_or(TryParse::FailedToParse, |values| {
                TryParse::Parsed(Strings::Multiple(values))
            }),
        Some(_) => TryParse::FailedToParse,
    }
}

/// A JWT `NumericDate` as jsonwebtoken reads it: a non-negative integer, or a
/// finite non-negative float rounded to the nearest second. A present `null`
/// is malformed rather than absent.
fn numeric_date(value: Option<&Value>) -> TryParse<u64> {
    /// 2^64, the first float that no longer fits in a `u64`.
    const U64_LIMIT: f64 = 18_446_744_073_709_551_616.0;
    let Some(value) = value else {
        return TryParse::NotPresent;
    };
    let parsed = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|float| float.is_finite() && *float >= 0.0 && *float < U64_LIMIT)
            .map(|float| {
                #[allow(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "a finite, non-negative NumericDate below u64::MAX rounds as jsonwebtoken does"
                )]
                let seconds = float.round() as u64;
                seconds
            })
    });
    parsed.map_or(TryParse::FailedToParse, TryParse::Parsed)
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// The RFC 9881 `SubjectPublicKeyInfo` DER of a raw ML-DSA-87 public key.
#[must_use]
pub fn spki_der(public_key: &[u8]) -> Vec<u8> {
    fn length(len: usize, out: &mut Vec<u8>) {
        match len {
            0..=0x7f => out.push(u8::try_from(len).unwrap_or_default()),
            0x80..=0xff => out.extend([0x81, u8::try_from(len).unwrap_or_default()]),
            _ => out.extend(
                std::iter::once(0x82).chain(u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes()),
            ),
        }
    }
    let mut algorithm = vec![0x06, 0x09];
    algorithm.extend(ML_DSA_87_OID);
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(public_key);
    let mut body = vec![0x30];
    length(algorithm.len(), &mut body);
    body.extend(algorithm);
    body.push(0x03);
    length(bit_string.len(), &mut body);
    body.extend(bit_string);
    let mut der = vec![0x30];
    length(body.len(), &mut der);
    der.extend(body);
    der
}

/// A PKCS#8 document as a `PRIVATE KEY` PEM block.
#[must_use]
pub fn pkcs8_pem(der: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(pem::encode_config(
        &pem::Pem::new("PRIVATE KEY", der.to_vec()),
        pem::EncodeConfig::new().set_line_ending(line_ending()),
    ))
}

fn line_ending() -> pem::LineEnding {
    if cfg!(target_family = "windows") {
        pem::LineEnding::CRLF
    } else {
        pem::LineEnding::LF
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn header_is_read_without_interpreting_the_algorithm() {
        let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let token = format!(
            "{}.{}.sig",
            encode(json!({"alg": ALGORITHM, "kid": "k", "typ": "t", "x": 1})),
            encode(json!({}))
        );
        assert_eq!(
            decode_header(&token).unwrap(),
            Header {
                alg: ALGORITHM.to_string(),
                kid: Some("k".to_string()),
                typ: Some("t".to_string())
            }
        );
        for malformed in [
            "a.b".to_string(),
            "a.b.c.d".to_string(),
            format!("{}.e30.", encode(json!({"kid": "k"}))),
            format!("{}.e30.", encode(json!({"alg": 1}))),
            format!("{}.e30.", encode(json!(["alg"]))),
        ] {
            assert_eq!(decode_header(&malformed), Err(JwsError::Malformed));
        }
    }

    #[test]
    fn validation_matches_jsonwebtoken_semantics() {
        let mut validation = Validation::default();
        validation.set_issuer(&["gateway"]);
        validation.set_audience(&["sandbox"]);
        validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
        let valid = json!({"iss": "gateway", "aud": "sandbox", "sub": "s", "exp": 1_000});
        validation.validate(&claims(valid.clone()), 1_000).unwrap();
        // 60 seconds of default leeway after expiry.
        validation.validate(&claims(valid.clone()), 1_060).unwrap();
        assert_eq!(
            validation.validate(&claims(valid.clone()), 1_061),
            Err(JwsError::Expired)
        );
        let mut array = valid.clone();
        array["aud"] = json!(["other", "sandbox"]);
        validation.validate(&claims(array), 1_000).unwrap();
        for (change, error) in [
            (json!({"iss": "other"}), JwsError::InvalidIssuer),
            (json!({"aud": "other"}), JwsError::InvalidAudience),
            (
                json!({"exp": "soon"}),
                JwsError::MissingClaim("exp".to_string()),
            ),
            (
                json!({"exp": null}),
                JwsError::MissingClaim("exp".to_string()),
            ),
            (
                json!({"sub": null}),
                JwsError::MissingClaim("sub".to_string()),
            ),
        ] {
            let mut changed = valid.clone();
            for (name, value) in change.as_object().unwrap() {
                changed[name] = value.clone();
            }
            assert_eq!(validation.validate(&claims(changed), 1_000), Err(error));
        }
        // An audience claim is refused when no audience is accepted.
        let mut untargeted = Validation::default();
        untargeted.set_required_spec_claims::<&str>(&[]);
        assert_eq!(
            untargeted.validate(&claims(json!({"aud": "x"})), 0),
            Err(JwsError::InvalidAudience)
        );
        untargeted.validate(&claims(json!({"aud": []})), 0).unwrap();
        untargeted.validate_aud = false;
        untargeted
            .validate(&claims(json!({"aud": "x"})), 0)
            .unwrap();
        // A malformed `exp` is a format error only when it is validated.
        untargeted.validate_exp = false;
        untargeted
            .validate(&claims(json!({"exp": "x"})), 0)
            .unwrap();
        untargeted.validate_exp = true;
        assert_eq!(
            untargeted.validate(&claims(json!({"exp": "x"})), 0),
            Err(JwsError::InvalidClaimFormat("exp".to_string()))
        );
        untargeted.validate_nbf = true;
        untargeted.leeway = 0;
        assert_eq!(
            untargeted.validate(&claims(json!({"nbf": 11})), 10),
            Err(JwsError::Immature)
        );
    }

    #[test]
    fn spki_encoding_is_the_rfc_9881_layout() {
        let der = spki_der(&[7; PUBLIC_KEY_LEN]);
        assert_eq!(der.len(), 2614);
        assert_eq!(
            &der[..22],
            &[
                0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
                0x04, 0x03, 0x13, 0x03, 0x82, 0x0a, 0x21, 0x00
            ]
        );
    }
}
