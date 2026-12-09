// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA-87 JWS through the default AWS-LC backend.

#![cfg(feature = "aws-lc")]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openshell_crypto::jws::{
    self, ALGORITHM, JwsError, KEY_TYPE, PUBLIC_KEY_LEN, SigningKey, Validation, VerifyingKey,
};
use serde_json::{Value, json};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn validation() -> Validation {
    let mut validation = Validation::default();
    validation.set_issuer(&["gateway"]);
    validation.set_audience(&["sandbox"]);
    validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
    validation
}

fn claims(exp: u64) -> Value {
    json!({"iss": "gateway", "aud": "sandbox", "sub": "s-1", "exp": exp})
}

fn segment(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

#[test]
fn tokens_sign_and_verify_with_the_profile_header() {
    let (key, pkcs8) = SigningKey::generate().unwrap();
    assert_eq!(key.public_key().len(), PUBLIC_KEY_LEN);
    let token = key
        .sign(Some("openshell-test+jwt"), &claims(now() + 60))
        .unwrap();

    let header = jws::decode_header(&token).unwrap();
    assert_eq!(header.alg, ALGORITHM);
    assert_eq!(header.kid.as_deref(), Some(key.key_id()));
    assert_eq!(header.typ.as_deref(), Some("openshell-test+jwt"));

    let verifying = key.verifying_key().unwrap();
    let decoded: Value = verifying.decode(&token, &validation()).unwrap();
    assert_eq!(decoded["sub"], "s-1");

    // The PKCS#8 export, the PEM form, the SPKI, and the JWK name one key.
    let imported = SigningKey::from_pkcs8_pem(jws::pkcs8_pem(&pkcs8).as_bytes()).unwrap();
    assert_eq!(imported.key_id(), key.key_id());
    let from_spki = VerifyingKey::from_spki_pem(verifying.spki_pem().as_bytes()).unwrap();
    assert_eq!(from_spki.key_id(), key.key_id());
    let jwk = verifying.to_jwk();
    assert_eq!(jwk.kty, KEY_TYPE);
    assert_eq!(jwk.alg, ALGORITHM);
    assert_eq!(jwk.kid.as_deref(), Some(key.key_id()));
    let served = serde_json::to_value(&jwk).unwrap();
    assert!(served.get("pub").is_some());
    assert!(served.get("x").is_none() && served.get("crv").is_none());
    let from_jwk = VerifyingKey::from_jwk(&jwk).unwrap();
    let _: Value = from_jwk.decode(&token, &validation()).unwrap();
}

#[test]
fn verification_refuses_tampering_other_keys_and_expiry() {
    let (key, _) = SigningKey::generate().unwrap();
    let (other, _) = SigningKey::generate().unwrap();
    let verifying = key.verifying_key().unwrap();
    let token = key.sign(None, &claims(now() + 60)).unwrap();
    let (header, rest) = token.split_once('.').unwrap();
    let (_, signature) = rest.split_once('.').unwrap();

    let mut forged = claims(now() + 60);
    forged["sub"] = json!("s-2");
    let tampered = format!("{header}.{}.{signature}", segment(&forged));
    assert_eq!(
        verifying.decode::<Value>(&tampered, &validation()),
        Err(JwsError::Signature)
    );

    let foreign = other.sign(None, &claims(now() + 60)).unwrap();
    assert_eq!(
        verifying.decode::<Value>(&foreign, &validation()),
        Err(JwsError::KeyMismatch)
    );
    // Another key's signature under a header naming this key.
    let (_, foreign_rest) = foreign.split_once('.').unwrap();
    assert_eq!(
        verifying.decode::<Value>(&format!("{header}.{foreign_rest}"), &validation()),
        Err(JwsError::Signature)
    );

    let expired = key.sign(None, &claims(now() - 120)).unwrap();
    assert_eq!(
        verifying.decode::<Value>(&expired, &validation()),
        Err(JwsError::Expired)
    );
}

#[test]
fn verification_refuses_classical_and_unexpected_headers() {
    let (key, _) = SigningKey::generate().unwrap();
    let verifying = key.verifying_key().unwrap();
    let token = key.sign(None, &claims(now() + 60)).unwrap();
    let (_, rest) = token.split_once('.').unwrap();
    for header in [
        json!({"alg": "EdDSA", "kid": key.key_id()}),
        json!({"alg": "ES256", "kid": key.key_id()}),
        json!({"alg": "HS256", "kid": key.key_id()}),
        json!({"alg": "none", "kid": key.key_id()}),
        json!({"alg": ALGORITHM, "kid": key.key_id(), "jwk": {}}),
    ] {
        let swapped = format!("{}.{rest}", segment(&header));
        assert_eq!(
            verifying.decode::<Value>(&swapped, &validation()),
            Err(JwsError::UnsupportedHeader),
            "{header}"
        );
        // The pre-verification peek still reads the header.
        assert_eq!(
            jws::decode_header(&swapped).unwrap().alg,
            header["alg"].as_str().unwrap()
        );
    }
}

#[test]
fn keys_refuse_other_algorithms_and_mismatched_identifiers() {
    let p384 = openshell_crypto::pki::generate_keypair().unwrap();
    assert_eq!(
        SigningKey::from_pkcs8_der(&p384.serialize_der().unwrap()).unwrap_err(),
        JwsError::InvalidKey
    );
    assert_eq!(
        VerifyingKey::from_spki_der(&p384.public_key_der()).unwrap_err(),
        JwsError::InvalidKey
    );
    assert_eq!(
        VerifyingKey::from_public_key(&[0; 32]).unwrap_err(),
        JwsError::InvalidKey
    );
    let (key, _) = SigningKey::generate().unwrap();
    let (other, _) = SigningKey::generate().unwrap();
    let mut jwk = key.verifying_key().unwrap().to_jwk();
    jwk.kid = Some(other.key_id().to_string());
    assert_eq!(
        VerifyingKey::from_jwk(&jwk).unwrap_err(),
        JwsError::KeyMismatch
    );
    let mut okp = key.verifying_key().unwrap().to_jwk();
    okp.kty = "OKP".to_string();
    assert_eq!(
        VerifyingKey::from_jwk(&okp).unwrap_err(),
        JwsError::InvalidKey
    );
}
