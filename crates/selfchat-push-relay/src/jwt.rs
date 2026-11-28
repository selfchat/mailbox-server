//! Signed tokens for Google (RS256) and Apple (ES256), made with ring.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256};

/// The bytes inside a `-----BEGIN ...-----` block.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
    STANDARD.decode(body).map_err(|_| "the key isn't a valid PEM file".to_string())
}

pub fn rsa_key(pem: &str) -> Result<RsaKeyPair, String> {
    RsaKeyPair::from_pkcs8(&pem_to_der(pem)?).map_err(|_| "the private key isn't a valid RSA key (PKCS#8)".to_string())
}

pub fn ec_key(pem: &str) -> Result<EcdsaKeyPair, String> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pem_to_der(pem)?, &SystemRandom::new())
        .map_err(|_| "the private key isn't a valid P-256 key (PKCS#8)".to_string())
}

fn encode_part(v: &serde_json::Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("json"))
}

/// `header.claims.signature`, signed with RSA and SHA-256.
pub fn sign_rs256(key: &RsaKeyPair, header: &serde_json::Value, claims: &serde_json::Value) -> Result<String, String> {
    let input = format!("{}.{}", encode_part(header), encode_part(claims));
    let mut sig = vec![0u8; key.public().modulus_len()];
    key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig).map_err(|_| "couldn't sign".to_string())?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// `header.claims.signature`, signed with ECDSA P-256 and SHA-256.
pub fn sign_es256(key: &EcdsaKeyPair, header: &serde_json::Value, claims: &serde_json::Value) -> Result<String, String> {
    let input = format!("{}.{}", encode_part(header), encode_part(claims));
    let sig = key.sign(&SystemRandom::new(), input.as_bytes()).map_err(|_| "couldn't sign".to_string())?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref())))
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
