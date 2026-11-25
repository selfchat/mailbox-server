//! Signed requests: how a device proves who it is to a server.
//!
//! The device sends its certificate (signed by its identity) and signs the
//! method, path, a timestamp and the SHA-256 of the body with its device key.
//! No passwords or sessions for mailbox servers.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use sha2::{Digest, Sha256};

use crate::identity::{DeviceCert, DeviceKey};

pub const HEADER_CERT: &str = "x-selfchat-cert";
pub const HEADER_TIME: &str = "x-selfchat-time";
pub const HEADER_SIG: &str = "x-selfchat-sig";

/// How far a request's clock may drift from the server's, in milliseconds.
pub const MAX_SKEW_MS: i64 = 5 * 60 * 1000;

/// Stands in for the body hash when the body is verified another way, such
/// as a blob upload whose path already names its BLAKE3 hash.
pub const UNSIGNED_BODY: &str = "unsigned-body";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub cert: String,
    pub time: String,
    pub sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("This request isn't signed.")]
    Missing,
    #[error("This device's certificate isn't valid.")]
    BadCert,
    #[error("This device's clock is too far off. Check the date and time.")]
    ClockSkew,
    #[error("This request's signature doesn't match.")]
    BadSignature,
}

pub fn body_digest(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

fn signing_bytes(method: &str, path: &str, time: i64, body_digest: &str) -> Vec<u8> {
    format!("selfchat/request/v1\n{}\n{path}\n{time}\n{body_digest}", method.to_ascii_uppercase()).into_bytes()
}

/// Signs a request. `body_digest` is [`body_digest`] of the body, or
/// [`UNSIGNED_BODY`].
pub fn sign(device: &DeviceKey, cert: &DeviceCert, method: &str, path: &str, time: i64, body_digest: &str) -> SignedHeaders {
    let sig = device.sign(&signing_bytes(method, path, time, body_digest));
    SignedHeaders {
        cert: B64.encode(serde_json::to_vec(cert).expect("cert serializes")),
        time: time.to_string(),
        sig: B64.encode(sig.to_bytes()),
    }
}

/// Checks a signed request and returns the device's certificate.
pub fn verify(
    headers: Option<SignedHeaders>,
    method: &str,
    path: &str,
    body_digest: &str,
    now: i64,
) -> Result<DeviceCert, AuthError> {
    let h = headers.ok_or(AuthError::Missing)?;
    let cert_json = B64.decode(&h.cert).map_err(|_| AuthError::BadCert)?;
    let cert: DeviceCert = serde_json::from_slice(&cert_json).map_err(|_| AuthError::BadCert)?;
    if !cert.verify() {
        return Err(AuthError::BadCert);
    }
    let time: i64 = h.time.parse().map_err(|_| AuthError::BadSignature)?;
    if (now - time).abs() > MAX_SKEW_MS {
        return Err(AuthError::ClockSkew);
    }
    let vk = cert
        .device_id()
        .and_then(|d| d.verifying_key())
        .ok_or(AuthError::BadCert)?;
    let sig = B64.decode(&h.sig).map_err(|_| AuthError::BadSignature)?;
    let sig = Signature::from_slice(&sig).map_err(|_| AuthError::BadSignature)?;
    vk.verify(&signing_bytes(method, path, time, body_digest), &sig)
        .map_err(|_| AuthError::BadSignature)?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    fn setup() -> (DeviceKey, DeviceCert) {
        let id = RecoveryWords::generate().identity();
        let dev = DeviceKey::generate();
        let cert = id.certify(&dev, 1);
        (dev, cert)
    }

    #[test]
    fn signed_request_verifies() {
        let (dev, cert) = setup();
        let d = body_digest(b"{}");
        let h = sign(&dev, &cert, "post", "/v1/mailbox/ack", 1_000_000, &d);
        let got = verify(Some(h), "POST", "/v1/mailbox/ack", &d, 1_000_500).unwrap();
        assert_eq!(got, cert);
    }

    #[test]
    fn rejects_changes_skew_and_wrong_device() {
        let (dev, cert) = setup();
        let d = body_digest(b"{}");
        let h = sign(&dev, &cert, "POST", "/v1/a", 1_000_000, &d);
        assert_eq!(verify(Some(h.clone()), "POST", "/v1/b", &d, 1_000_000), Err(AuthError::BadSignature));
        assert_eq!(verify(Some(h.clone()), "POST", "/v1/a", &body_digest(b"x"), 1_000_000), Err(AuthError::BadSignature));
        assert_eq!(verify(Some(h), "POST", "/v1/a", &d, 1_000_000 + MAX_SKEW_MS + 1), Err(AuthError::ClockSkew));
        // A key that isn't the certified device can't sign for it.
        let h = sign(&DeviceKey::generate(), &cert, "POST", "/v1/a", 1, &d);
        assert_eq!(verify(Some(h), "POST", "/v1/a", &d, 1), Err(AuthError::BadSignature));
        assert_eq!(verify(None, "POST", "/v1/a", &d, 1), Err(AuthError::Missing));
    }
}
