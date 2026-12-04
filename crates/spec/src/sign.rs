//! Ed25519 signing for audit events and anchors.
//!
//! The hash chain proves a file is internally consistent. It does not prove
//! *who* wrote it: anyone who can rewrite the whole file can recompute every
//! hash. A signature changes that — the private key is not in the file, so a
//! rewritten chain no longer verifies.
//!
//! Two rules this module refuses to bend:
//!
//! 1. The signature covers the event's `hash`, and the hash covers the body
//!    *excluding* both `hash` and `sig`. Signing something that includes its
//!    own signature is a bootstrapping bug waiting to happen.
//! 2. Verification needs only the public key, the events, and the anchor file.
//!    No call to the platform, no database, no "trust us" step.

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

/// Deterministic key used by tests and `--key demo`. Never use in production.
pub const DEMO_SEED: [u8; 32] = [7u8; 32];

#[derive(Clone)]
pub struct KeyPair {
    signing: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut rng = rand_core::OsRng;
        Self {
            signing: SigningKey::generate(&mut rng),
        }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    pub fn demo() -> Self {
        Self::from_seed(&DEMO_SEED)
    }

    pub fn from_hex(hex: &str) -> Result<Self, String> {
        let bytes = decode_hex(hex)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("secret key must be 32 bytes, got {}", bytes.len()))?;
        Ok(Self::from_seed(&arr))
    }

    pub fn secret_hex(&self) -> String {
        encode_hex(&self.signing.to_bytes())
    }

    pub fn public_hex(&self) -> String {
        encode_hex(self.signing.verifying_key().as_bytes())
    }

    pub fn sign_bytes(&self, msg: &[u8]) -> String {
        encode_hex(&self.signing.sign(msg).to_bytes())
    }
}

pub fn verify_bytes(public_hex: &str, msg: &[u8], signature_hex: &str) -> Result<(), String> {
    let pk = decode_hex(public_hex)?;
    let pk: [u8; 32] = pk
        .as_slice()
        .try_into()
        .map_err(|_| "public key must be 32 bytes".to_string())?;
    let key = VerifyingKey::from_bytes(&pk).map_err(|e| format!("bad public key: {e}"))?;

    let sig = decode_hex(signature_hex)?;
    let sig: [u8; 64] = sig
        .as_slice()
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig);

    key.verify(msg, &sig)
        .map_err(|_| "signature does not match the public key".to_string())
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err("hex string has odd length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("bad hex: {e}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = KeyPair::demo();
        let msg = b"sha256:deadbeef";
        let sig = kp.sign_bytes(msg);
        assert_eq!(verify_bytes(&kp.public_hex(), msg, &sig), Ok(()));
    }

    #[test]
    fn a_different_message_fails() {
        let kp = KeyPair::demo();
        let sig = kp.sign_bytes(b"one");
        assert!(verify_bytes(&kp.public_hex(), b"two", &sig).is_err());
    }

    #[test]
    fn a_different_key_fails() {
        let a = KeyPair::demo();
        let b = KeyPair::generate();
        let sig = a.sign_bytes(b"payload");
        assert!(verify_bytes(&b.public_hex(), b"payload", &sig).is_err());
    }

    #[test]
    fn hex_roundtrip() {
        let kp = KeyPair::from_seed(&[9u8; 32]);
        let again = KeyPair::from_hex(&kp.secret_hex()).unwrap();
        assert_eq!(kp.public_hex(), again.public_hex());
    }
}
