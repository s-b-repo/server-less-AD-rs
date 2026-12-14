//! ML-DSA-65 (FIPS 204) sign/verify over raw messages, replacing the Python
//! `openssl pkeyutl -rawin` subprocess with an in-process RustCrypto crate.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha256};
use std::fmt;

/// A verifiable ML-DSA-65 signature (3309 bytes for the -65 parameter set).
pub type Signature = [u8; ml_dsa_65::SIG_LEN];

/// Public key bytes length.
pub const PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
/// Secret key bytes length.
pub const SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;

/// An ML-DSA-65 signing key, with its serialized bytes cached for export.
pub struct SigningKey {
    key: ml_dsa_65::PrivateKey,
    bytes: Vec<u8>,
}

/// An ML-DSA-65 verification key.
#[derive(Clone)]
pub struct VerificationKey {
    key: ml_dsa_65::PublicKey,
    bytes: Vec<u8>,
}

fn exact_array<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], String> {
    if bytes.len() != N {
        return Err(format!("{what} must be exactly {N} bytes, got {}", bytes.len()));
    }
    let mut array = [0u8; N];
    array.copy_from_slice(bytes);
    Ok(array)
}

impl SigningKey {
    /// Generate a fresh key pair with the OS RNG.
    pub fn generate() -> Result<Self, String> {
        let (_public, private) = ml_dsa_65::KG::try_keygen().map_err(|e| e.to_string())?;
        let bytes = private.into_bytes().to_vec();
        // Re-parse so the stored key type stays canonical.
        let key = ml_dsa_65::PrivateKey::try_from_bytes(
            exact_array::<SECRET_KEY_LEN>(&bytes, "secret key")?,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { key, bytes })
    }

    /// Load from serialized secret-key bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let key = ml_dsa_65::PrivateKey::try_from_bytes(exact_array::<SECRET_KEY_LEN>(bytes, "secret key")?)
            .map_err(|e| e.to_string())?;
        Ok(Self { key, bytes: bytes.to_vec() })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// The matching verification key.
    pub fn verification_key(&self) -> VerificationKey {
        let bytes = self.key.get_public_key().into_bytes().to_vec();
        let key = ml_dsa_65::PublicKey::try_from_bytes(exact_array::<PUBLIC_KEY_LEN>(&bytes, "public key").expect("generated"))
            .expect("generated");
        VerificationKey { key, bytes }
    }

    /// Sign a raw message (context is empty, as in the Python `pkeyutl -rawin`).
    pub fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        self.key.try_sign(message, &[]).map_err(|e| e.to_string())
    }
}

impl VerificationKey {
    /// Load from serialized public-key bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let key = ml_dsa_65::PublicKey::try_from_bytes(exact_array::<PUBLIC_KEY_LEN>(bytes, "public key")?)
            .map_err(|e| e.to_string())?;
        Ok(Self { key, bytes: bytes.to_vec() })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    pub fn fingerprint(&self) -> String {
        hex::encode(sha2::Sha256::digest(&self.bytes))
    }

    /// Verify a signature over a raw message.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.key.verify(message, signature, &[])
    }

    /// Verify a signature given as raw bytes of the exact length.
    pub fn verify_bytes(&self, message: &[u8], signature: &[u8]) -> bool {
        match exact_array::<{ ml_dsa_65::SIG_LEN }>(signature, "signature") {
            Ok(sig) => self.verify(message, &sig),
            Err(_) => false,
        }
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(<secret>)")
    }
}

impl fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerificationKey({})", &self.fingerprint()[..16])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = SigningKey::generate().expect("keygen");
        let message = b"private-directory commit body";
        let signature = key.sign(message).expect("sign");
        let public = key.verification_key();
        assert!(public.verify(message, &signature));
        assert!(!public.verify(b"tampered", &signature));
        assert!(!public.verify_bytes(message, &signature[..100]));
    }

    #[test]
    fn serialization_roundtrip() {
        let key = SigningKey::generate().expect("keygen");
        let restored = SigningKey::from_bytes(&key.to_bytes()).expect("restore");
        let signature = restored.sign(b"m").expect("sign");
        assert!(key.verification_key().verify(b"m", &signature));
        let public_bytes = key.verification_key().to_bytes();
        let public = VerificationKey::from_bytes(&public_bytes).expect("public");
        assert!(public.verify(b"m", &signature));
        assert_eq!(public_bytes.len(), PUBLIC_KEY_LEN);
        assert_eq!(key.to_bytes().len(), SECRET_KEY_LEN);
    }
}