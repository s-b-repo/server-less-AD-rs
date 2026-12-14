//! Local durable state, sealed the way `directory.Store` seals it: a JSON
//! payload authenticated by HMAC-SHA-384 over a peer-bound context, written
//! atomically with 0600 permissions, plus the AES-256-GCM replica vault that
//! `swarm.model.Vault` provides.

// The `from_slice` key constructors are deprecated in aes-gcm 0.11
// without a stable replacement; the deprecation is scoped to this crate.
#![allow(deprecated)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hmac::{Hmac, Mac};
use pd_common::{constant_time_eq, private_write, read_bounded, PdError};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use std::path::{Path, PathBuf};

type HmacSha384 = Hmac<Sha384>;

/// ERR: the sealed local state store.
pub struct SealedState {
    path: PathBuf,
    key: Vec<u8>,
    context: Vec<u8>,
}

impl SealedState {
    /// Open (or create) the sealed state file for `peer`.
    pub fn open(path: &Path, key: &[u8; 32], peer: &str) -> Result<Self, PdError> {
        let mut context = b"private-directory/state/v2\0".to_vec();
        context.extend_from_slice(peer.as_bytes());
        context.push(0);
        let store = Self { path: path.to_path_buf(), key: key.to_vec(), context };
        if !path.exists() {
            store.initialize()?;
        }
        Ok(store)
    }

    fn mac(&self, payload: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha384::new_from_slice(&self.key).expect("HMAC key");
        mac.update(&self.context);
        mac.update(payload);
        mac.finalize().into_bytes().to_vec()
    }

    /// Create the database with the Python initial payload.
    pub fn initialize(&self) -> Result<(), PdError> {
        let payload = canonical(&serde_json::json!({
            "revision": 0, "policy": "", "window": -1, "attempts": {}, "replay": {},
            "accounts": {}, "sessions": {},
        }));
        private_write(&self.path, &self.seal(&payload))?;
        Ok(())
    }

    fn seal(&self, payload: &[u8]) -> Vec<u8> {
        let mac = self.mac(payload);
        let mut out = (payload.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(payload);
        out.extend(mac);
        out
    }

    /// Read and verify the sealed payload.
    pub fn read(&self) -> Result<Vec<u8>, PdError> {
        let blob = read_bounded(&self.path, (1 << 20) + 4 + 48)?;
        if blob.len() < 52 {
            return Err(PdError::Integrity("Local state seal is invalid.".into()));
        }
        let length = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
        if length + 52 != blob.len() {
            return Err(PdError::Integrity("Local state seal is invalid.".into()));
        }
        let payload = &blob[4..4 + length];
        if !constant_time_eq(&self.mac(payload), &blob[4 + length..]) {
            return Err(PdError::Integrity("Local state seal is invalid.".into()));
        }
        Ok(payload.to_vec())
    }

    /// Atomically replace the sealed state (SQLite UPDATE semantics: the row
    /// is replaced, unlike key material which refuses to be overwritten).
    pub fn write(&self, payload: &[u8]) -> Result<(), PdError> {
        let parent = self.path.parent().ok_or_else(|| PdError::Integrity("path has no parent".into()))?;
        let mut temp = parent.to_path_buf();
        temp.push(format!(
            ".private-{}-{:016x}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ));
        std::fs::write(&temp, self.seal(payload))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
        }
        match std::fs::rename(&temp, &self.path) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = std::fs::remove_file(&temp);
                Err(PdError::Io(error))
            }
        }
    }

    /// Verify the state file without exposing its payload.
    pub fn verify(&self) -> Result<(), PdError> {
        self.read().map(|_| ())
    }

    /// The Python replay receipt: HMAC-SHA-384 over the store key with the
    /// `replay/{user}/{index}/{window}/{candidate}` context.
    pub fn replay_receipt(&self, user: &str, index: usize, window: i64, candidate: &str) -> String {
        let mut mac = HmacSha384::new_from_slice(&self.key).expect("HMAC key");
        mac.update(format!("replay/{user}/{index}/{window}/{candidate}").as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

/// Canonical JSON with sorted keys and compact separators, like
/// `directory.encode`.
pub fn canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("serializable JSON")
}

/// ERR: the AES-256-GCM replica vault from `swarm.model.Vault`.
pub struct ReplicaVault {
    key: Vec<u8>,
    realm: Vec<u8>,
    member: String,
}

impl ReplicaVault {
    pub fn new(key: &[u8; 32], realm: &[u8], member: &str) -> Self {
        Self { key: key.to_vec(), realm: realm.to_vec(), member: member.to_string() }
    }

    /// Deterministic per-member context binding ciphertext to the peer.
    fn associated_data(&self) -> Vec<u8> {
        let mut out = b"private-swarm/replica/v1\0".to_vec();
        out.extend_from_slice(&self.realm);
        out.push(0);
        out.extend_from_slice(self.member.as_bytes());
        out
    }

    /// Seal `plaintext` for this member with a fresh 96-bit nonce.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, PdError> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS RNG");
        let aad = self.associated_data();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
            .map_err(|_| PdError::Integrity("Replica sealing failed.".into()))?;
        let mut out = nonce.to_vec();
        out.extend(ciphertext);
        Ok(out)
    }

    /// Open sealed `blob` (nonce || ciphertext || tag) for this member.
    pub fn open(&self, blob: &[u8]) -> Result<Vec<u8>, PdError> {
        if blob.len() < 12 + 16 {
            return Err(PdError::Integrity("Replica packet is truncated.".into()));
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let aad = self.associated_data();
        cipher
            .decrypt(Nonce::from_slice(&blob[..12]), Payload { msg: &blob[12..], aad: &aad })
            .map_err(|_| PdError::Integrity("Replica did not pass its authenticated decryption.".into()))
    }
}

/// SHA-256 digest helper used across crates.
pub fn sha256(payload: &[u8]) -> Vec<u8> {
    Sha256::digest(payload).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("pd-store-test-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("mkdir");
        path
    }

    #[test]
    fn sealed_state_roundtrip_and_tamper_detection() {
        let dir = temp_dir("sealed");
        let path = dir.join("state");
        let key = [7u8; 32];
        let store = SealedState::open(&path, &key, "p-aa").expect("open");
        let payload = canonical(&json!({"revision": 3}));
        store.write(&payload).expect("write");
        assert_eq!(store.read().expect("read"), payload);
        store.verify().expect("verify");

        // A bit flip anywhere invalidates the seal.
        let mut tampered = std::fs::read(&path).expect("read file");
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&path, &tampered).expect("write");
        let error = store.read().unwrap_err();
        assert!(error.to_string().contains("seal"));
    }

    #[test]
    fn sealed_state_binds_the_peer_in_the_context() {
        let dir = temp_dir("bound");
        let path = dir.join("state");
        let key = [9u8; 32];
        let payload = canonical(&json!({"x": 1}));
        SealedState::open(&path, &key, "p-aa").expect("open").write(&payload).expect("write");
        let other = SealedState::open(&path, &key, "p-bb").expect("open");
        assert!(other.read().is_err(), "a different peer must not open the state");
    }

    #[test]
    fn replica_vault_roundtrip_and_wrong_member_rejection() {
        let key = [3u8; 32];
        let realm = b"realm";
        let vault = ReplicaVault::new(&key, realm, "pc1");
        let secret = b"accounts and seeds";
        let sealed = vault.seal(secret).expect("seal");
        assert_eq!(vault.open(&sealed).expect("open"), secret);

        let stranger = ReplicaVault::new(&key, realm, "pc2");
        let error = stranger.open(&sealed).unwrap_err();
        assert!(error.to_string().contains("authenticated decryption"));

        let mutated = {
            let mut bytes = sealed.clone();
            bytes[20] ^= 0xff;
            bytes
        };
        assert!(vault.open(&mutated).is_err());
    }
}