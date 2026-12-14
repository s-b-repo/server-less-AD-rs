//! Minimal DER writer/reader plus two leaf certificate types:
//!
//! * **ML-DSA-65 leaves** (FIPS 204) used as the identity layer — signed and
//!   verified in-process by `pd-mldsa`, replacing the Python
//!   `openssl req -newkey ML-DSA-65` subprocess.
//! * **ECDSA P-256 leaves** carrying the same peer ID, used where the TLS
//!   stack itself needs a handshake key it can verify (rustls/webpki).
//!
//! Both carry a `dNSName` subjectAltName equal to the peer ID so the leaf can
//! act as its own trust anchor for a pinned peer, and both expose the same
//! `p-<sha256>` peer identifier the Python implementation uses.

use base64::Engine;
use pd_mldsa::{SigningKey, VerificationKey};
use p256::ecdsa::{Signature as EcdsaSignature, SigningKey as EcdsaSigningKey};
use p256::pkcs8::EncodePrivateKey;
use sha2::{Digest, Sha256};
use std::fmt;

/// OID 2.16.840.1.101.3.4.3.18 — id-ml-dsa-65.
pub const OID_ML_DSA_65: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// OID 1.2.840.10045.4.3.3 — ecdsa-with-SHA384 (accepted in TLS 1.3 chains).
const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// OID 1.2.840.10045.3.1.7 — prime256v1.
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID 1.2.840.10045.2.1 — id-ecPublicKey.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID 1.3.101.112 — Ed25519 (both key and signature algorithm).
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// OID 2.5.29.17 — subjectAltName.
const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
/// OID 2.5.4.3 — commonName.
const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];

/// The algorithm a leaf carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafAlgorithm {
    MlDsa65,
    EcdsaP256,
    Ed25519,
}

impl fmt::Display for LeafAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeafAlgorithm::MlDsa65 => f.write_str("ML-DSA-65"),
            LeafAlgorithm::EcdsaP256 => f.write_str("ECDSA P-256"),
            LeafAlgorithm::Ed25519 => f.write_str("Ed25519"),
        }
    }
}

// ---------------------------------------------------------------- DER writer

fn der_length(mut length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let mut bytes = Vec::new();
    while length > 0 {
        bytes.insert(0, (length & 0xff) as u8);
        length >>= 8;
    }
    let mut out = vec![0x80 | bytes.len() as u8];
    out.extend(bytes);
    out
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_length(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &items.concat())
}

fn integer(value: &[u8]) -> Vec<u8> {
    tlv(0x02, value)
}

fn name(common_name: &str) -> Vec<u8> {
    let attribute = sequence(&[OID_CN.to_vec(), tlv(0x0c, common_name.as_bytes())]);
    sequence(&[set(&[attribute])])
}

/// subjectAltName with one dNSName.
fn san_extension(dns_name: &str) -> Vec<u8> {
    let general_names = sequence(&[tlv(0x82, dns_name.as_bytes())]);
    sequence(&[OID_SAN.to_vec(), tlv(0x04, &general_names)])
}

fn extensions(subject_alt_name: &str) -> Vec<u8> {
    if subject_alt_name.is_empty() {
        return Vec::new();
    }
    tlv(0xa3, &sequence(&[san_extension(subject_alt_name)]))
}

fn random_serial() -> Vec<u8> {
    let mut serial = [0u8; 8];
    getrandom::fill(&mut serial).expect("OS RNG");
    serial[0] &= 0x7f; // positive INTEGER
    serial.to_vec()
}

fn spki(algorithm_oid: &[u8], public_key: &[u8]) -> Vec<u8> {
    sequence(&[
        sequence(&[algorithm_oid.to_vec()]),
        tlv(0x03, &[&[0x00][..], public_key].concat()),
    ])
}

// ---------------------------------------------------------------- DER reader

/// One parsed TLV: tag byte and content slice.
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub total_len: usize,
}

pub fn read_tlv(buffer: &[u8]) -> Option<Tlv<'_>> {
    let tag = *buffer.first()?;
    let first = *buffer.get(1)?;
    if first < 0x80 {
        let end = 2 + first as usize;
        if buffer.len() < end {
            return None;
        }
        return Some(Tlv { tag, content: &buffer[2..end], total_len: end });
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || buffer.len() < 2 + count {
        return None;
    }
    let mut length = 0usize;
    for byte in &buffer[2..2 + count] {
        length = (length << 8) | *byte as usize;
    }
    let end = 2 + count + length;
    if buffer.len() < end {
        return None;
    }
    Some(Tlv { tag, content: &buffer[2 + count..end], total_len: end })
}

/// Iterate the children of a constructed TLV's content.
pub fn children(content: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < content.len() {
        match read_tlv(&content[offset..]) {
            Some(tlv) => {
                offset += tlv.total_len;
                out.push(tlv);
            }
            None => break,
        }
    }
    out
}

// ---------------------------------------------------------------- PEM

pub fn to_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut lines = vec!["-----BEGIN CERTIFICATE-----".to_string()];
    for chunk in encoded.as_bytes().chunks(64) {
        lines.push(String::from_utf8_lossy(chunk).into_owned());
    }
    lines.push("-----END CERTIFICATE-----".to_string());
    lines.join("\n") + "\n"
}

pub fn from_pem(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem.lines().map(str::trim).filter(|line| !line.starts_with("-----")).collect();
    if body.is_empty() {
        return Err("empty certificate body".into());
    }
    base64::engine::general_purpose::STANDARD.decode(body).map_err(|e| format!("invalid certificate base64: {e}"))
}

// ---------------------------------------------------------------- leaf certs

/// A self-signed ML-DSA-65 leaf created from a signing key.
pub struct LeafCertificate {

    pub certificate_der: Vec<u8>,
    pub certificate_pem: String,
    pub private_der: Vec<u8>,
    pub public_der: Vec<u8>,
    pub algorithm: LeafAlgorithm,
}

/// Issue an ML-DSA-65 leaf whose `dNSName` SAN is `peer_id`.
pub fn issue_leaf(peer_id: &str, signing: &SigningKey, not_before: &str, not_after: &str) -> Result<LeafCertificate, String> {
    let public = signing.verification_key();
    let tbs = sequence(&[
        tlv(0xa0, &integer(&[0x02])),
        integer(&random_serial()),
        sequence(&[OID_ML_DSA_65.to_vec()]),
        name(peer_id),
        sequence(&[tlv(0x17, not_before.as_bytes()), tlv(0x17, not_after.as_bytes())]),
        name(peer_id),
        spki(OID_ML_DSA_65, &public.to_bytes()),
        extensions(peer_id),
    ]);
    let signature = signing.sign(&tbs)?;
    let certificate = sequence(&[tbs, sequence(&[OID_ML_DSA_65.to_vec()]), tlv(0x03, &[&[0x00][..], &signature[..]].concat())]);
    Ok(LeafCertificate {
        certificate_pem: to_pem(&certificate),
        certificate_der: certificate,
        private_der: signing.to_bytes(),
        public_der: public.to_bytes(),
        algorithm: LeafAlgorithm::MlDsa65,
    })
}

/// Issue an ECDSA P-256 leaf with the same peer-ID SAN. The key comes from a
/// 32-byte seed for reproducible identities.
pub fn issue_ecdsa_leaf(peer_id: &str, seed: &[u8], not_before: &str, not_after: &str) -> Result<LeafCertificate, String> {
    use p256::ecdsa::signature::DigestSigner;
    if seed.len() != 32 {
        return Err("ECDSA seed must be 32 bytes".into());
    }
    let secret = p256::SecretKey::from_slice(seed).map_err(|e| e.to_string())?;
    let private_der = secret.to_pkcs8_der().map_err(|e| e.to_string())?.as_bytes().to_vec();
    let signing = EcdsaSigningKey::from(&secret);
    let verifying = p256::ecdsa::VerifyingKey::from(&signing);
    let public = verifying.to_encoded_point(false).as_bytes().to_vec();
    let tbs = sequence(&[
        tlv(0xa0, &integer(&[0x02])),
        integer(&random_serial()),
        sequence(&[OID_ECDSA_SHA256.to_vec()]),
        name(peer_id),
        sequence(&[tlv(0x17, not_before.as_bytes()), tlv(0x17, not_after.as_bytes())]),
        name(peer_id),
        spki(OID_PRIME256V1, &public),
        extensions(peer_id),
    ]);
    let digest = Sha256::digest(&tbs);
    let signature = sign_prehash_ecdsa(&signing, &digest)?;
    let signature_der = ecdsa_sig_value_der(&signature);
    let certificate = sequence(&[
        tbs,
        sequence(&[OID_ECDSA_SHA256.to_vec()]),
        tlv(0x03, &[&[0x00][..], &signature_der[..]].concat()),
    ]);
    Ok(LeafCertificate {
        certificate_pem: to_pem(&certificate),
        certificate_der: certificate,
        private_der,
        public_der: public,
        algorithm: LeafAlgorithm::EcdsaP256,
    })
}

/// The two OIDs of an ECDSA SubjectPublicKeyInfo: id-ecPublicKey and the curve.
pub fn ecdsa_spki_oids() -> (&'static [u8], &'static [u8]) {
    (OID_EC_PUBLIC_KEY, OID_PRIME256V1)
}

/// Issue an Ed25519 leaf with the peer-ID dNSName. The key comes from a
/// 32-byte seed; Ed25519 is a TLS handshake key every rustls provider can
/// sign and verify.
pub fn issue_ed25519_leaf(peer_dns_name: &str, seed: &[u8], not_before: &str, not_after: &str) -> Result<LeafCertificate, String> {
    if seed.len() != 32 {
        return Err("Ed25519 seed must be 32 bytes".into());
    }
    let signing = ed25519_dalek::SigningKey::from_bytes(seed.try_into().expect("32 bytes"));
    let public = signing.verifying_key().to_bytes().to_vec();
    let tbs = sequence(&[
        tlv(0xa0, &integer(&[0x02])),
        integer(&random_serial()),
        sequence(&[OID_ED25519.to_vec()]),
        name(peer_dns_name),
        sequence(&[tlv(0x17, not_before.as_bytes()), tlv(0x17, not_after.as_bytes())]),
        name(peer_dns_name),
        spki(OID_ED25519, &public),
        extensions(peer_dns_name),
    ]);
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::Signer;
    let signature: ed25519_dalek::Signature = signing.sign(&tbs);
    let certificate = sequence(&[
        tbs,
        sequence(&[OID_ED25519.to_vec()]),
        tlv(0x03, &[&[0x00][..], &signature.to_bytes()[..]].concat()),
    ]);
    let private_der = signing
        .to_pkcs8_der()
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec();
    Ok(LeafCertificate {
        certificate_pem: to_pem(&certificate),
        certificate_der: certificate,
        private_der,
        public_der: public,
        algorithm: LeafAlgorithm::Ed25519,
    })
}

// ---------------------------------------------------------------- parsing

/// A parsed leaf: the pieces needed to verify its self-signature.
#[derive(Debug)]
pub struct ParsedLeaf {
    pub tbs_der: Vec<u8>,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
    pub algorithm: LeafAlgorithm,
    pub peer_id: Option<String>,
}

/// Parse a certificate DER and extract TBS, signature, subject public key and
/// subjectAltName peer ID.
pub fn parse_leaf(der: &[u8]) -> Result<ParsedLeaf, String> {
    let outer = read_tlv(der).ok_or_else(|| "certificate is not valid DER".to_string())?;
    if outer.tag != 0x30 {
        return Err("certificate is not a SEQUENCE".to_string());
    }
    let parts = children(outer.content);
    if parts.len() != 3 {
        return Err("certificate must contain TBS, algorithm and signature".to_string());
    }
    let (tbs_tlv, _algorithm, sig_tlv) = (&parts[0], &parts[1], &parts[2]);
    if sig_tlv.tag != 0x03 || sig_tlv.content.len() < 2 {
        return Err("signature must be a BIT STRING".to_string());
    }
    let tbs_der = tlv(0x30, tbs_tlv.content);
    let mut tbs_parts = children(tbs_tlv.content).into_iter();
    tbs_parts.next(); // version
    tbs_parts.next(); // serial
    tbs_parts.next(); // signature algorithm
    tbs_parts.next(); // issuer
    tbs_parts.next(); // validity
    let subject = tbs_parts.next();
    let spki_tlv = tbs_parts.next().ok_or_else(|| "certificate has no SubjectPublicKeyInfo".to_string())?;
    let extensions = tbs_parts.next();
    if spki_tlv.tag != 0x30 {
        return Err("SubjectPublicKeyInfo must be a SEQUENCE".to_string());
    }
    let spki = children(spki_tlv.content);
    if spki.len() != 2 || spki[0].tag != 0x30 || spki[1].tag != 0x03 || spki[1].content.len() < 2 {
        return Err("SubjectPublicKeyInfo must hold an algorithm and a key".to_string());
    }
    let algorithm_id = children(spki[0].content);
    let Some(algorithm_oid) = algorithm_id.first() else {
        return Err("SubjectPublicKeyInfo algorithm is missing".to_string());
    };
    let algorithm = if algorithm_id.iter().any(|oid| oid.content == OID_ML_DSA_65[2..].to_vec().as_slice()) {
        LeafAlgorithm::MlDsa65
    } else if algorithm_id.iter().any(|oid| oid.content == OID_PRIME256V1[2..].to_vec().as_slice()) {
        LeafAlgorithm::EcdsaP256
    } else if algorithm_id.iter().any(|oid| oid.content == OID_ED25519[2..].to_vec().as_slice()) {
        LeafAlgorithm::Ed25519
    } else {
        return Err("peer certificate uses an unknown algorithm".to_string());
    };
    let peer_id = extensions.and_then(|extensions| {
        for wrapper in children(extensions.content) {
        for extension in children(wrapper.content) {
            let fields = children(extension.content);
            if fields.len() >= 2 && fields[0].content == &OID_SAN[2..] {
                for value in children(fields[fields.len() - 1].content) {
                    for name_tlv in children(value.content) {
                        if name_tlv.tag == 0x82 {
                            return Some(String::from_utf8_lossy(name_tlv.content).into_owned());
                        }
                    }
                }
            }
        }
        }
        None
    });
    let _ = subject;
    Ok(ParsedLeaf {
        tbs_der,
        signature: sig_tlv.content[1..].to_vec(),
        public_key: spki[1].content[1..].to_vec(),
        algorithm,
        peer_id,
    })
}

/// Verify a leaf's self-signature.
pub fn verify_self_signature(leaf: &ParsedLeaf) -> Result<(), String> {
    match leaf.algorithm {
        LeafAlgorithm::MlDsa65 => {
            let public = VerificationKey::from_bytes(&leaf.public_key)
                .map_err(|_| "certificate key is not valid ML-DSA-65".to_string())?;
            if public.verify_bytes(&leaf.tbs_der, &leaf.signature) {
                Ok(())
            } else {
                Err("certificate self-signature is invalid".into())
            }
        }
        LeafAlgorithm::Ed25519 => {
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(
                leaf.public_key.as_slice().try_into().map_err(|_| "certificate key is not valid Ed25519".to_string())?,
            )
            .map_err(|_| "certificate key is not valid Ed25519".to_string())?;
            let signature = ed25519_dalek::Signature::from_slice(&leaf.signature)
                .map_err(|_| "certificate signature is not valid Ed25519".to_string())?;
            use ed25519_dalek::Verifier;
            verifying
                .verify(leaf.tbs_der.as_slice(), &signature)
                .map_err(|_| "certificate self-signature is invalid".to_string())
        }
        LeafAlgorithm::EcdsaP256 => {
            use p256::ecdsa::signature::DigestVerifier;
            let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&leaf.public_key)
                .map_err(|_| "certificate key is not valid P-256".to_string())?;
            let signature = ecdsa_sig_value_from_der(&leaf.signature)
                .map_err(|_| "certificate signature is not valid ECDSA DER".to_string())?;
            let digest = Sha256::digest(&leaf.tbs_der);
            verify_prehash_ecdsa(&verifying, &digest, &signature)
                .map_err(|_| "certificate self-signature is invalid".to_string())
        }
    }
}

/// The `p-<sha256>` peer identifier from the Python implementation.
pub fn peer_id(certificate_pem: &str) -> Result<String, String> {
    let der = from_pem(certificate_pem.trim())?;
    Ok(format!("p-{}", hex::encode(Sha256::digest(&der))))
}

/// Pinned-leaf verification by raw certificate fingerprint: the SHA-256 of
/// the DER must match the pinned hex value and the leaf must self-verify.
pub fn verify_pinned_fingerprint(certificate_pem: &str, expected_hex: &str) -> Result<(), String> {
    let der = from_pem(certificate_pem.trim())?;
    if hex::encode(Sha256::digest(&der)) != expected_hex {
        return Err("certificate fingerprint does not match the pinned leaf".into());
    }
    let leaf = parse_leaf(&der)?;
    verify_self_signature(&leaf)
}

/// SHA-256 fingerprint of the certificate DER.
pub fn fingerprint(certificate_pem: &str) -> Result<Vec<u8>, String> {
    let der = from_pem(certificate_pem.trim())?;
    Ok(Sha256::digest(&der).to_vec())
}

/// Pinned-peer verification: parse, verify the self-signature, and match the
/// certificate fingerprint to the pinned peer ID.
pub fn verify_pinned(certificate_pem: &str, expected_peer_id: &str) -> Result<VerificationKey, String> {
    let der = from_pem(certificate_pem.trim())?;
    let actual_id = format!("p-{}", hex::encode(Sha256::digest(&der)));
    if actual_id != expected_peer_id {
        return Err("certificate fingerprint does not match the pinned peer ID".into());
    }
    let leaf = parse_leaf(&der)?;
    verify_self_signature(&leaf)?;
    match leaf.algorithm {
        LeafAlgorithm::MlDsa65 => VerificationKey::from_bytes(&leaf.public_key)
            .map_err(|_| "peer certificate public key is not valid ML-DSA-65".to_string()),
        LeafAlgorithm::EcdsaP256 | LeafAlgorithm::Ed25519 => {
            Err("expected an ML-DSA-65 identity certificate for this peer".into())
        }
    }
}


/// Sign a digest with an ECDSA P-256 key, returning fixed-width r||s bytes.
fn sign_prehash_ecdsa(signing: &EcdsaSigningKey, digest: &[u8]) -> Result<Vec<u8>, String> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    signing
        .sign_prehash(digest)
        .map(|signature: EcdsaSignature| signature.to_bytes().to_vec())
        .map_err(|e| e.to_string())
}

/// Verify fixed-width ECDSA r||s bytes over a digest.
fn verify_prehash_ecdsa(verifying: &p256::ecdsa::VerifyingKey, digest: &[u8], signature: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let signature = EcdsaSignature::from_slice(signature).map_err(|e| e.to_string())?;
    verifying.verify_prehash(digest, &signature).map_err(|e| e.to_string())
}

/// X.509 ECDSA-Sig-Value: DER SEQUENCE of two INTEGERs, big-endian, unsigned.
fn ecdsa_sig_value_der(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    sequence(&[integer(strip_leading_zeroes(r)), integer(strip_leading_zeroes(s))])
}

/// Parse the X.509 ECDSA-Sig-Value into fixed-width r||s bytes.
fn ecdsa_sig_value_from_der(der: &[u8]) -> Result<Vec<u8>, String> {
    let outer = read_tlv(der).ok_or("signature is not valid DER")?;
    if outer.tag != 0x30 {
        return Err("signature must be a SEQUENCE".into());
    }
    let parts = children(outer.content);
    if parts.len() != 2 || parts[0].tag != 0x02 || parts[1].tag != 0x02 {
        return Err("signature must hold two INTEGERs".into());
    }
    let mut out = Vec::with_capacity(64);
    for part in &parts {
        let bytes = part.content;
        let trimmed = strip_leading_zeroes(bytes);
        let mut padded = vec![0u8; 32 - trimmed.len().min(32)];
        padded.extend_from_slice(trimmed);
        out.extend_from_slice(&padded);
    }
    Ok(out)
}

fn strip_leading_zeroes(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths() {
        assert_eq!(der_length(5), vec![0x05]);
        assert_eq!(der_length(0x80), vec![0x81, 0x80]);
        assert_eq!(der_length(0x100), vec![0x82, 0x01, 0x00]);
    }

    #[test]
    fn tlv_roundtrip() {
        let encoded = tlv(0x04, b"truncated");
        let parsed = read_tlv(&encoded).expect("parse");
        assert_eq!(parsed.tag, 0x04);
        assert_eq!(parsed.content, b"truncated");
        assert_eq!(parsed.total_len, encoded.len());
    }

    #[test]
    fn mldsa_leaf_roundtrip() {
        let signing = pd_mldsa::SigningKey::generate().expect("keygen");
        let leaf = issue_leaf("p-abc", &signing, "260101000000Z", "370101000000Z").expect("issue");
        let parsed = parse_leaf(&leaf.certificate_der).expect("parse");
        assert_eq!(parsed.algorithm, LeafAlgorithm::MlDsa65);
        assert_eq!(parsed.peer_id.as_deref(), Some("p-abc"));
        verify_self_signature(&parsed).expect("signature");
        let id = peer_id(&leaf.certificate_pem).expect("id");
        assert_eq!(id, format!("p-{}", hex::encode(Sha256::digest(&leaf.certificate_der))));
        verify_pinned(&leaf.certificate_pem, &id).expect("verify pinned");
    }

    #[test]
    fn ecdsa_leaf_roundtrip() {
        let leaf = issue_ecdsa_leaf("p-def", &[9u8; 32], "260101000000Z", "370101000000Z").expect("issue");
        let parsed = parse_leaf(&leaf.certificate_der).expect("parse");
        assert_eq!(parsed.algorithm, LeafAlgorithm::EcdsaP256);
        assert_eq!(parsed.peer_id.as_deref(), Some("p-def"));
        verify_self_signature(&parsed).expect("signature");
    }

    #[test]
    fn pinned_verification_rejects_a_foreign_pin() {
        let signing = pd_mldsa::SigningKey::generate().expect("keygen");
        let leaf = issue_leaf("p-abc", &signing, "260101000000Z", "370101000000Z").expect("issue");
        let error = verify_pinned(&leaf.certificate_pem, "p-deadbeef").unwrap_err();
        assert!(error.contains("fingerprint"));
    }

    #[test]
    fn tampered_ml_dsa_signature_is_rejected() {
        let signing = pd_mldsa::SigningKey::generate().expect("keygen");
        let leaf = issue_leaf("p-abc", &signing, "260101000000Z", "370101000000Z").expect("issue");
        let mut der = leaf.certificate_der.clone();
        let last = der.len() - 1;
        der[last] ^= 0xff;
        if let Ok(parsed) = parse_leaf(&der) {
            assert!(verify_self_signature(&parsed).is_err());
        }
    }
}