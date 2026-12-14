//! RFC 6238 time-based one-time codes, byte-for-byte compatible with the
//! Python implementation: HMAC-SHA-1 over the 64-bit big-endian window,
//! dynamic truncation, and the value modulo 100 000 000 as eight digits.

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The shared 30-second step in `directory.py`.
pub const STEP: i64 = 30;

type HmacSha1 = Hmac<Sha1>;

/// Compute the eight-digit code for `seed` at `window`.
pub fn totp(seed: &[u8], window: i64) -> String {
    let mut mac = HmacSha1::new_from_slice(seed).expect("HMAC accepts any key length");
    mac.update(&window.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 15) as usize;
    let value = u32::from_be_bytes([
        digest[offset],
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) & 0x7fff_ffff;
    format!("{:08}", value % 100_000_000)
}

/// A fresh 160-bit seed, as in `provision()`.
pub fn generate_seed() -> [u8; 20] {
    let mut seed = [0u8; 20];
    getrandom::fill(&mut seed).expect("OS RNG");
    seed
}

/// RFC 4648 base32 of a seed, matching `base64.b32encode` output.
pub fn base32_seed(seed: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for chunk in seed.chunks(5) {
        let mut buffer = 0u64;
        for (index, byte) in chunk.iter().enumerate() {
            buffer |= (*byte as u64) << (32 - 8 * index);
        }
        let bits = chunk.len() * 8;
        for position in 0..(bits + 4) / 5 {
            let shift = 35 - 5 * position;
            out.push(ALPHABET[((buffer >> shift) & 0x1f) as usize] as char);
        }
    }
    while out.len() % 8 != 0 {
        out.push('=');
    }
    out
}

/// Decode an RFC 4648 base32 seed (padded or unpadded).
pub fn decode_base32(value: &str) -> Result<Vec<u8>, String> {
    const INVERSE: [i8; 256] = {
        let mut table = [-1i8; 256];
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut index = 0;
        while index < 32 {
            table[alphabet[index] as usize] = index as i8;
            index += 1;
        }
        table
    };
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for character in value.chars() {
        if character == '=' {
            break;
        }
        let digit = INVERSE[character.to_ascii_uppercase() as usize];
        if digit < 0 {
            return Err("invalid base32 seed".into());
        }
        buffer = (buffer << 5) | digit as u32;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector_matches_python() {
        // directory.totp(base64.b32decode("GEZDGNBVGY3TQOJQ"), 1) == "94287082"
        assert_eq!(totp(b"12345678901234567890", 1), "94287082");
    }

    #[test]
    fn base32_roundtrip() {
        let seed = generate_seed();
        let encoded = base32_seed(&seed);
        let decoded = decode_base32(&encoded).expect("decode");
        assert_eq!(decoded, seed);
        assert_eq!(encoded.len(), 32);
    }

    #[test]
    fn codes_are_eight_digits() {
        let seed = generate_seed();
        let code = totp(&seed, 59);
        assert_eq!(code.len(), 8);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }
}