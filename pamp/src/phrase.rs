//! Recovery phrase (devices draft: Recovery phrase).
//!
//! A phrase is 24 words from the fixed word list and encodes 256 bits of
//! entropy plus an 8-bit checksum. It derives the root key with Argon2id
//! under the label `pamp/root-derive/1`. The phrase is never stored on a
//! device.

use sha2::{Digest, Sha256};

use crate::crypto::{ED448_PUB_SIZE, RootSecretKey};
use crate::{Error, Result};

/// The fixed English word list (2048 words).
const WORDLIST: &str = include_str!("wordlist.txt");

const ENTROPY_BYTES: usize = 32;
const CHECKSUM_BITS: usize = 8;
const WORD_BITS: usize = 11;
const WORDS_PER_PHRASE: usize = 24;
const ROOT_DERIVE_SALT: &[u8] = b"pamp/root-derive/1";
const ROOT_DERIVE_LEN: usize = ED448_PUB_SIZE + 64;

fn words() -> Result<Vec<&'static str>> {
    let list: Vec<&'static str> = WORDLIST.lines().filter(|w| !w.is_empty()).collect();
    if list.len() != 2048 {
        return Err(Error::new("phrase: word list has the wrong length"));
    }
    Ok(list)
}

/// Makes a new 24-word recovery phrase from fresh entropy.
pub fn generate_phrase() -> Result<String> {
    let mut entropy = [0u8; ENTROPY_BYTES];
    getrandom::fill(&mut entropy)
        .map_err(|e| Error::new(format!("phrase: CSPRNG failure: {e}")))?;
    encode_phrase(&entropy)
}

/// Encodes 32 bytes of entropy as a 24-word phrase.
pub fn encode_phrase(entropy: &[u8; ENTROPY_BYTES]) -> Result<String> {
    let list = words()?;
    let checksum = Sha256::digest(entropy)[0];
    let mut bits = Vec::with_capacity(ENTROPY_BYTES * 8 + CHECKSUM_BITS);
    for byte in entropy {
        for i in (0..8).rev() {
            bits.push((byte >> i) & 1);
        }
    }
    for i in (0..CHECKSUM_BITS).rev() {
        bits.push((checksum >> i) & 1);
    }
    let mut out = Vec::with_capacity(WORDS_PER_PHRASE);
    for chunk in bits.chunks(WORD_BITS) {
        let mut index = 0usize;
        for bit in chunk {
            index = (index << 1) | usize::from(*bit);
        }
        out.push(list[index]);
    }
    Ok(out.join(" "))
}

/// Decodes and checks a phrase. Returns the 256 bits of entropy.
pub fn phrase_entropy(phrase: &str) -> Result<[u8; ENTROPY_BYTES]> {
    let list = words()?;
    let parts: Vec<&str> = phrase.split_whitespace().collect();
    if parts.len() != WORDS_PER_PHRASE {
        return Err(Error::new("phrase: want 24 words"));
    }
    let mut bits = Vec::with_capacity(WORDS_PER_PHRASE * WORD_BITS);
    for part in parts {
        let index = list
            .iter()
            .position(|w| *w == part)
            .ok_or_else(|| Error::new("phrase: unknown word"))?;
        for i in (0..WORD_BITS).rev() {
            bits.push((index >> i) & 1);
        }
    }
    let mut entropy = [0u8; ENTROPY_BYTES];
    for (i, byte) in entropy.iter_mut().enumerate() {
        let mut v = 0u8;
        for bit in &bits[i * 8..i * 8 + 8] {
            v = (v << 1) | *bit as u8;
        }
        *byte = v;
    }
    let mut checksum = 0u8;
    for bit in &bits[ENTROPY_BYTES * 8..] {
        checksum = (checksum << 1) | *bit as u8;
    }
    if Sha256::digest(entropy)[0] != checksum {
        return Err(Error::new("phrase: checksum mismatch"));
    }
    Ok(entropy)
}

/// Derives the root key from a recovery phrase.
pub fn derive_root_key(phrase: &str) -> Result<RootSecretKey> {
    phrase_entropy(phrase)?;
    let params = argon2::Params::new(65_536, 3, 1, Some(ROOT_DERIVE_LEN))
        .map_err(|e| Error::new(format!("phrase: Argon2 params: {e}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut seed = [0u8; ROOT_DERIVE_LEN];
    argon
        .hash_password_into(phrase.as_bytes(), ROOT_DERIVE_SALT, &mut seed)
        .map_err(|e| Error::new(format!("phrase: Argon2: {e}")))?;
    RootSecretKey::from_seed(&seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn phrase_round_trip() {
        let entropy = [0u8; 32];
        let phrase = encode_phrase(&entropy).unwrap();
        assert_eq!(phrase_entropy(&phrase).unwrap(), entropy);
        assert_eq!(phrase.split_whitespace().count(), 24);
    }

    #[test]
    fn bad_checksum_is_rejected() {
        let mut words: Vec<&str> = PHRASE.split_whitespace().collect();
        words[23] = "abandon";
        assert!(phrase_entropy(&words.join(" ")).is_err());
    }

    #[test]
    fn root_key_is_derived_deterministically() {
        let a = derive_root_key(PHRASE).unwrap();
        let b = derive_root_key(PHRASE).unwrap();
        assert_eq!(a.public().to_bytes(), b.public().to_bytes());
    }
}
