//! SPT-012 (SPECIFICATION-1.1 §4): the encrypted backup container and the
//! recovery phrase.
//!
//! One byte envelope serves three jobs — user backup export, device
//! restore, cross-version migration. The envelope is `"SPBC"` magic, a
//! canonical-CBOR plaintext header, and the AES-256-GCM ciphertext of the
//! payload, with the magic and header bound as associated data. Two key
//! profiles: the seed profile (HKDF over the 256-bit root seed — no
//! password-hardening work on an already-high-entropy secret) and the
//! passphrase profile (Argon2id then HKDF). The container carries NO root
//! seed: the recovery phrase is its carrier.

use crate::{Error, Result, bail, cbor, crypto};
use cbor::Value;
use serde_json::{Value as Json, json};

/// The container format version this build writes and reads.
pub const CONTAINER_FMT: u64 = 1;
/// Key profiles (header label 1).
pub const PROFILE_SEED: u64 = 1;
pub const PROFILE_PASSPHRASE: u64 = 2;
/// KDF identifiers (header label 2, sub-label 0).
pub const KDF_ARGON2ID: u64 = 1;
pub const KDF_HKDF_SHA256: u64 = 2;
/// AEAD identifier (header label 5).
pub const AEAD_AES_256_GCM: u64 = 1;
/// Argon2id parameters for the passphrase profile (§4.4, Appendix A.2).
pub const ARGON2ID_M_KIB: u32 = 65536;
pub const ARGON2ID_T: u32 = 3;
pub const ARGON2ID_P: u32 = 1;
/// Hard size cap (§4.7): the Note-to-Self SYNC_PUT cap; file exports share it.
pub const CONTAINER_CAP: usize = 512 * 1024;

const MAGIC: &[u8; 4] = b"SPBC";
const SEED_INFO: &[u8] = b"Stillpost SPT/1.1 container seed-profile";
const PASSPHRASE_INFO: &[u8] = b"Stillpost SPT/1.1 container passphrase-profile";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
/// The wordlist is vendored verbatim (see wordlist/README.md) and MUST NOT
/// be fetched at runtime (§4.1).
const WORDLIST: &str = include_str!("wordlist/bip39_english.txt");

// ---------------------------------------------------------------------------
// Recovery phrase (§4.1): 24 words, 256-bit entropy + 8-bit checksum.
// ---------------------------------------------------------------------------

fn wordlist() -> Vec<&'static str> {
    WORDLIST
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The recovery phrase for a 32-octet root seed. The phrase is a pure
/// transcription of the seed: no BIP-39 PBKDF2 stretching step exists here,
/// because the entropy IS the key material (SPECIFICATION-1.1 §4.1).
pub fn phrase_from_seed(seed: &[u8]) -> Result<String> {
    if seed.len() != 32 {
        bail!("backup: seed must be 32 octets");
    }
    let list = wordlist();
    if list.len() != 2048 {
        bail!("backup: wordlist must hold exactly 2048 words");
    }
    // 256 entropy bits + 8 checksum bits = 264 = 24 × 11.
    let digest = crypto::sha256(seed);
    let mut bits: Vec<bool> = Vec::with_capacity(264);
    for b in seed {
        for i in (0..8).rev() {
            bits.push(b & (1 << i) != 0);
        }
    }
    for i in (0..8).rev() {
        bits.push(digest[0] & (1 << i) != 0);
    }
    let mut words: Vec<&str> = Vec::with_capacity(24);
    for chunk in bits.chunks(11) {
        let mut idx = 0usize;
        for b in chunk {
            idx = (idx << 1) | (*b as usize);
        }
        words.push(list[idx]);
    }
    Ok(words.join(" "))
}

/// The 32-octet root seed for a recovery phrase. Parsing is
/// case-insensitive and whitespace-separated; the checksum MUST verify.
pub fn seed_from_phrase(phrase: &str) -> Result<[u8; 32]> {
    let list = wordlist();
    let index = |w: &str| -> Option<usize> {
        let w = w.to_lowercase();
        list.iter().position(|c| c.eq_ignore_ascii_case(&w))
    };
    let words: Vec<usize> = phrase
        .split_whitespace()
        .map(|w| index(w).ok_or_else(|| Error::new(format!("backup: unknown word {w:?}"))))
        .collect::<Result<_>>()?;
    if words.len() != 24 {
        bail!("backup: a recovery phrase is exactly 24 words");
    }
    let mut bits: Vec<bool> = Vec::with_capacity(264);
    for idx in &words {
        for i in (0..11).rev() {
            bits.push((idx >> i) & 1 != 0);
        }
    }
    let mut seed = [0u8; 32];
    for (i, bit) in bits[..256].iter().enumerate() {
        if *bit {
            seed[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    let mut checksum = 0u8;
    for bit in &bits[256..] {
        checksum = (checksum << 1) | (*bit as u8);
    }
    if crypto::sha256(&seed)[0] != checksum {
        bail!("backup: recovery phrase checksum failed");
    }
    Ok(seed)
}

// ---------------------------------------------------------------------------
// Container (§4.2–§4.4).
// ---------------------------------------------------------------------------

/// Builds one container envelope. `secret` is the 32-octet root seed for
/// [`PROFILE_SEED`], or the user passphrase for [`PROFILE_PASSPHRASE`].
/// `payload` is the §4.5 map; its required keys are checked here.
pub fn build_container(
    profile: u64,
    secret: &[u8],
    payload: &Json,
    created: u64,
    generation: Option<u64>,
) -> Result<Vec<u8>> {
    let salt = crypto::random_vec(SALT_LEN)?;
    let nonce = crypto::random_vec(NONCE_LEN)?;
    build_container_sealed(profile, secret, payload, created, generation, &salt, &nonce)
}

/// Deterministic variant used by the conformance vectors: the caller fixes
/// salt and nonce so both implementations produce byte-identical containers.
pub fn build_container_sealed(
    profile: u64,
    secret: &[u8],
    payload: &Json,
    created: u64,
    generation: Option<u64>,
    salt: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>> {
    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        bail!("backup: salt must be 16 and nonce 12 octets");
    }
    let payload_map = payload
        .as_object()
        .ok_or_else(|| Error::new("backup: payload must be an object"))?;
    for label in [
        "state_version",
        "account",
        "contacts",
        "settings",
        "conversations_meta",
        "groups",
    ] {
        if !payload_map.contains_key(label) {
            bail!("backup: payload missing {label}");
        }
    }
    let cek = derive_cek(profile, secret, salt)?;
    let mut header = vec![
        (Value::Uint(0), Value::Uint(CONTAINER_FMT)),
        (Value::Uint(1), Value::Uint(profile)),
        (
            Value::Uint(2),
            Value::Map(match profile {
                PROFILE_PASSPHRASE => vec![
                    (Value::Uint(0), Value::Uint(KDF_ARGON2ID)),
                    (Value::Uint(1), Value::Uint(ARGON2ID_M_KIB as u64)),
                    (Value::Uint(2), Value::Uint(ARGON2ID_T as u64)),
                    (Value::Uint(3), Value::Uint(ARGON2ID_P as u64)),
                ],
                _ => vec![(Value::Uint(0), Value::Uint(KDF_HKDF_SHA256))],
            }),
        ),
        (Value::Uint(3), Value::Bytes(salt.to_vec())),
        (Value::Uint(4), Value::Bytes(nonce.to_vec())),
        (Value::Uint(5), Value::Uint(AEAD_AES_256_GCM)),
        (Value::Uint(6), Value::Uint(created)),
    ];
    if let Some(g) = generation {
        header.push((Value::Uint(7), Value::Uint(g)));
    }
    let header_bytes = cbor::encode(&Value::Map(header))?;
    let plaintext = cbor::encode(&json_to_cbor(payload)?)?;
    let mut aad = MAGIC.to_vec();
    aad.extend_from_slice(&header_bytes);
    let ct = seal(&cek, nonce, &plaintext, &aad)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ct);
    if out.len() > CONTAINER_CAP {
        bail!("backup: container exceeds the 512 KiB cap; export smaller data");
    }
    Ok(out)
}

/// The key profile named by a container's header, read without any secret:
/// the caller needs it to know whether to supply the root seed or the
/// passphrase. Light validation only; open_container validates fully.
pub fn peek_profile(bytes: &[u8]) -> Result<(u64, u64)> {
    if bytes.len() < MAGIC.len() + 2 || &bytes[..MAGIC.len()] != MAGIC {
        bail!("backup: not a Stillpost backup container");
    }
    let (header, _) = cbor::decode_prefix(&bytes[MAGIC.len()..])?;
    let pairs = cbor::as_map(&header)?;
    let find = |l: u64| {
        pairs
            .iter()
            .find(|(k, _)| matches!(k, Value::Uint(n) if *n == l))
            .map(|(_, v)| v)
    };
    let profile =
        cbor::as_uint(find(1).ok_or_else(|| Error::new("backup: header missing profile"))?)?;
    let kdf = cbor::as_map(find(2).ok_or_else(|| Error::new("backup: header missing kdf"))?)?;
    let kdf_id = cbor::as_uint(
        kdf.iter()
            .find(|(k, _)| matches!(k, Value::Uint(0)))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new("backup: kdf missing id"))?,
    )?;
    Ok((profile, kdf_id))
}

/// Opens one container envelope. `secret` matches the profile the header
/// names: root seed or passphrase. Decryption failure reports the same
/// error for a wrong key and for corruption (§4.4).
pub fn open_container(bytes: &[u8], secret: &[u8]) -> Result<(Json, Json)> {
    if bytes.len() < MAGIC.len() + 2 || &bytes[..MAGIC.len()] != MAGIC {
        bail!("backup: not a Stillpost backup container");
    }
    let (header, used) = cbor::decode_prefix(&bytes[MAGIC.len()..])?;
    let pairs = cbor::as_map(&header)?;
    let get = |l: u64| -> Result<&[u8]> {
        let v = pairs
            .iter()
            .find(|(k, _)| matches!(k, Value::Uint(n) if *n == l))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new(format!("backup: header missing label {l}")))?;
        cbor::as_bytes(v)
    };
    let get_uint = |l: u64| -> Result<u64> {
        let v = pairs
            .iter()
            .find(|(k, _)| matches!(k, Value::Uint(n) if *n == l))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new(format!("backup: header missing label {l}")))?;
        cbor::as_uint(v)
    };
    if get_uint(0)? != CONTAINER_FMT {
        bail!(
            "backup: container format {} is newer than this build supports",
            get_uint(0)?
        );
    }
    let profile = get_uint(1)?;
    if profile != PROFILE_SEED && profile != PROFILE_PASSPHRASE {
        bail!("backup: unknown key profile {profile}");
    }
    let kdf = cbor::as_map(
        pairs
            .iter()
            .find(|(k, _)| matches!(k, Value::Uint(2)))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new("backup: header missing kdf"))?,
    )?;
    let kdf_id = cbor::as_uint(
        kdf.iter()
            .find(|(k, _)| matches!(k, Value::Uint(0)))
            .map(|(_, v)| v)
            .ok_or_else(|| Error::new("backup: kdf missing id"))?,
    )?;
    match (profile, kdf_id) {
        (PROFILE_SEED, KDF_HKDF_SHA256) => {}
        (PROFILE_PASSPHRASE, KDF_ARGON2ID) => {
            let m = kdf.iter().find(|(k, _)| matches!(k, Value::Uint(1)));
            let t = kdf.iter().find(|(k, _)| matches!(k, Value::Uint(2)));
            let p = kdf.iter().find(|(k, _)| matches!(k, Value::Uint(3)));
            // Parameters weaker than the profile's floors are rejected:
            // a container that under-derives its key was not built by a
            // conforming implementation.
            let bad = |o: Option<&(Value, Value)>, floor: u64| {
                o.and_then(|(_, v)| cbor::as_uint(v).ok())
                    .is_none_or(|v| v < floor)
            };
            if bad(m, ARGON2ID_M_KIB as u64)
                || bad(t, ARGON2ID_T as u64)
                || bad(p, ARGON2ID_P as u64)
            {
                bail!("backup: kdf parameters below the profile floor");
            }
        }
        _ => bail!("backup: kdf does not match the profile"),
    }
    if get_uint(5)? != AEAD_AES_256_GCM {
        bail!("backup: unknown aead {}", get_uint(5)?);
    }
    let salt = get(3)?;
    let nonce = get(4)?;
    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        bail!("backup: header salt or nonce has the wrong length");
    }
    let cek = derive_cek(profile, secret, salt)?;
    let mut aad = MAGIC.to_vec();
    aad.extend_from_slice(&bytes[MAGIC.len()..MAGIC.len() + used]);
    let plaintext = open(&cek, nonce, &bytes[MAGIC.len() + used..], &aad)?;
    let payload = cbor_to_json(&crate::cbor::decode(&plaintext)?)?;
    if payload
        .get("state_version")
        .and_then(Json::as_u64)
        .is_none()
    {
        bail!("backup: payload missing state_version");
    }
    let meta = json!({
        "profile": profile, "created": get_uint(6)?,
        "gen": pairs.iter().find(|(k, _)| matches!(k, Value::Uint(7)))
            .and_then(|(_, v)| cbor::as_uint(v).ok()),
    });
    Ok((payload, meta))
}

fn derive_cek(profile: u64, secret: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let mut cek = [0u8; 32];
    match profile {
        PROFILE_SEED => {
            if secret.len() != 32 {
                bail!("backup: the seed profile takes the 32-octet root seed");
            }
            hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), secret)
                .expand(SEED_INFO, &mut cek)
                .map_err(|_| Error::new("backup: key derivation failed"))?;
        }
        PROFILE_PASSPHRASE => {
            if secret.is_empty() {
                bail!("backup: a passphrase is required for this container");
            }
            let params = argon2::Params::new(ARGON2ID_M_KIB, ARGON2ID_T, ARGON2ID_P, Some(32))
                .map_err(|_| Error::new("backup: kdf parameters invalid"))?;
            let a2 =
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
            let mut ikm = [0u8; 32];
            a2.hash_password_into(secret, salt, &mut ikm)
                .map_err(|_| Error::new("backup: key derivation failed"))?;
            hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), &ikm)
                .expand(PASSPHRASE_INFO, &mut cek)
                .map_err(|_| Error::new("backup: key derivation failed"))?;
        }
        _ => bail!("backup: unknown key profile {profile}"),
    }
    Ok(cek)
}

fn seal(cek: &[u8; 32], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let (mut ct, tag) = crypto::aes_gcm_encrypt(cek, nonce, plaintext, aad)?;
    ct.extend_from_slice(&tag);
    Ok(ct)
}

fn open(cek: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if ct.len() < 16 {
        bail!("backup: ciphertext too short");
    }
    let (body, tag) = ct.split_at(ct.len() - 16);
    crypto::aes_gcm_decrypt(cek, nonce, body, tag, aad)
        .map_err(|_| Error::new("backup: wrong key, or the container is corrupt"))
}

// ---------------------------------------------------------------------------
// JSON ↔ CBOR for the payload. The payload schema is maps, arrays, text,
// uints and bools only; anything else in a payload is a builder bug.
// ---------------------------------------------------------------------------

fn json_to_cbor(v: &Json) -> Result<cbor::Value> {
    Ok(match v {
        // Booleans are encoded as uint 0/1, the codebase's wire convention
        // (e.g. TRANSFER_PUT's `complete`); null is not a container value.
        Json::Null | Json::Bool(_) => {
            bail!("backup: use uint 0/1 for flags; null is not a container value")
        }
        Json::Number(n) => {
            let n = n
                .as_u64()
                .ok_or_else(|| Error::new("backup: numbers must be unsigned integers"))?;
            cbor::Value::Uint(n)
        }
        Json::String(s) => cbor::Value::Text(s.clone()),
        Json::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                out.push(json_to_cbor(item)?);
            }
            cbor::Value::Array(out)
        }
        Json::Object(o) => {
            // The payload schema uses TEXT keys throughout (§4.5); byte-shaped
            // values (account and root IDs, server IDs) are lowercase-hex text.
            let mut pairs: Vec<(cbor::Value, cbor::Value)> = Vec::with_capacity(o.len());
            for (k, val) in o {
                pairs.push((cbor::Value::Text(k.clone()), json_to_cbor(val)?));
            }
            cbor::Value::Map(pairs)
        }
    })
}

fn cbor_to_json(v: &cbor::Value) -> Result<Json> {
    Ok(match v {
        cbor::Value::Uint(n) => json!(n),
        cbor::Value::NInt(_) => bail!("backup: negative integers are not container values"),
        cbor::Value::Bytes(b) => json!(crate::conformance::hex(b)),
        cbor::Value::Text(s) => json!(s),
        cbor::Value::Array(a) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                out.push(cbor_to_json(item)?);
            }
            Json::Array(out)
        }
        cbor::Value::Map(pairs) => {
            let mut out = serde_json::Map::new();
            for (k, val) in pairs {
                match k {
                    cbor::Value::Uint(n) => out.insert(n.to_string(), cbor_to_json(val)?),
                    cbor::Value::Text(s) => out.insert(s.clone(), cbor_to_json(val)?),
                    _ => bail!("backup: object keys must be text or uint"),
                };
            }
            Json::Object(out)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::hex;

    #[test]
    fn phrase_bip39_reference_vector() {
        // The all-zeroes 256-bit seed is the documented BIP-39 24-word
        // reference: 23 × "abandon" then "art" ("about" is the 12-word case).
        let seed = [0u8; 32];
        let phrase = phrase_from_seed(&seed).unwrap();
        let words: Vec<&str> = phrase.split(' ').collect();
        assert_eq!(words.len(), 24);
        assert_eq!(words[..23], ["abandon"; 23]);
        assert_eq!(words[23], "art");
        assert_eq!(seed_from_phrase(&phrase).unwrap(), seed);
    }

    #[test]
    fn phrase_checksum_and_rejects() {
        let seed = crypto::random_vec(32).unwrap();
        let phrase = phrase_from_seed(&seed).unwrap();
        assert_eq!(seed_from_phrase(&phrase).unwrap()[..], seed[..]);
        // Wrong word count and checksum failure both refuse.
        assert!(
            seed_from_phrase(&phrase.split(' ').take(23).collect::<Vec<_>>().join(" ")).is_err()
        );
        let mut bad = phrase.clone();
        bad.replace_range(0..7, "abouct "); // plausible word, wrong checksum
        assert!(
            seed_from_phrase(&bad).is_err(),
            "a mistyped word must fail the checksum"
        );
    }

    #[test]
    fn container_roundtrip_both_profiles() {
        let payload = json!({
            "state_version": 1,
            "account": {"0": hex(&[7u8; 48]), "1": hex(&[8u8; 44])},
            "contacts": [], "settings": {}, "conversations_meta": [],
            "groups": [],
        });
        let seed = crypto::random_vec(32).unwrap();
        let c1 = build_container(PROFILE_SEED, &seed, &payload, 1700000000, Some(3)).unwrap();
        assert!(c1.len() < CONTAINER_CAP);
        let (p, m) = open_container(&c1, &seed).unwrap();
        assert_eq!(p, payload);
        assert_eq!(m["profile"], 1);
        assert_eq!(m["gen"], 3);
        // The seed profile must NOT open with an arbitrary passphrase.
        assert!(open_container(&c1, b"hunter2").is_err());
        // Passphrase profile.
        let c2 = build_container(
            PROFILE_PASSPHRASE,
            b"correct horse battery staple",
            &payload,
            1700000000,
            None,
        )
        .unwrap();
        let (p2, m2) = open_container(&c2, b"correct horse battery staple").unwrap();
        assert_eq!(p2, payload);
        assert_eq!(m2["profile"], 2);
        assert!(m2["gen"].is_null());
        assert!(open_container(&c2, b"wrong").is_err());
        // Magic and header tampering are refused.
        let mut bad_magic = c1.clone();
        bad_magic[0] = b'X';
        assert!(open_container(&bad_magic, &seed).is_err());
        let mut bad_header = c1.clone();
        bad_header[MAGIC.len() + 2] ^= 0x01;
        assert!(open_container(&bad_header, &seed).is_err());
        // Truncation is refused.
        assert!(open_container(&c1[..c1.len() - 8], &seed).is_err());
        // Payload missing a required field refuses at build time.
        assert!(
            build_container(PROFILE_SEED, &seed, &json!({"state_version": 1}), 0, None).is_err()
        );
    }

    #[test]
    fn container_deterministic_header() {
        // Two containers from the same inputs differ (fresh salt+nonce), but
        // their decoded headers agree except for salt/nonce/created.
        let payload = json!({
            "state_version": 1, "account": {}, "contacts": [], "settings": {},
            "conversations_meta": [], "groups": [],
        });
        let seed = [9u8; 32];
        let a = build_container(PROFILE_SEED, &seed, &payload, 42, None).unwrap();
        let b = build_container(PROFILE_SEED, &seed, &payload, 42, None).unwrap();
        assert_ne!(a, b, "fresh salt and nonce per write");
        let (_, ma) = open_container(&a, &seed).unwrap();
        let (_, mb) = open_container(&b, &seed).unwrap();
        assert_eq!(ma["profile"], mb["profile"]);
    }
}

#[cfg(test)]
mod kat_print {
    use super::*;

    /// SPECIFICATION-1.1 §4.8: the fixture phrase for entropy [0xAB; 32] is
    /// a pinned constant of the conformance suite; both implementations
    /// carry it. Change either side only together.
    #[test]
    fn phrase_fixture_kat() {
        let entropy = [0xABu8; 32];
        let phrase = phrase_from_seed(&entropy).unwrap();
        assert_eq!(
            phrase,
            "produce front turtle firm rival still push install produce front turtle firm rival still push install produce front turtle firm rival still push infant"
        );
        assert_eq!(seed_from_phrase(&phrase).unwrap(), entropy);
    }
}
