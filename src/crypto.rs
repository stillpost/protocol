//! SPT/1 cryptographic profile (specification §3), mirroring the Go
//! `cryptox` package: ML-DSA-87 (FIPS 204), ML-KEM-1024 (FIPS 203), SHA-384
//! fingerprints, HKDF-SHA-256 per the CMS KEM profile (RFC 9936/9629),
//! AES-256 key wrap (RFC 3394), and AES-256-GCM.
//!
//! Wire-visible constants live here and only here.
//!
//! Key material crosses implementation boundaries in FIPS seed form:
//! 32-byte ML-DSA seeds (xi) and 64-byte ML-KEM seeds (d || z). This is
//! what Go's `crypto/mldsa` and `crypto/mlkem` serialise, so fixtures are
//! interchangeable without any private-key format conversion.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use aes_kw::KwAes256;
use hkdf::Hkdf;
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer, Verifier};
use ml_dsa::{MlDsa87, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};
use sha2::{Digest, Sha256, Sha384};

use crate::der;
use crate::{Error, Result, bail};

// Wire constants (specification §4.7).
pub const CONTENT_TYPE: &str = "application/stillpost-spt1+cbor";
pub const EXTERNAL_AAD: &str = "Stillpost SPT/1 Envelope";
pub const CONVERSATION_DOMAIN_SEP: &str = "Stillpost SPT/1 conversation";

// Algorithm identifiers.
pub const OID_MLDSA87: &str = "2.16.840.1.101.3.4.3.19"; // RFC 9881
pub const OID_MLKEM1024: &str = "2.16.840.1.101.3.4.4.3"; // RFC 9935
pub const OID_AES256_GCM: &str = "2.16.840.1.101.3.4.1.46"; // RFC 5084
pub const OID_AES256_WRAP: &str = "2.16.840.1.101.3.4.1.45"; // RFC 3394
pub const OID_HKDF_SHA256: &str = "1.2.840.113549.1.9.16.3.28"; // RFC 8619
pub const OID_DATA: &str = "1.2.840.113549.1.7.1";
pub const OID_ORI_KEM: &str = "1.2.840.113549.1.9.16.13.3"; // RFC 9629

/// IANA COSE algorithm identifier for ML-DSA-87 (RFC 9964).
pub const COSE_ALG_MLDSA87: i64 = -50;

pub const MLKEM1024_PUB_SIZE: usize = 1568;
pub const MLKEM1024_SEED_SIZE: usize = 64;
pub const MLDSA87_PUB_SIZE: usize = 2592;
pub const MLDSA87_SEED_SIZE: usize = 32;
pub const MLDSA87_SIG_SIZE: usize = 4627;
pub const FINGERPRINT_SIZE: usize = 48;

pub type SignKey = SigningKey<MlDsa87>;
pub type VerifyKey = VerifyingKey<MlDsa87>;
pub type DecapKey = DecapsulationKey<MlKem1024>;
pub type EncapKey = EncapsulationKey<MlKem1024>;

/// Fills `buf` from the platform CSPRNG. Failure is fatal (§3.1): there is
/// no fallback to predictable randomness.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::new(format!("crypto: CSPRNG failure: {e}")))
}

pub fn random_vec(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    random_bytes(&mut v)?;
    Ok(v)
}

// ---------------------------------------------------------------------------
// ML-DSA-87
// ---------------------------------------------------------------------------

pub fn mldsa_from_seed(seed: &[u8]) -> Result<SignKey> {
    if seed.len() != MLDSA87_SEED_SIZE {
        bail!("crypto: ML-DSA seed must be 32 bytes");
    }
    let s = ml_dsa::Seed::try_from(seed).map_err(|_| Error::new("crypto: bad ML-DSA seed"))?;
    Ok(SignKey::from_seed(&s))
}

pub fn mldsa_public_bytes(sk: &SignKey) -> Vec<u8> {
    sk.verifying_key().to_bytes().to_vec()
}

/// DER SubjectPublicKeyInfo (RFC 9881): AlgID with absent parameters, raw
/// public key in the BIT STRING.
pub fn mldsa_spki(sk: &SignKey) -> Vec<u8> {
    spki(OID_MLDSA87, &mldsa_public_bytes(sk))
}

pub fn parse_mldsa_spki(spki_der: &[u8]) -> Result<VerifyKey> {
    let raw = parse_spki(spki_der, OID_MLDSA87, MLDSA87_PUB_SIZE, "ML-DSA-87")?;
    VerifyKey::new_from_slice(&raw).map_err(|_| Error::new("crypto: invalid ML-DSA-87 public key"))
}

/// Signs with the empty context string required by RFC 9964 / §3.3. This
/// uses the deterministic FIPS 204 variant; Go uses the hedged variant.
/// Both produce signatures every conforming verifier accepts.
pub fn sign(sk: &SignKey, msg: &[u8]) -> Vec<u8> {
    let sig: Signature<MlDsa87> = sk.sign(msg);
    sig.to_vec()
}

pub fn verify(pk: &VerifyKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != MLDSA87_SIG_SIZE {
        bail!("crypto: ML-DSA-87 signature has wrong length");
    }
    let s = Signature::<MlDsa87>::try_from(sig)
        .map_err(|_| Error::new("crypto: malformed ML-DSA signature"))?;
    pk.verify(msg, &s)
        .map_err(|_| Error::new("crypto: ML-DSA signature invalid"))
}

// ---------------------------------------------------------------------------
// ML-KEM-1024
// ---------------------------------------------------------------------------

pub fn mlkem_from_seed(seed: &[u8]) -> Result<DecapKey> {
    if seed.len() != MLKEM1024_SEED_SIZE {
        bail!("crypto: ML-KEM seed must be 64 bytes");
    }
    let s = ml_kem::Seed::try_from(seed).map_err(|_| Error::new("crypto: bad ML-KEM seed"))?;
    Ok(DecapKey::from_seed(s))
}

pub fn mlkem_public_bytes(dk: &DecapKey) -> Vec<u8> {
    dk.encapsulation_key().to_bytes().to_vec()
}

pub fn mlkem_spki(dk: &DecapKey) -> Vec<u8> {
    spki(OID_MLKEM1024, &mlkem_public_bytes(dk))
}

pub fn parse_mlkem_spki(spki_der: &[u8]) -> Result<EncapKey> {
    let raw = parse_spki(spki_der, OID_MLKEM1024, MLKEM1024_PUB_SIZE, "ML-KEM-1024")?;
    let key = ml_kem::kem::Key::<EncapKey>::try_from(raw.as_slice())
        .map_err(|_| Error::new("crypto: bad ML-KEM key length"))?;
    EncapKey::new(&key).map_err(|_| Error::new("crypto: invalid ML-KEM-1024 public key"))
}

/// Encapsulates to `ek`, returning (shared secret, ciphertext).
pub fn encapsulate(ek: &EncapKey) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut m = [0u8; 32];
    random_bytes(&mut m)?;
    let m = ml_kem::B32::from(m);
    let (ct, ss) = ek.encapsulate_deterministic(&m);
    Ok((ss.to_vec(), ct.to_vec()))
}

pub fn decapsulate(dk: &DecapKey, ct: &[u8]) -> Result<Vec<u8>> {
    let ss = dk
        .decapsulate_slice(ct)
        .map_err(|_| Error::new("crypto: ML-KEM ciphertext has wrong length"))?;
    Ok(ss.to_vec())
}

// ---------------------------------------------------------------------------
// SPKI helpers, fingerprints, identities
// ---------------------------------------------------------------------------

fn spki(oid: &str, raw: &[u8]) -> Vec<u8> {
    der::seq(&[&der::seq(&[&der::oid(oid)]), &der::bit_string(raw)])
}

fn parse_spki(spki_der: &[u8], oid: &str, size: usize, name: &str) -> Result<Vec<u8>> {
    let (n, rest) = der::parse(spki_der)?;
    if !rest.is_empty() {
        bail!("crypto: trailing bytes after SPKI");
    }
    let kids = n.expect_seq()?;
    if kids.len() != 2 {
        bail!("crypto: SPKI must have two elements");
    }
    if !kids[0].is_alg_id(oid) {
        bail!("crypto: SPKI algorithm is not {name}");
    }
    let bs = &kids[1];
    if bs.class != 0 || bs.tag != 0x03 || bs.constructed {
        bail!("crypto: subjectPublicKey must be a BIT STRING");
    }
    if bs.content.first() != Some(&0x00) {
        bail!("crypto: BIT STRING must have zero unused bits");
    }
    let raw = &bs.content[1..];
    if raw.len() != size {
        bail!(
            "crypto: {name} public key must be {size} bytes, got {}",
            raw.len()
        );
    }
    Ok(raw.to_vec())
}

pub fn fingerprint(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}

/// Raw SHA-256. Used for the pairing beacon lookup key (§17.1): the relay
/// learns H(secret) but never the secret itself.
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn account_id(root_spki: &[u8]) -> Vec<u8> {
    fingerprint(root_spki)
}

/// Conversation ID (§4.6): SHA-384(domain || 0x00 || lo || hi).
pub fn conversation_id(a: &[u8], b: &[u8]) -> Result<Vec<u8>> {
    if a.len() != FINGERPRINT_SIZE || b.len() != FINGERPRINT_SIZE {
        bail!("crypto: account IDs must be 48 octets");
    }
    let (lo, hi) = if b < a { (b, a) } else { (a, b) };
    let mut h = Sha384::new();
    h.update(CONVERSATION_DOMAIN_SEP.as_bytes());
    h.update([0u8]);
    h.update(lo);
    h.update(hi);
    Ok(h.finalize().to_vec())
}

// ---------------------------------------------------------------------------
// CMS KEM key derivation and wrapping
// ---------------------------------------------------------------------------

/// DER CMSORIforKEMOtherInfo { wrap AlgID, kekLength } (ukm omitted).
pub fn kem_other_info(wrap_alg_id: &[u8], kek_length: u64) -> Vec<u8> {
    der::seq(&[wrap_alg_id, &der::int(kek_length)])
}

/// HKDF-SHA-256, empty salt, CMSORIforKEMOtherInfo as info (RFC 9936 §2.2.1).
pub fn derive_kek(shared: &[u8], other_info: &[u8], kek_length: usize) -> Result<Vec<u8>> {
    if kek_length == 0 || kek_length > 255 {
        bail!("crypto: KEK length out of range");
    }
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut okm = vec![0u8; kek_length];
    hk.expand(other_info, &mut okm)
        .map_err(|_| Error::new("crypto: HKDF expand failed"))?;
    Ok(okm)
}

pub fn aes_key_wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let kw =
        KwAes256::new_from_slice(kek).map_err(|_| Error::new("crypto: KEK must be 256 bits"))?;
    let mut buf = vec![0u8; key.len() + 8];
    let out = kw
        .wrap_key(key, &mut buf)
        .map_err(|_| Error::new("crypto: key wrap failed"))?;
    Ok(out.to_vec())
}

pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>> {
    if wrapped.len() < 24 {
        bail!("crypto: wrapped key too short");
    }
    let kw =
        KwAes256::new_from_slice(kek).map_err(|_| Error::new("crypto: KEK must be 256 bits"))?;
    let mut buf = vec![0u8; wrapped.len() - 8];
    let out = kw
        .unwrap_key(wrapped, &mut buf)
        .map_err(|_| Error::new("crypto: AES key unwrap integrity check failed"))?;
    Ok(out.to_vec())
}

// ---------------------------------------------------------------------------
// AES-256-GCM (12-byte nonce, 16-byte tag)
// ---------------------------------------------------------------------------

pub fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    pt: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if nonce.len() != 12 {
        bail!("crypto: nonce must be 12 octets");
    }
    let c = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::new("crypto: AES-GCM key must be 32 bytes"))?;
    let n = aes_gcm::Nonce::try_from(nonce).map_err(|_| Error::new("crypto: bad nonce"))?;
    let mut sealed = c
        .encrypt(&n, Payload { msg: pt, aad })
        .map_err(|_| Error::new("crypto: AES-GCM encrypt failed"))?;
    let tag = sealed.split_off(sealed.len() - 16);
    Ok((sealed, tag))
}

pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ct: &[u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        bail!("crypto: nonce must be 12 octets");
    }
    if tag.len() != 16 {
        bail!("crypto: tag must be 16 octets");
    }
    let c = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Error::new("crypto: AES-GCM key must be 32 bytes"))?;
    let n = aes_gcm::Nonce::try_from(nonce).map_err(|_| Error::new("crypto: bad nonce"))?;
    let mut buf = ct.to_vec();
    buf.extend_from_slice(tag);
    c.decrypt(&n, Payload { msg: &buf, aad })
        .map_err(|_| Error::new("crypto: AES-GCM authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc3394_256() {
        let kek = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let key = hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
        let want =
            hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
        let w = aes_key_wrap(&kek, &key).unwrap();
        assert_eq!(w, want);
        assert_eq!(aes_key_unwrap(&kek, &w).unwrap(), key);
        let mut bad = w.clone();
        bad[0] ^= 1;
        assert!(aes_key_unwrap(&kek, &bad).is_err());
    }

    #[test]
    fn mldsa_round_trip() {
        let sk = mldsa_from_seed(&random_vec(32).unwrap()).unwrap();
        let spki = mldsa_spki(&sk);
        let pk = parse_mldsa_spki(&spki).unwrap();
        let sig = sign(&sk, b"msg");
        assert_eq!(sig.len(), MLDSA87_SIG_SIZE);
        verify(&pk, b"msg", &sig).unwrap();
        assert!(verify(&pk, b"msh", &sig).is_err());
    }

    #[test]
    fn mlkem_round_trip() {
        let dk = mlkem_from_seed(&random_vec(64).unwrap()).unwrap();
        let ek = parse_mlkem_spki(&mlkem_spki(&dk)).unwrap();
        let (ss, ct) = encapsulate(&ek).unwrap();
        assert_eq!(decapsulate(&dk, &ct).unwrap(), ss);
    }

    #[test]
    fn conversation_id_symmetric() {
        let a = vec![0x0a; 48];
        let b = vec![0x0b; 48];
        assert_eq!(
            conversation_id(&a, &b).unwrap(),
            conversation_id(&b, &a).unwrap()
        );
    }

    #[test]
    fn gcm_round_trip() {
        let k = random_vec(32).unwrap();
        let n = random_vec(12).unwrap();
        let (ct, tag) = aes_gcm_encrypt(&k, &n, b"hello", b"").unwrap();
        assert_eq!(aes_gcm_decrypt(&k, &n, &ct, &tag, b"").unwrap(), b"hello");
        let mut t2 = tag.clone();
        t2[0] ^= 1;
        assert!(aes_gcm_decrypt(&k, &n, &ct, &t2, b"").is_err());
    }
}
