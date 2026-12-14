//! PAMP key hierarchy (core draft: Identity and Key agreement).
//!
//! Root: Ed448 signature plus ML-KEM-1024. Device: Ed448 plus ML-DSA-87
//! signatures, X448 plus ML-KEM-1024 KEM. The intro KEM is the X-Wing
//! combiner from the core draft.

use aes_gcm::aead::{Aead, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce};
use ed448_goldilocks::{
    EdwardsScalarBytes, Signature as EdSignature, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::signature::{Keypair, SignatureEncoding, Signer, Verifier};
use ml_dsa::{
    MlDsa87, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem1024};
use sha2::{Digest, Sha512};

use crate::{Error, Result};

pub const ED448_PUB_SIZE: usize = 57;
pub const ED448_SIG_SIZE: usize = 114;
pub const X448_PUB_SIZE: usize = 56;
pub const MLKEM1024_PUB_SIZE: usize = 1568;
pub const MLDSA87_PUB_SIZE: usize = 2592;
pub const MLDSA87_SIG_SIZE: usize = 4627;

// --- crypto.cddl: algorithm identifiers (registry values) ---

/// crypto.cddl `alg-kem-hybrid`: X448 + ML-KEM-1024, the PAMP dual-PRF
/// combiner.
pub const ALG_KEM_HYBRID: u64 = 1;
/// crypto.cddl `alg-sig-hybrid`: Ed448 + ML-DSA-87.
pub const ALG_SIG_HYBRID: u64 = 1;
/// crypto.cddl `alg-aead-aes`: AES-256-GCM.
pub const ALG_AEAD_AES: u64 = 1;
/// crypto.cddl `alg-aead-chacha`: ChaCha20-Poly1305.
pub const ALG_AEAD_CHACHA: u64 = 2;
/// crypto.cddl `alg-hash-sha512`.
pub const ALG_HASH_SHA512: u64 = 1;
/// crypto.cddl `alg-hash-sha3-256`.
pub const ALG_HASH_SHA3_256: u64 = 2;
/// crypto.cddl `alg-hash-blake3`.
pub const ALG_HASH_BLAKE3: u64 = 3;

/// crypto.cddl `ratchet-mac`: `bytes .size 16`, the truncated
/// per-message MAC.
pub const RATCHET_MAC_SIZE: usize = 16;
/// crypto.cddl `aead-nonce`: `bytes .size 12`.
pub const AEAD_NONCE_SIZE: usize = 12;

// Byte orders, as the core draft fixes them: a hybrid signature is
// ml-dsa-87-sig || ed448-sig (the post-quantum half first), a plain
// concatenation of two independent signatures over the same message,
// not the composite construction of RFC 10073 (core draft, "Root
// keys"); a device signature key is ml-dsa-87-pk || ed448-pk
// (crypto.cddl); the root public key is ed448-pk || ml-dsa-87-pk ||
// ml-kem-1024-pk (core draft, "Root keys").

/// crypto.cddl `hybrid-sig-pk`: `bytes .size 2649`.
/// crypto.cddl `root-pk`: `bytes .size 4217` (see ROOT_PK_SIZE).
pub const ROOT_SIG_PK_SIZE: usize = MLDSA87_PUB_SIZE + ED448_PUB_SIZE;
pub const ROOT_PK_SIZE: usize = ROOT_SIG_PK_SIZE + MLKEM1024_PUB_SIZE;
pub const DEVICE_SIG_PK_SIZE: usize = MLDSA87_PUB_SIZE + ED448_PUB_SIZE;
pub const DEVICE_KEM_PK_SIZE: usize = X448_PUB_SIZE + MLKEM1024_PUB_SIZE;
/// crypto.cddl `hybrid-sig`: `bytes .size 4741`. crypto.cddl `root-sig`
/// is the same type.
pub const HYBRID_SIG_SIZE: usize = MLDSA87_SIG_SIZE + ED448_SIG_SIZE;
pub const HYBRID_KEM_CT_SIZE: usize = X448_PUB_SIZE + MLKEM1024_PUB_SIZE;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| Error::new(format!("crypto: CSPRNG failure: {e}")))?;
    Ok(b)
}

fn ed_key(seed: &[u8; ED448_PUB_SIZE]) -> EdSigningKey {
    let mut bytes = EdwardsScalarBytes::default();
    bytes.copy_from_slice(seed);
    EdSigningKey::from(bytes)
}

fn ed_public(sk: &EdSigningKey) -> Vec<u8> {
    sk.verifying_key().as_ref().to_vec()
}

fn ed_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if pk.len() != ED448_PUB_SIZE || sig.len() != ED448_SIG_SIZE {
        return Err(Error::new("crypto: bad Ed448 key or signature length"));
    }
    let pk: [u8; ED448_PUB_SIZE] = pk
        .try_into()
        .map_err(|_| Error::new("crypto: bad Ed448 key"))?;
    let vk = EdVerifyingKey::from_bytes(&pk).map_err(|_| Error::new("crypto: bad Ed448 key"))?;
    let sig = EdSignature::try_from(sig).map_err(|_| Error::new("crypto: bad Ed448 signature"))?;
    vk.verify(msg, &sig)
        .map_err(|_| Error::new("crypto: Ed448 signature invalid"))
}

// ---------------------------------------------------------------------------
// Root keys
// ---------------------------------------------------------------------------

/// The root key signs with both halves: ML-DSA-87 and Ed448.
pub struct RootSecretKey {
    ed: EdSigningKey,
    ml: MlSigningKey<MlDsa87>,
    kem: DecapsulationKey<MlKem1024>,
    seed_ed: [u8; ED448_PUB_SIZE],
    seed_ml: [u8; 32],
    seed_kem: [u8; 64],
}

impl RootSecretKey {
    pub fn to_seed(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ED448_PUB_SIZE + 32 + 64);
        out.extend_from_slice(&self.seed_ed);
        out.extend_from_slice(&self.seed_ml);
        out.extend_from_slice(&self.seed_kem);
        out
    }

    pub fn public(&self) -> RootPublicKey {
        RootPublicKey {
            ed: ed_public(&self.ed),
            ml: self.ml.verifying_key().to_bytes().to_vec(),
            kem: self.kem.encapsulation_key().to_bytes().to_vec(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != ED448_PUB_SIZE + 32 + 64 {
            return Err(Error::new("crypto: bad root seed length"));
        }
        let seed_ed: [u8; ED448_PUB_SIZE] = seed[..ED448_PUB_SIZE].try_into().expect("57 bytes");
        let seed_ml: [u8; 32] = seed[ED448_PUB_SIZE..ED448_PUB_SIZE + 32]
            .try_into()
            .expect("32 bytes");
        let seed_kem: [u8; 64] = seed[ED448_PUB_SIZE + 32..].try_into().expect("64 bytes");
        let kem_seed = ml_kem::Seed::try_from(&seed_kem[..])
            .map_err(|_| Error::new("crypto: bad ML-KEM seed"))?;
        let ml_seed = ml_dsa::Seed::try_from(&seed_ml[..])
            .map_err(|_| Error::new("crypto: bad ML-DSA seed"))?;
        Ok(RootSecretKey {
            ed: ed_key(&seed_ed),
            ml: MlSigningKey::from_seed(&ml_seed),
            kem: DecapsulationKey::from_seed(kem_seed),
            seed_ed,
            seed_ml,
            seed_kem,
        })
    }
}

#[derive(Clone, Debug)]
pub struct RootPublicKey {
    pub ed: Vec<u8>,
    pub ml: Vec<u8>,
    pub kem: Vec<u8>,
}

impl RootPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROOT_PK_SIZE);
        out.extend_from_slice(&self.ed);
        out.extend_from_slice(&self.ml);
        out.extend_from_slice(&self.kem);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROOT_PK_SIZE {
            return Err(Error::new("crypto: bad root public key length"));
        }
        Ok(Self {
            ed: bytes[..ED448_PUB_SIZE].to_vec(),
            ml: bytes[ED448_PUB_SIZE..ROOT_SIG_PK_SIZE].to_vec(),
            kem: bytes[ROOT_SIG_PK_SIZE..].to_vec(),
        })
    }
}

pub fn root_keygen() -> Result<(RootSecretKey, RootPublicKey)> {
    let seed_ed = random()?;
    let seed_ml = random::<32>()?;
    let seed_kem = random::<64>()?;
    let ed = ed_key(&seed_ed);
    let ml_seed =
        ml_dsa::Seed::try_from(&seed_ml[..]).map_err(|_| Error::new("crypto: bad ML-DSA seed"))?;
    let ml = MlSigningKey::from_seed(&ml_seed);
    let kem_seed =
        ml_kem::Seed::try_from(&seed_kem[..]).map_err(|_| Error::new("crypto: bad ML-KEM seed"))?;
    let kem = DecapsulationKey::from_seed(kem_seed);
    let public = RootPublicKey {
        ed: ed_public(&ed),
        ml: ml.verifying_key().to_bytes().to_vec(),
        kem: kem.encapsulation_key().to_bytes().to_vec(),
    };
    Ok((
        RootSecretKey {
            ed,
            ml,
            kem,
            seed_ed,
            seed_ml,
            seed_kem,
        },
        public,
    ))
}

pub fn root_sign(sk: &RootSecretKey, msg: &[u8]) -> Vec<u8> {
    let ml = sk.ml.sign(msg);
    let ed = sk.ed.sign(msg).to_bytes();
    let mut out = Vec::with_capacity(HYBRID_SIG_SIZE);
    out.extend_from_slice(&ml.to_bytes());
    out.extend_from_slice(&ed);
    out
}

pub fn root_verify(pk: &RootPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != HYBRID_SIG_SIZE {
        return Err(Error::new("crypto: bad hybrid root signature length"));
    }
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&pk.ml[..])
        .map_err(|_| Error::new("crypto: bad ML-DSA root public key"))?;
    let ml_pk = MlVerifyingKey::decode(&enc);
    let ml_sig = MlSignature::<MlDsa87>::try_from(&sig[..MLDSA87_SIG_SIZE])
        .map_err(|_| Error::new("crypto: bad ML-DSA root signature"))?;
    ml_pk
        .verify(msg, &ml_sig)
        .map_err(|_| Error::new("crypto: ML-DSA root signature invalid"))?;
    ed_verify(&pk.ed, msg, &sig[MLDSA87_SIG_SIZE..])
}

/// Derives the backup key from a password and a salt (Argon2id).
pub fn backup_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = argon2::Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| Error::new(format!("crypto: Argon2 params: {e}")))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| Error::new(format!("crypto: Argon2: {e}")))?;
    Ok(key)
}

pub fn backup_seal(payload: &[u8], password: &str) -> Result<crate::BackupContainer> {
    let salt = random::<16>()?;
    let nonce = random::<12>()?;
    let key = backup_key(password, &salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| Error::new("crypto: bad backup key"))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), payload)
        .map_err(|_| Error::new("crypto: backup encrypt failed"))?;
    Ok(crate::BackupContainer {
        version: 1,
        payload_ct: ct,
        salt: salt.to_vec(),
        nonce: nonce.to_vec(),
    })
}

pub fn backup_open(container: &crate::BackupContainer, password: &str) -> Result<Vec<u8>> {
    if container.nonce.len() != 12 {
        return Err(Error::new("crypto: bad backup nonce"));
    }
    let key = backup_key(password, &container.salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| Error::new("crypto: bad backup key"))?;
    cipher
        .decrypt(
            Nonce::from_slice(&container.nonce),
            container.payload_ct.as_slice(),
        )
        .map_err(|_| Error::new("crypto: backup password or data invalid"))
}

pub fn device_id(sig: &DeviceSigPublicKey, kem: &KemPublicKey) -> Result<[u8; 16]> {
    let mut bytes = sig.to_bytes();
    bytes.extend_from_slice(&kem.to_bytes());
    let mut h = Sha512::new();
    h.update(b"pamp/device-id/1");
    h.update(crate::encode(&crate::Value::Bytes(bytes))?);
    let out = h.finalize();
    Ok(out[..16].try_into().expect("16 bytes"))
}

/// The account identifier of a root public key given as its raw
/// canonical encoding: SHA-512("pamp/account-id/1" ||
/// deterministic-CBOR(bytes(pk)))[0:48]. (core draft, "Account
/// identifiers"; locator draft, "Schema" field 13)
pub fn account_id_from_pk_bytes(pk: &[u8]) -> Result<[u8; 48]> {
    let mut h = Sha512::new();
    h.update(b"pamp/account-id/1");
    h.update(crate::encode(&crate::Value::Bytes(pk.to_vec()))?);
    let out = h.finalize();
    Ok(out[..48].try_into().expect("48 bytes"))
}

pub fn account_id(pk: &RootPublicKey) -> Result<[u8; 48]> {
    account_id_from_pk_bytes(&pk.to_bytes())
}

// ---------------------------------------------------------------------------
// Device signature keys
// ---------------------------------------------------------------------------

pub struct DeviceSigSecretKey {
    ed: EdSigningKey,
    ml: MlSigningKey<MlDsa87>,
    seed_ed: [u8; ED448_PUB_SIZE],
    seed_ml: [u8; 32],
}

impl DeviceSigSecretKey {
    pub fn to_seed(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ED448_PUB_SIZE + 32);
        out.extend_from_slice(&self.seed_ed);
        out.extend_from_slice(&self.seed_ml);
        out
    }

    pub fn public(&self) -> DeviceSigPublicKey {
        DeviceSigPublicKey {
            ed: ed_public(&self.ed),
            ml: self.ml.verifying_key().to_bytes().to_vec(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != ED448_PUB_SIZE + 32 {
            return Err(Error::new("crypto: bad device signature seed length"));
        }
        let seed_ed: [u8; ED448_PUB_SIZE] = seed[..ED448_PUB_SIZE].try_into().expect("57 bytes");
        let seed_ml: [u8; 32] = seed[ED448_PUB_SIZE..].try_into().expect("32 bytes");
        let ml_seed = ml_dsa::Seed::try_from(&seed_ml[..])
            .map_err(|_| Error::new("crypto: bad ML-DSA seed"))?;
        Ok(DeviceSigSecretKey {
            ed: ed_key(&seed_ed),
            ml: MlSigningKey::from_seed(&ml_seed),
            seed_ed,
            seed_ml,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DeviceSigPublicKey {
    pub ed: Vec<u8>,
    pub ml: Vec<u8>,
}

impl DeviceSigPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DEVICE_SIG_PK_SIZE);
        out.extend_from_slice(&self.ml);
        out.extend_from_slice(&self.ed);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DEVICE_SIG_PK_SIZE {
            return Err(Error::new("crypto: bad device signature key length"));
        }
        Ok(Self {
            ml: bytes[..MLDSA87_PUB_SIZE].to_vec(),
            ed: bytes[MLDSA87_PUB_SIZE..].to_vec(),
        })
    }
}

pub fn device_sig_keygen() -> Result<(DeviceSigSecretKey, DeviceSigPublicKey)> {
    let seed_ed = random()?;
    let seed_ml = random::<32>()?;
    let ed = ed_key(&seed_ed);
    let ml_seed =
        ml_dsa::Seed::try_from(&seed_ml[..]).map_err(|_| Error::new("crypto: bad ML-DSA seed"))?;
    let ml = MlSigningKey::from_seed(&ml_seed);
    let public = DeviceSigPublicKey {
        ed: ed_public(&ed),
        ml: ml.verifying_key().to_bytes().to_vec(),
    };
    Ok((
        DeviceSigSecretKey {
            ed,
            ml,
            seed_ed,
            seed_ml,
        },
        public,
    ))
}

pub fn device_sign(sk: &DeviceSigSecretKey, msg: &[u8]) -> Vec<u8> {
    let ml = sk.ml.sign(msg);
    let ed = sk.ed.sign(msg).to_bytes();
    let mut out = Vec::with_capacity(HYBRID_SIG_SIZE);
    out.extend_from_slice(&ml.to_bytes());
    out.extend_from_slice(&ed);
    out
}

pub fn device_verify(pk: &DeviceSigPublicKey, msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != HYBRID_SIG_SIZE {
        return Err(Error::new("crypto: bad hybrid signature length"));
    }
    let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&pk.ml[..])
        .map_err(|_| Error::new("crypto: bad ML-DSA public key"))?;
    let ml_pk = MlVerifyingKey::decode(&enc);
    let ml_sig = MlSignature::<MlDsa87>::try_from(&sig[..MLDSA87_SIG_SIZE])
        .map_err(|_| Error::new("crypto: bad ML-DSA signature"))?;
    ml_pk
        .verify(msg, &ml_sig)
        .map_err(|_| Error::new("crypto: ML-DSA signature invalid"))?;
    ed_verify(&pk.ed, msg, &sig[MLDSA87_SIG_SIZE..])
}

// ---------------------------------------------------------------------------
// Device KEM keys and the X-Wing intro combiner
// ---------------------------------------------------------------------------

pub struct KemSecretKey {
    x: x448::StaticSecret,
    ml: DecapsulationKey<MlKem1024>,
    seed_x: [u8; 56],
    seed_ml: [u8; 64],
}

impl KemSecretKey {
    pub fn to_seed(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56 + 64);
        out.extend_from_slice(&self.seed_x);
        out.extend_from_slice(&self.seed_ml);
        out
    }

    pub fn public(&self) -> KemPublicKey {
        KemPublicKey {
            x: *x448::PublicKey::from(&self.x).as_bytes(),
            ml: self.ml.encapsulation_key().to_bytes().to_vec(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != 56 + 64 {
            return Err(Error::new("crypto: bad device KEM seed length"));
        }
        let seed_x: [u8; 56] = seed[..56].try_into().expect("56 bytes");
        let seed_ml: [u8; 64] = seed[56..].try_into().expect("64 bytes");
        let ml_seed = ml_kem::Seed::try_from(&seed_ml[..])
            .map_err(|_| Error::new("crypto: bad ML-KEM seed"))?;
        Ok(KemSecretKey {
            x: x448::StaticSecret::from(seed_x),
            ml: DecapsulationKey::from_seed(ml_seed),
            seed_x,
            seed_ml,
        })
    }
}

#[derive(Clone, Debug)]
pub struct KemPublicKey {
    pub x: [u8; X448_PUB_SIZE],
    pub ml: Vec<u8>,
}

impl KemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DEVICE_KEM_PK_SIZE);
        out.extend_from_slice(&self.x);
        out.extend_from_slice(&self.ml);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != DEVICE_KEM_PK_SIZE {
            return Err(Error::new("crypto: bad device KEM key length"));
        }
        Ok(Self {
            x: bytes[..X448_PUB_SIZE].try_into().expect("56 bytes"),
            ml: bytes[X448_PUB_SIZE..].to_vec(),
        })
    }
}

pub fn kem_keygen() -> Result<(KemSecretKey, KemPublicKey)> {
    let seed_x = random::<56>()?;
    let seed_ml = random::<64>()?;
    let x = x448::StaticSecret::from(seed_x);
    let ml_seed =
        ml_kem::Seed::try_from(&seed_ml[..]).map_err(|_| Error::new("crypto: bad ML-KEM seed"))?;
    let ml = DecapsulationKey::from_seed(ml_seed);
    let public = KemPublicKey {
        x: *x448::PublicKey::from(&x).as_bytes(),
        ml: ml.encapsulation_key().to_bytes().to_vec(),
    };
    Ok((
        KemSecretKey {
            x,
            ml,
            seed_x,
            seed_ml,
        },
        public,
    ))
}

/// The dual-PRF combiner (core draft, "Intro key"): SHA-512 over
/// `ss_ml || ss_x || ct_x || pk_x || label`, the label last, as in
/// X-Wing. PAMP uses it with two labels: `pamp/intro/1` for sessions
/// and `pamp/room/kem/1` for the rooms MLS interop profile, so a room
/// secret and an intro secret cannot collide (rooms draft,
/// "Ciphersuite").
pub fn combiner(ss_ml: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8], label: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(ss_ml);
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(label);
    h.finalize().into()
}

/// `pamp/intro/1` (core draft): the session label.
pub const LABEL_INTRO: &[u8] = b"pamp/intro/1";
/// `pamp/room/kem/1` (rooms draft, "Ciphersuite"): the MLS interop
/// room label.
pub const LABEL_ROOM: &[u8] = b"pamp/room/kem/1";

fn combiner_intro(ss_ml: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 64] {
    combiner(ss_ml, ss_x, ct_x, pk_x, LABEL_INTRO)
}

/// Encapsulates to an intro key: `(shared secret, ciphertext)`.
pub fn kem_encapsulate(pk: &KemPublicKey) -> Result<([u8; 64], Vec<u8>)> {
    kem_encapsulate_with(pk, &random::<32>()?, &random::<56>()?)
}

/// Encapsulates with caller-supplied randomness, for test vectors.
///
/// `m` is the ML-KEM message and `eph_x` is the X448 ephemeral seed.
pub fn kem_encapsulate_with(
    pk: &KemPublicKey,
    m: &[u8; 32],
    eph_x: &[u8; 56],
) -> Result<([u8; 64], Vec<u8>)> {
    let ml_pk: EncapsulationKey<MlKem1024> = EncapsulationKey::new(
        &ml_kem::kem::Key::<EncapsulationKey<MlKem1024>>::try_from(pk.ml.as_slice())
            .map_err(|_| Error::new("crypto: bad ML-KEM key length"))?,
    )
    .map_err(|_| Error::new("crypto: bad ML-KEM public key"))?;
    let (ct_ml, ss_ml) = ml_pk.encapsulate_deterministic(&ml_kem::B32::from(*m));

    let eph = x448::StaticSecret::from(*eph_x);
    let ct_x = x448::PublicKey::from(&eph);
    let ss_x = eph.diffie_hellman(
        &x448::PublicKey::from_bytes(&pk.x).ok_or_else(|| Error::new("crypto: bad X448 key"))?,
    );

    let ss = combiner_intro(ss_ml.as_slice(), ss_x.as_bytes(), ct_x.as_bytes(), &pk.x);
    let mut ct = Vec::with_capacity(HYBRID_KEM_CT_SIZE);
    ct.extend_from_slice(ct_x.as_bytes());
    ct.extend_from_slice(ct_ml.as_slice());
    Ok((ss, ct))
}

pub fn kem_decapsulate(sk: &KemSecretKey, ct: &[u8]) -> Result<[u8; 64]> {
    if ct.len() != HYBRID_KEM_CT_SIZE {
        return Err(Error::new("crypto: bad hybrid ciphertext length"));
    }
    let ct_x: [u8; 56] = ct[..X448_PUB_SIZE].try_into().expect("56 bytes");
    let ct_x = x448::PublicKey::from_bytes(&ct_x)
        .ok_or_else(|| Error::new("crypto: bad X448 ciphertext"))?;
    let ss_x = sk.x.diffie_hellman(&ct_x);
    let ss_ml = sk
        .ml
        .decapsulate_slice(&ct[X448_PUB_SIZE..])
        .map_err(|_| Error::new("crypto: ML-KEM ciphertext has wrong length"))?;
    let pk_x = x448::PublicKey::from(&sk.x);
    Ok(combiner_intro(
        ss_ml.as_slice(),
        ss_x.as_bytes(),
        ct_x.as_bytes(),
        pk_x.as_bytes(),
    ))
}

/// crypto.cddl `cose-composite-profile`: `{1: label, 2: ctx, 3: ph}`.
///
/// The PAMP-defined COSE composite signature profile, proposed to
/// LAMPS. It is NOT used on the -00 wire: the core draft makes a hybrid
/// signature a plain concatenation of two independent signatures and
/// names the RFC 10073 composite construction a candidate for a later
/// revision. The type exists so the structure round-trips exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoseCompositeProfile {
    /// 1: the per-algorithm label, e.g. "COMPSIG-MLDSA87-ED448-SHA512".
    pub label: String,
    /// 2: the context string.
    pub ctx: Vec<u8>,
    /// 3: the pre-hash: 0 = SHA-512, 1 = SHA3-256.
    pub ph: u64,
}

impl CoseCompositeProfile {
    pub fn to_value(&self) -> crate::cbor::Value {
        use crate::cbor::Value;
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.label.clone())),
            (Value::Uint(2), Value::Bytes(self.ctx.clone())),
            (Value::Uint(3), Value::Uint(self.ph)),
        ])
    }

    pub fn from_value(v: &crate::cbor::Value) -> Result<Self> {
        let mut r = crate::cbor::MapReader::new(v, "cose-composite-profile")?;
        let out = CoseCompositeProfile {
            label: r.text(1)?.to_string(),
            ctx: r.bytes(2)?.to_vec(),
            ph: r.uint(3)?,
        };
        r.finish()?;
        Ok(out)
    }
}

#[cfg(test)]
mod combiner_tests {
    use super::*;

    #[test]
    fn intro_and_room_labels_cannot_collide() {
        let a = combiner(b"ml", b"x", b"ct", b"pk", LABEL_INTRO);
        let b = combiner(b"ml", b"x", b"ct", b"pk", LABEL_ROOM);
        assert_ne!(a, b, "a room secret and an intro secret cannot collide");
        // The label is the last input, as in X-Wing.
        assert_eq!(a, combiner(b"ml", b"x", b"ct", b"pk", b"pamp/intro/1"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_round_trip() {
        let (sk, pk) = root_keygen().unwrap();
        let sig = root_sign(&sk, b"roster");
        root_verify(&pk, b"roster", &sig).unwrap();
        assert!(root_verify(&pk, b"other", &sig).is_err());
        let back = RootPublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(back.to_bytes(), pk.to_bytes());
        assert_eq!(account_id(&pk).unwrap().len(), 48);
    }

    #[test]
    fn device_signature_round_trip() {
        let (sk, pk) = device_sig_keygen().unwrap();
        let sig = device_sign(&sk, b"device");
        assert_eq!(sig.len(), HYBRID_SIG_SIZE);
        device_verify(&pk, b"device", &sig).unwrap();
        assert!(device_verify(&pk, b"devicf", &sig).is_err());
    }

    #[test]
    fn backup_round_trip() {
        let c = backup_seal(b"state", "correct horse").unwrap();
        assert_eq!(backup_open(&c, "correct horse").unwrap(), b"state");
        assert!(backup_open(&c, "wrong").is_err());
    }

    #[test]
    fn seeds_rebuild_the_same_keys() {
        let (root, root_pk) = root_keygen().unwrap();
        let again = RootSecretKey::from_seed(&root.to_seed()).unwrap();
        let msg = b"roster";
        let sig = root_sign(&again, msg);
        root_verify(&root_pk, msg, &sig).unwrap();

        let (sig_sk, sig_pk) = device_sig_keygen().unwrap();
        let again = DeviceSigSecretKey::from_seed(&sig_sk.to_seed()).unwrap();
        device_verify(&sig_pk, msg, &device_sign(&again, msg)).unwrap();

        let (kem_sk, kem_pk) = kem_keygen().unwrap();
        let again = KemSecretKey::from_seed(&kem_sk.to_seed()).unwrap();
        let (ss, ct) = kem_encapsulate(&kem_pk).unwrap();
        assert_eq!(kem_decapsulate(&again, &ct).unwrap(), ss);
    }

    // Known-answer vectors. Seeds are fixed byte runs; the hashes are
    // SHA-512 over the full public key and signature or ciphertext.
    const SIG_PK_HASH: &str = "6678a65df88a3db00361206a21992893f72551a35af44d3de5842a64de5482a5646d9746a4f25b4fd847fa7d61aa4b01253f63b5fd4b98e7405c58deacab88cb";
    const SIG_HASH: &str = "3ca97dfe6953859bbf7fc68af55e947cf44debbaf0b429e3ba7f022c670d9312be9a55a546a636d6f33068d990367df9dc59cfc14a9d64f4a607a49bff78cb7d";
    const ROOT_PK_HASH: &str = "f922667d500f97cda8cc6bb951c25958f556e08c681b872c3bafc996d6fbf6789d631a2360d8152345158e15045c26bb58472be1ced53c9736d2a5d09492488c";
    const ROOT_SIG_HASH: &str = "c7dcefc798ddf3f0c42d6542d4143070470b3c0e704506f25f8da3fdcdfec450b80424a17379a9a63c7e4dca614c7cfffc8f74699e5b39dc0a62f8c1b28adcfd";
    const KEM_PK_HASH: &str = "85dcde6a60d36d355e888a3f9876f9bdf5345905d584cb95a4f42b00420c3938ee496740bd4a3ba69c60a46f26d0fbf9c252a522a085e1c70c39db0676295d03";
    const KEM_CT_HASH: &str = "79e2830da7b413ea186641593e0448e49087f377fe3e11453c08bb4c5d95e871adc122631c8f771a1f81e300e0d411458f0f4bd3b13e2456dfeb5115aee911f6";
    const KEM_SS: &str = "5829762e3598910d0e0fa61b7b5aa91ab4b0dc2390c532e5be53395212b200ed47b5a50b35ab43ab33ae4b41718e722c9ce4816d5c543f36f2abb5c462338271";

    #[test]
    fn hybrid_signature_known_answer() {
        let seed: Vec<u8> = (1..=89u8).collect();
        let sk = DeviceSigSecretKey::from_seed(&seed).unwrap();
        let pk = sk.public();
        let msg = b"pamp test vector";
        let sig = device_sign(&sk, msg);
        assert_eq!(hex(&Sha512::digest(pk.to_bytes())), SIG_PK_HASH);
        assert_eq!(hex(&Sha512::digest(&sig)), SIG_HASH);
        device_verify(&pk, msg, &sig).unwrap();
        assert!(device_verify(&pk, b"pamp test vector!", &sig).is_err());
        let mut bad = sig.clone();
        bad[0] ^= 1;
        assert!(device_verify(&pk, msg, &bad).is_err());
    }

    #[test]
    fn root_signature_known_answer() {
        let seed: Vec<u8> = (1..=153u8).collect();
        let sk = RootSecretKey::from_seed(&seed).unwrap();
        let pk = sk.public();
        let msg = b"pamp root vector";
        let sig = root_sign(&sk, msg);
        assert_eq!(sig.len(), HYBRID_SIG_SIZE);
        assert_eq!(hex(&Sha512::digest(pk.to_bytes())), ROOT_PK_HASH);
        assert_eq!(hex(&Sha512::digest(&sig)), ROOT_SIG_HASH);
        root_verify(&pk, msg, &sig).unwrap();
        assert!(root_verify(&pk, b"pamp root vector!", &sig).is_err());
        let mut bad_ml = sig.clone();
        bad_ml[0] ^= 1;
        assert!(root_verify(&pk, msg, &bad_ml).is_err());
        let mut bad_ed = sig.clone();
        bad_ed[MLDSA87_SIG_SIZE] ^= 1;
        assert!(root_verify(&pk, msg, &bad_ed).is_err());
    }

    #[test]
    fn hybrid_kem_known_answer() {
        let seed: Vec<u8> = (1..=120u8).collect();
        let sk = KemSecretKey::from_seed(&seed).unwrap();
        let pk = sk.public();
        assert_eq!(hex(&Sha512::digest(pk.to_bytes())), KEM_PK_HASH);
        let (ss, ct) = kem_encapsulate_with(&pk, &[7u8; 32], &[9u8; 56]).unwrap();
        assert_eq!(hex(&Sha512::digest(&ct)), KEM_CT_HASH);
        assert_eq!(hex(&ss), KEM_SS);
        assert_eq!(kem_decapsulate(&sk, &ct).unwrap(), ss);
        let mut bad = ct.clone();
        bad[100] ^= 1;
        assert_ne!(kem_decapsulate(&sk, &bad).unwrap(), ss);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn hybrid_kem_round_trip() {
        let (sk, pk) = kem_keygen().unwrap();
        let (ss, ct) = kem_encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), HYBRID_KEM_CT_SIZE);
        assert_eq!(kem_decapsulate(&sk, &ct).unwrap(), ss);
        assert_eq!(
            DeviceSigPublicKey::from_bytes(&[0; DEVICE_SIG_PK_SIZE])
                .unwrap()
                .ed
                .len(),
            57
        );
    }
}
