//! The pairing protocol and its single-use pre-shared secret (core
//! draft, "Pairing").
//!
//! The large pairing code carries `commitment || psk || host`: a 32-byte
//! commitment to the key bundle, a 32-byte single-use PSK, and the UTF-8
//! name of the existing device's home. The fields are fixed width
//! except the host, which runs to the end, so the payload needs no
//! framing. The code carries no delivery capability and no mailbox
//! token: both are derived from the PSK, so whoever holds the code
//! already holds them.
//!
//! ```text
//! K_pair    = HKDF-Extract(SHA-512("pamp/pair/salt/1"), psk)
//! cap_pair  = HKDF-Expand(K_pair, "pamp/pair/cap/1",     32)
//! mbox_pair = HKDF-Expand(K_pair, "pamp/pair/mailbox/1", 32)
//! K_bundle  = HKDF-Expand(K_pair, "pamp/pair/bundle/1",  32)
//! ```
//!
//! The commitment is the first 32 bytes of
//! `SHA-512("pamp/pair/commit/1" || deterministic CBOR of the bundle)`.
//! The bundle is deposited at the home sealed with AES-256-GCM under
//! `K_bundle` with a zero nonce — the key is used for this one
//! encryption only, so the fixed nonce is safe. The new device opens
//! it and verifies it against the commitment; a mismatch aborts the
//! pairing. The PSK is consumed and never used again.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use sha2::{Digest, Sha512};

use crate::cbor::{MapReader, Value, decode, encode};
use crate::{Error, Result};

/// The pairing commitment: 32 bytes.
pub const COMMITMENT_LEN: usize = 32;
/// The pairing PSK: 32 bytes, single use.
pub const PSK_LEN: usize = 32;
/// The host name's length bounds (core draft, "Pairing code sizes").
pub const HOST_MIN: usize = 1;
/// A host of up to 253 bytes travels as a QR code, not a Stillcode.
pub const HOST_MAX: usize = 253;

/// The key bundle the existing device deposits (core draft, "Pairing
/// flow" step 1): its hybrid KEM public key, its hybrid signature public
/// key, an intro key, a delivery capability and the account's 32-byte
/// sync secret. The sync secret is in the bundle so the new device can
/// read the sync blob from its first start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBundle {
    /// 1: the existing device's hybrid KEM public key.
    pub kem_pk: crate::session::HybridKemPk,
    /// 2: the existing device's hybrid signature public key (2649 bytes).
    pub sig_pk: Vec<u8>,
    /// 3: an intro key.
    pub intro_key: crate::identity::IntroKey,
    /// 4: a delivery capability.
    pub capability: [u8; 32],
    /// 5: the account's 32-byte sync secret.
    pub sync_secret: [u8; 32],
}

impl KeyBundle {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.kem_pk.to_value()),
            (Value::Uint(2), Value::Bytes(self.sig_pk.clone())),
            (Value::Uint(3), self.intro_key.to_value()),
            (Value::Uint(4), Value::Bytes(self.capability.to_vec())),
            (Value::Uint(5), Value::Bytes(self.sync_secret.to_vec())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "key bundle")?;
        let out = KeyBundle {
            kem_pk: crate::session::HybridKemPk::from_value(r.req(1)?)?,
            sig_pk: r.sized(2, crate::crypto::DEVICE_SIG_PK_SIZE)?,
            intro_key: crate::identity::IntroKey::from_value(r.req(3)?)?,
            capability: r.fixed(4)?,
            sync_secret: r.fixed(5)?,
        };
        r.finish()?;
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }

    /// The commitment: the first 32 bytes of
    /// `SHA-512("pamp/pair/commit/1" || CBOR(bundle))`.
    pub fn commitment(&self) -> Result<[u8; 32]> {
        let mut h = Sha512::new();
        h.update(b"pamp/pair/commit/1");
        h.update(&self.encode()?);
        let out = h.finalize();
        let mut c = [0u8; 32];
        c.copy_from_slice(&out[..32]);
        Ok(c)
    }
}

/// The pairing payload of the large code: `commitment || psk || host`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingPayload {
    pub commitment: [u8; 32],
    pub psk: [u8; 32],
    /// The UTF-8 name of the existing device's home.
    pub host: Vec<u8>,
}

impl PairingPayload {
    /// Parses `commitment || psk || host`; the host runs to the end.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < COMMITMENT_LEN + PSK_LEN + HOST_MIN {
            return Err(Error::new("pairing: the payload is at least 65 bytes"));
        }
        let mut commitment = [0u8; 32];
        commitment.copy_from_slice(&bytes[..32]);
        let mut psk = [0u8; 32];
        psk.copy_from_slice(&bytes[32..64]);
        let host = bytes[64..].to_vec();
        if host.len() > HOST_MAX {
            return Err(Error::new("pairing: a host is at most 253 bytes"));
        }
        std::str::from_utf8(&host).map_err(|_| Error::new("pairing: the host is UTF-8"))?;
        Ok(PairingPayload {
            commitment,
            psk,
            host,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.host.len());
        out.extend_from_slice(&self.commitment);
        out.extend_from_slice(&self.psk);
        out.extend_from_slice(&self.host);
        out
    }
}

/// `K_pair = HKDF-Extract(SHA-512("pamp/pair/salt/1"), psk)`.
fn k_pair(psk: &[u8; 32]) -> [u8; 64] {
    let salt = Sha512::new_with_prefix(b"pamp/pair/salt/1").finalize();
    crate::hkdf_extract(&salt, psk)
}

/// The pairing values derived from the PSK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingKeys {
    /// `cap_pair`: the delivery capability for the pairing mailbox.
    pub cap: [u8; 32],
    /// `mbox_pair`: the pairing mailbox token.
    pub mbox: [u8; 32],
    /// `K_bundle`: seals the key bundle, once.
    pub bundle: [u8; 32],
}

impl PairingKeys {
    pub fn derive(psk: &[u8; 32]) -> Self {
        let prk = k_pair(psk);
        let mut cap = [0u8; 32];
        crate::hkdf_expand(&prk, b"pamp/pair/cap/1", &mut cap);
        let mut mbox = [0u8; 32];
        crate::hkdf_expand(&prk, b"pamp/pair/mailbox/1", &mut mbox);
        let mut bundle = [0u8; 32];
        crate::hkdf_expand(&prk, b"pamp/pair/bundle/1", &mut bundle);
        PairingKeys { cap, mbox, bundle }
    }
}

/// Seals the key bundle under `K_bundle` with a zero nonce (core draft,
/// "Pairing flow" step 3): the key is used for this one encryption only.
pub fn seal_bundle(bundle: &KeyBundle, k_bundle: &[u8; 32]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(k_bundle).map_err(|e| Error::new(e.to_string()))?;
    cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &bundle.encode()?,
                aad: b"pamp/pair/bundle/1",
            },
        )
        .map_err(|_| Error::new("pairing: encryption failed"))
}

/// The new device's step (core draft, "Pairing flow" steps 5-6): open
/// the sealed bundle and verify it against the commitment from the
/// code. A mismatch, or a bundle that does not open, aborts.
pub fn open_bundle(sealed: &[u8], k_bundle: &[u8; 32], commitment: &[u8; 32]) -> Result<KeyBundle> {
    let cipher = Aes256Gcm::new_from_slice(k_bundle).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: sealed,
                aad: b"pamp/pair/bundle/1",
            },
        )
        .map_err(|_| Error::new("pairing: the bundle does not open"))?;
    let bundle = KeyBundle::decode(&plain)?;
    if &bundle.commitment()? != commitment {
        return Err(Error::new(
            "pairing: the bundle does not match the commitment",
        ));
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle() -> KeyBundle {
        KeyBundle {
            kem_pk: crate::session::HybridKemPk {
                pk_x: [0x44; 56],
                pk_ml: vec![0x44; 1568],
            },
            sig_pk: vec![0x33; crate::crypto::DEVICE_SIG_PK_SIZE],
            intro_key: crate::identity::IntroKey {
                intro_kem_pk: crate::session::HybridKemPk {
                    pk_x: [0x55; 56],
                    pk_ml: vec![0x55; 1568],
                },
                one_time: Vec::new(),
            },
            capability: [0x66; 32],
            sync_secret: [0x77; 32],
        }
    }

    #[test]
    fn payload_round_trips_at_both_sizes() {
        let p = PairingPayload {
            commitment: [1; 32],
            psk: [2; 32],
            host: b"home.example".to_vec(),
        };
        assert_eq!(p, PairingPayload::from_bytes(&p.to_bytes()).unwrap());
        // A 1-byte host is the minimum (65 bytes); a longer host is a QR.
        let min = PairingPayload {
            commitment: [1; 32],
            psk: [2; 32],
            host: b"h".to_vec(),
        };
        assert_eq!(min.to_bytes().len(), 65);
        assert_eq!(min, PairingPayload::from_bytes(&min.to_bytes()).unwrap());
        let qr = PairingPayload {
            host: vec![b'x'; 253],
            ..min.clone()
        };
        assert_eq!(qr, PairingPayload::from_bytes(&qr.to_bytes()).unwrap());
        assert!(PairingPayload::from_bytes(&qr.to_bytes()[..64]).is_err());
        let mut bad_utf8 = min.to_bytes();
        bad_utf8[64] = 0xff;
        assert!(PairingPayload::from_bytes(&bad_utf8).is_err());
    }

    #[test]
    fn bundle_seals_verifies_and_refuses_forgery() {
        let psk = [9u8; 32];
        let keys = PairingKeys::derive(&psk);
        let bundle = bundle();
        let commitment = bundle.commitment().unwrap();
        let sealed = seal_bundle(&bundle, &keys.bundle).unwrap();
        // The new device derives the same keys and opens the bundle.
        let same = PairingKeys::derive(&psk);
        assert_eq!(same, keys);
        assert_eq!(
            open_bundle(&sealed, &same.bundle, &commitment).unwrap(),
            bundle
        );
        // Another PSK cannot open it.
        let other = PairingKeys::derive(&[8u8; 32]);
        assert!(open_bundle(&sealed, &other.bundle, &commitment).is_err());
        // A tampered bundle breaks the commitment check.
        let mut forged = bundle.clone();
        forged.sync_secret[0] ^= 1;
        let forged_sealed = seal_bundle(&forged, &keys.bundle).unwrap();
        assert!(open_bundle(&forged_sealed, &keys.bundle, &commitment).is_err());
        // Tampering in transit breaks the AEAD.
        let mut in_transit = sealed.clone();
        in_transit[0] ^= 1;
        assert!(open_bundle(&in_transit, &keys.bundle, &commitment).is_err());
    }

    #[test]
    fn pair_keys_separate_inputs_and_children() {
        let a = PairingKeys::derive(&[1u8; 32]);
        let b = PairingKeys::derive(&[2u8; 32]);
        assert_ne!(a.cap, b.cap);
        assert_ne!(a.mbox, b.mbox);
        assert_ne!(a.cap, a.mbox, "the labels separate the children");
        assert_ne!(a.mbox, a.bundle);
    }
}
