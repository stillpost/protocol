//! The direct channel (direct draft; cddl/channel.cddl): a
//! record-protected association between a client and a home, two
//! messages and one signature.
//!
//! - The client encapsulates to the home channel key; the home
//!   encapsulates back to the client's ephemeral and signs
//!   `channel-input` with its composite key.
//! - Both shared secrets and both nonces feed the schedule
//!   (direct draft, "Establishment"):
//!   `PRK = HKDF-Extract(client-nonce || home-nonce, ss-client || ss-home)`,
//!   `K = HKDF-Expand(PRK, "pamp/channel/1" || uint16(suite), 64)`,
//!   `K_c2h = HKDF-Expand(K, "pamp/channel/c2h/1", 32)`,
//!   `K_h2c = HKDF-Expand(K, "pamp/channel/h2c/1", 32)`.
//! - A frame is AEAD under the direction key. The nonce follows the core
//!   draft's rule — the low 4 bytes of the counter in network byte
//!   order, then 8 fresh random bytes — with the deterministic CBOR of
//!   the counter as associated data. The counter starts at 0; a
//!   receiver accepts only the next in sequence.
//!
//! `uint16(suite)` is the suite id as 2 bytes in network byte order.
//! The AEAD here is pinned to AES-256-GCM (`alg-aead-aes`), the profile's
//! suite; the suite id travels in `client-init` so the pair is exact,
//! with no negotiation (direct draft, "No negotiation").

use crate::cbor::{MapReader, Value, decode, encode};
use crate::crypto::{HYBRID_SIG_SIZE, KemPublicKey, RootPublicKey, RootSecretKey};
use crate::session::{HybridKemCt, HybridKemPk};
use crate::{Error, Result};
use aes_gcm::KeyInit as _;
use aes_gcm::aead::{Aead as _, Payload};

/// The channel version this crate speaks.
pub const CHANNEL_VERSION: u64 = 1;
/// The suite this crate pins: AES-256-GCM frames (`alg-aead-aes`).
pub const CHANNEL_SUITE: u64 = 1;
/// The frame ceiling, the same as the HTTPS binding (direct draft,
/// "Record layer").
pub const MAX_FRAME: usize = 1_052_672;

/// channel.cddl `client-init`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInit {
    /// 1: version.
    pub version: u64,
    /// 2: suite id, at most 65535.
    pub suite: u64,
    /// 3: client nonce.
    pub client_nonce: [u8; 16],
    /// 4: the client's ephemeral KEM public key.
    pub client_ephemeral: HybridKemPk,
    /// 5: the KEM ciphertext to the home channel key.
    pub home_ct: HybridKemCt,
}

/// channel.cddl `client-init`.
impl ClientInit {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), Value::Uint(self.suite)),
            (Value::Uint(3), Value::Bytes(self.client_nonce.to_vec())),
            (Value::Uint(4), self.client_ephemeral.to_value()),
            (Value::Uint(5), self.home_ct.to_value()),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "client-init")?;
        let out = ClientInit {
            version: r.uint(1)?,
            suite: r.uint(2)?,
            client_nonce: r.fixed(3)?,
            client_ephemeral: HybridKemPk::from_value(r.req(4)?)?,
            home_ct: HybridKemCt::from_value(r.req(5)?)?,
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }

    pub fn check_shape(&self) -> Result<()> {
        if self.suite > 65535 {
            return Err(Error::new("client-init: a suite id is at most 65535"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// channel.cddl `channel-input`: the bytes `home-finish` field 3 signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInput {
    pub version: u64,
    pub suite: u64,
    pub client_nonce: [u8; 16],
    pub home_nonce: [u8; 16],
    pub client_ephemeral: HybridKemPk,
    pub client_ct: HybridKemCt,
    pub home_ct: HybridKemCt,
    pub home_id: [u8; 32],
    pub time_bucket: u64,
}

impl ChannelInput {
    /// The deterministic CBOR encoding the home signs.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(vec![
            (Value::Uint(1), Value::Text("pamp/channel/sig/1".into())),
            (Value::Uint(2), Value::Uint(self.version)),
            (Value::Uint(3), Value::Uint(self.suite)),
            (Value::Uint(4), Value::Bytes(self.client_nonce.to_vec())),
            (Value::Uint(5), Value::Bytes(self.home_nonce.to_vec())),
            (Value::Uint(6), self.client_ephemeral.to_value()),
            (Value::Uint(7), self.client_ct.to_value()),
            (Value::Uint(8), self.home_ct.to_value()),
            (Value::Uint(9), Value::Bytes(self.home_id.to_vec())),
            (Value::Uint(10), Value::Uint(self.time_bucket)),
        ]))
    }
}

/// channel.cddl `home-finish`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeFinish {
    /// 1: home nonce.
    pub home_nonce: [u8; 16],
    /// 2: the KEM ciphertext to the client's ephemeral key.
    pub client_ct: HybridKemCt,
    /// 3: the home's composite signature over [`ChannelInput`].
    pub sig: Vec<u8>,
    /// 4: the home's time bucket.
    pub time_bucket: u64,
}

/// channel.cddl `home-finish`.
impl HomeFinish {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.home_nonce.to_vec())),
            (Value::Uint(2), self.client_ct.to_value()),
            (Value::Uint(3), Value::Bytes(self.sig.clone())),
            (Value::Uint(4), Value::Uint(self.time_bucket)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "home-finish")?;
        let out = HomeFinish {
            home_nonce: r.fixed(1)?,
            client_ct: HybridKemCt::from_value(r.req(2)?)?,
            sig: r.sized(3, HYBRID_SIG_SIZE)?,
            time_bucket: r.uint(4)?,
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
}

/// The two direction keys of an established channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelKeys {
    /// `K_c2h`: client to home.
    pub c2h: [u8; 32],
    /// `K_h2c`: home to client.
    pub h2c: [u8; 32],
}

impl ChannelKeys {
    /// The schedule (direct draft, "Establishment").
    pub fn derive(
        client_nonce: &[u8; 16],
        home_nonce: &[u8; 16],
        ss_client: &[u8; 64],
        ss_home: &[u8; 64],
        suite: u64,
    ) -> Self {
        let mut salt = client_nonce.to_vec();
        salt.extend_from_slice(home_nonce);
        let mut ikm = ss_client.to_vec();
        ikm.extend_from_slice(ss_home);
        let prk = crate::hkdf_extract(&salt, &ikm);
        let mut info = b"pamp/channel/1".to_vec();
        info.extend_from_slice(&(suite as u16).to_be_bytes());
        let mut k = [0u8; 64];
        crate::hkdf_expand(&prk, &info, &mut k);
        let mut c2h = [0u8; 32];
        crate::hkdf_expand(&k, b"pamp/channel/c2h/1", &mut c2h);
        let mut h2c = [0u8; 32];
        crate::hkdf_expand(&k, b"pamp/channel/h2c/1", &mut h2c);
        ChannelKeys { c2h, h2c }
    }
}

// --- establishment -------------------------------------------------------

/// The client's channel state between its init and the home's finish.
pub struct ClientChannel {
    pub init: ClientInit,
    /// The secret of the client's encapsulation to the home channel key.
    pub ss_client: [u8; 64],
    eph: crate::crypto::KemSecretKey,
}

/// Builds the client's init: a fresh ephemeral KEM key pair (from the
/// caller's seeds, so tests are deterministic), an encapsulation to the
/// home channel key, and the nonce that feeds the schedule.
pub fn establish_client(
    home_channel_key: &KemPublicKey,
    suite: u64,
    client_nonce: &[u8; 16],
    eph_seed_x: &[u8; 56],
    eph_seed_ml: &[u8; 64],
) -> Result<ClientChannel> {
    let mut seed = eph_seed_x.to_vec();
    seed.extend_from_slice(eph_seed_ml);
    let eph = crate::crypto::KemSecretKey::from_seed(&seed)?;
    let eph_pk = eph.public();
    let (ss_client, ct) = crate::crypto::kem_encapsulate(home_channel_key)?;
    let init = ClientInit {
        version: CHANNEL_VERSION,
        suite,
        client_nonce: *client_nonce,
        client_ephemeral: HybridKemPk {
            pk_x: eph_pk.x,
            pk_ml: eph_pk.ml,
        },
        home_ct: HybridKemCt {
            ct_x: ct[..56].try_into().expect("56 bytes"),
            ct_ml: ct[56..].to_vec(),
        },
    };
    Ok(ClientChannel {
        init,
        ss_client,
        eph,
    })
}

/// The home side: decapsulates the client's ciphertext, encapsulates
/// back to the client's ephemeral key, and signs `channel-input`.
/// Returns the finish to send and the home's shared secret.
pub fn home_finish(
    init: &ClientInit,
    home_channel_secret: &crate::crypto::KemSecretKey,
    home_signing: &RootSecretKey,
    home_id: &[u8; 32],
    home_nonce: &[u8; 16],
    time_bucket: u64,
) -> Result<(HomeFinish, [u8; 64])> {
    let mut ct = init.home_ct.ct_x.to_vec();
    ct.extend_from_slice(&init.home_ct.ct_ml);
    let ss_client = crate::crypto::kem_decapsulate(home_channel_secret, &ct)?;
    let eph = KemPublicKey {
        x: init.client_ephemeral.pk_x,
        ml: init.client_ephemeral.pk_ml.clone(),
    };
    let (ss_home, back) = crate::crypto::kem_encapsulate(&eph)?;
    let home_ct = HybridKemCt {
        ct_x: back[..56].try_into().expect("56 bytes"),
        ct_ml: back[56..].to_vec(),
    };
    let input = ChannelInput {
        version: init.version,
        suite: init.suite,
        client_nonce: init.client_nonce,
        home_nonce: *home_nonce,
        client_ephemeral: init.client_ephemeral.clone(),
        client_ct: init.home_ct.clone(),
        home_ct: home_ct.clone(),
        home_id: *home_id,
        time_bucket,
    };
    let sig = crate::crypto::root_sign(home_signing, &input.to_bytes()?);
    Ok((
        HomeFinish {
            home_nonce: *home_nonce,
            client_ct: home_ct,
            sig,
            time_bucket,
        },
        ss_home,
    ))
}

/// The home's channel keys, derived once it holds both halves.
pub fn home_keys(
    init: &ClientInit,
    finish: &HomeFinish,
    ss_client: &[u8; 64],
    ss_home: &[u8; 64],
) -> ChannelKeys {
    ChannelKeys::derive(
        &init.client_nonce,
        &finish.home_nonce,
        ss_client,
        ss_home,
        init.suite,
    )
}

impl ClientChannel {
    /// Checks the home's finish (direct draft, "Establishment"): the
    /// signature verifies against the pinned home key before anything
    /// else is sent; a mismatch is a pin break. Then decapsulates the
    /// home's ciphertext with the ephemeral secret and derives the
    /// channel keys.
    pub fn finish(
        &self,
        finish: &HomeFinish,
        pinned_home: &RootPublicKey,
        home_id: &[u8; 32],
    ) -> Result<ChannelKeys> {
        let input = ChannelInput {
            version: self.init.version,
            suite: self.init.suite,
            client_nonce: self.init.client_nonce,
            home_nonce: finish.home_nonce,
            client_ephemeral: self.init.client_ephemeral.clone(),
            client_ct: self.init.home_ct.clone(),
            home_ct: finish.client_ct.clone(),
            home_id: *home_id,
            time_bucket: finish.time_bucket,
        };
        crate::crypto::root_verify(pinned_home, &input.to_bytes()?, &finish.sig)
            .map_err(|_| Error::new("channel: the home signature does not verify (pin break)"))?;
        let mut ct = finish.client_ct.ct_x.to_vec();
        ct.extend_from_slice(&finish.client_ct.ct_ml);
        let ss_home = crate::crypto::kem_decapsulate(&self.eph, &ct)?;
        Ok(ChannelKeys::derive(
            &self.init.client_nonce,
            &finish.home_nonce,
            &self.ss_client,
            &ss_home,
            self.init.suite,
        ))
    }
}

// --- the record layer ----------------------------------------------------

/// channel.cddl `channel-frame`: one record on the channel.
fn frame_nonce(counter: u64, fresh: &[u8; 8]) -> [u8; 12] {
    // The LOW 4 bytes of the counter in network byte order, then 8
    // fresh bytes (direct draft, "Record layer").
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&counter.to_be_bytes()[4..]);
    n[4..].copy_from_slice(fresh);
    n
}

/// Seals one frame (direct draft, "Record layer"). `counter` starts at
/// 0; `fresh` is 8 random bytes of the nonce.
pub fn seal_frame(
    keys: &ChannelKeys,
    home_to_client: bool,
    counter: u64,
    fresh: &[u8; 8],
    bodies: &[u8],
    fill: &[u8],
) -> Result<Vec<u8>> {
    let key = if home_to_client { &keys.h2c } else { &keys.c2h };
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| Error::new(e.to_string()))?;
    let nonce = frame_nonce(counter, fresh);
    let ct = cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: bodies,
                aad: &encode(&Value::Uint(counter))?,
            },
        )
        .map_err(|_| Error::new("channel: encryption failed"))?;
    let frame = Value::Map(vec![
        (Value::Uint(1), Value::Uint(counter)),
        (Value::Uint(2), Value::Bytes(nonce.to_vec())),
        (Value::Uint(3), Value::Bytes(ct)),
        (Value::Uint(4), Value::Bytes(fill.to_vec())),
    ]);
    let out = encode(&frame)?;
    if out.len() > MAX_FRAME {
        return Err(Error::new("channel: a frame exceeds the ceiling"));
    }
    Ok(out)
}

/// Opens one frame, requiring exactly the counter after `last`.
pub fn open_frame(
    keys: &ChannelKeys,
    home_to_client: bool,
    last: Option<u64>,
    wire: &[u8],
) -> Result<(u64, Vec<u8>)> {
    let frame = decode(wire)?;
    let mut r = MapReader::new(&frame, "channel-frame")?;
    let counter = r.uint(1)?;
    let nonce: [u8; 12] = r.fixed(2)?;
    let ct = r.bytes(3)?.to_vec();
    let _fill = r.bytes(4)?.to_vec();
    r.finish()?;
    match last {
        Some(l) if counter != l + 1 => {
            return Err(Error::new(
                "channel: out-of-sequence counter closes the channel",
            ));
        }
        Some(_) => {}
        None if counter != 0 => {
            return Err(Error::new("channel: the first frame carries counter 0"));
        }
        None => {}
    }
    if nonce[..4] != counter.to_be_bytes()[4..] {
        return Err(Error::new("channel: the nonce does not carry the counter"));
    }
    let key = if home_to_client { &keys.h2c } else { &keys.c2h };
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: &ct,
                aad: &encode(&Value::Uint(counter))?,
            },
        )
        .map_err(|_| Error::new("channel: authentication failed; the channel closes"))?;
    Ok((counter, plain))
}

/// Builds a home channel KEM key from an existing secret, for homes that
/// derive their channel key from their signing key's seed material.
fn KemSecretKeyFromSeeds(x: &[u8; 56], ml: &[u8; 32]) -> Result<crate::crypto::KemSecretKey> {
    let mut seed = x.to_vec();
    // ML-KEM seeds are 64 bytes (d || z); the caller passes the 32-byte
    // message half, so extend with zeros to a full seed, matching
    // `kem_encapsulate_with`'s deterministic test form.
    seed.extend_from_slice(ml);
    seed.extend_from_slice(&[0u8; 32]);
    crate::crypto::KemSecretKey::from_seed(&seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce16(i: u8) -> [u8; 16] {
        [i; 16]
    }

    #[test]
    fn establishment_agrees_on_both_sides() {
        // The home's channel key.
        let (channel_sk, channel_pk) = crate::crypto::kem_keygen().unwrap();
        let (sig_sk, sig_pk) = crate::crypto::root_keygen().unwrap();
        let home_id = [5u8; 32];

        let client = establish_client(
            &channel_pk,
            CHANNEL_SUITE,
            &nonce16(1),
            &[0xaa; 56],
            &[0xbb; 64],
        )
        .unwrap();
        let init = client.init.clone();
        assert_eq!(init.version, CHANNEL_VERSION);
        // A bad suite id is refused by shape.
        let mut wide = init.clone();
        wide.suite = 65536;
        assert!(wide.encode().is_err());

        let (finish, ss_home) =
            home_finish(&init, &channel_sk, &sig_sk, &home_id, &nonce16(2), 12345).unwrap();
        let keys = client.finish(&finish, &sig_pk, &home_id).unwrap();

        // The home derives the same keys from the halves it holds.
        let mut ct = init.home_ct.ct_x.to_vec();
        ct.extend_from_slice(&init.home_ct.ct_ml);
        let ss_client = crate::crypto::kem_decapsulate(&channel_sk, &ct).unwrap();
        let home_keys = home_keys(&init, &finish, &ss_client, &ss_home);
        assert_eq!(keys, home_keys, "both sides reach the same channel keys");

        // Frames flow both ways and the counters sequence.
        let up = seal_frame(&keys, false, 0, &[1; 8], b"deposit-body", &[0; 4]).unwrap();
        let (c, body) = open_frame(&keys, false, None, &up).unwrap();
        assert_eq!((c, body.as_slice()), (0, b"deposit-body".as_slice()));
        let down = seal_frame(&keys, true, 0, &[2; 8], b"fetch-body", &[]).unwrap();
        let (c, body) = open_frame(&keys, true, None, &down).unwrap();
        assert_eq!((c, body.as_slice()), (0, b"fetch-body".as_slice()));
        // A direction key cannot open the other direction.
        assert!(open_frame(&keys, true, None, &up).is_err());
        // Out-of-sequence closes the channel.
        let up1 = seal_frame(&keys, false, 1, &[1; 8], b"x", &[]).unwrap();
        let up2 = seal_frame(&keys, false, 2, &[1; 8], b"y", &[]).unwrap();
        open_frame(&keys, false, Some(0), &up2).unwrap_err();
        open_frame(&keys, false, Some(0), &up1).unwrap();
        open_frame(&keys, false, Some(1), &up2).unwrap();
    }

    #[test]
    fn a_tampered_finish_is_a_pin_break() {
        let (channel_sk, channel_pk) = crate::crypto::kem_keygen().unwrap();
        let (sig_sk, sig_pk) = crate::crypto::root_keygen().unwrap();
        let client = establish_client(
            &channel_pk,
            CHANNEL_SUITE,
            &nonce16(1),
            &[0xaa; 56],
            &[0xbb; 64],
        )
        .unwrap();
        let init = client.init.clone();
        let (finish, _) =
            home_finish(&init, &channel_sk, &sig_sk, &[5; 32], &nonce16(2), 1).unwrap();
        // Another home key: loud refusal.
        let (_, other_pk) = crate::crypto::root_keygen().unwrap();
        assert!(client.finish(&finish, &other_pk, &[5; 32]).is_err());
        // A moved nonce breaks the signature.
        let mut tampered = finish.clone();
        tampered.home_nonce[0] ^= 1;
        assert!(client.finish(&tampered, &sig_pk, &[5; 32]).is_err());
    }

    #[test]
    fn frames_are_closed_and_bounded() {
        let keys = ChannelKeys {
            c2h: [1; 32],
            h2c: [2; 32],
        };
        let wire = seal_frame(&keys, false, 0, &[9; 8], b"body", &[0; 3]).unwrap();
        // The fill is ignored, and unknown fields are refused.
        let v = decode(&wire).unwrap();
        let mut extra = v.clone();
        if let Value::Map(m) = &mut extra {
            m.push((Value::Uint(5), Value::Uint(0)));
        }
        assert!(open_frame(&keys, false, None, &encode(&extra).unwrap()).is_err());
        // The nonce must carry the counter.
        let mut swapped = v;
        if let Value::Map(m) = &mut swapped {
            for (k, val) in m.iter_mut() {
                if *k == Value::Uint(2) {
                    *val = Value::Bytes(vec![0; 12]);
                }
            }
        }
        assert!(open_frame(&keys, false, None, &encode(&swapped).unwrap()).is_err());
    }
}
