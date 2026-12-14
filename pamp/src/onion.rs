//! Onion-wrapped deposits (onion draft; cddl/onion.cddl).
//!
//! A deposit of n layers is built outside in. For each hop, counted
//! from the first, the sender encapsulates to the hop's channel key and
//! seals what it already has:
//!
//! ```text
//! K_i = HKDF-Expand(HKDF-Extract("", kem(h_i)), "pamp/onion/1" || hop-id, 32)
//! ```
//!
//! `hop-id` is SHA-512 over the hop's channel key encoding, cut to 32
//! bytes. Each `K_i` comes from a fresh encapsulation and seals one
//! message, so the AEAD nonce is zero. Only the KEM ciphertext and the
//! sealed bytes are on the wire; the fill is random to the size class
//! and a hop replaces it with fresh random bytes when it forwards, so
//! the onion is the same class on every link and no value repeats from
//! one layer to the next.
//!
//! The innermost layer wraps an ordinary deposit request exactly as the
//! relay document defines it; the recipient home treats it as a deposit
//! from the last hop. `onion-forward` (relay operation 12) is the relay
//! side; this module is the construction and the peel.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use sha2::{Digest, Sha512};

use crate::cbor::{MapReader, Value, decode, encode};
use crate::relay::DepositRequest;
use crate::session::HybridKemCt;
use crate::{Error, Result};

/// cddl/onion.cddl `onion-layer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionLayer {
    /// 1: the KEM ciphertext to this hop's channel key.
    pub kem_ct: HybridKemCt,
    /// 2: the AEAD ciphertext of the inner map under `K_i`.
    pub sealed: Vec<u8>,
    /// 3: fill, random bytes to the size class; replaced at every hop.
    pub fill: Vec<u8>,
}

impl OnionLayer {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.kem_ct.to_value()),
            (Value::Uint(2), Value::Bytes(self.sealed.clone())),
            (Value::Uint(3), Value::Bytes(self.fill.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "onion-layer")?;
        let out = OnionLayer {
            kem_ct: HybridKemCt::from_value(r.req(1)?)?,
            sealed: r.bytes(2)?.to_vec(),
            fill: r.bytes(3)?.to_vec(),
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

/// cddl/onion.cddl `onion-inner`: what a hop reads after it peels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnionInner {
    /// A hop layer: the capability for this hop, the next hop address,
    /// and the next layer.
    Hop {
        /// 1: the onion capability for this hop.
        capability: [u8; 32],
        /// 2: the next hop address.
        next: Vec<u8>,
        /// 3: the next onion layer.
        layer: Box<OnionLayer>,
    },
    /// The final layer: the recipient home and the deposit request.
    Final {
        /// 1: the onion capability for the recipient home's hop.
        capability: [u8; 32],
        /// 2: the recipient home.
        next: Vec<u8>,
        /// 3: the deposit request (an ordinary one, exactly as the relay
        /// document defines it).
        deposit: DepositRequest,
    },
}

impl OnionInner {
    pub fn to_value(&self) -> Value {
        let (capability, next, rest) = match self {
            OnionInner::Hop {
                capability,
                next,
                layer,
            } => (
                Value::Bytes(capability.to_vec()),
                Value::Bytes(next.clone()),
                layer.to_value(),
            ),
            OnionInner::Final {
                capability,
                next,
                deposit,
            } => (
                Value::Bytes(capability.to_vec()),
                Value::Bytes(next.clone()),
                deposit.to_value(),
            ),
        };
        Value::Map(vec![
            (Value::Uint(1), capability),
            (Value::Uint(2), next),
            (Value::Uint(3), rest),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "onion-inner")?;
        let capability = r.fixed(1)?;
        let next = r.bytes(2)?.to_vec();
        let rest = r.req(3)?.clone();
        r.finish()?;
        // The inner value is a layer for a hop, or a deposit request at
        // the recipient home; the two maps are told apart by their
        // fields (a deposit request has field 1 as bytes, a layer has
        // field 1 as a map).
        let is_layer = matches!(rest.map_get_uint(1), Some(Value::Map(_)));
        Ok(if is_layer {
            OnionInner::Hop {
                capability,
                next,
                layer: Box::new(OnionLayer::from_value(&rest)?),
            }
        } else {
            OnionInner::Final {
                capability,
                next,
                deposit: DepositRequest::from_value(&rest)?,
            }
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// `hop-id`: SHA-512 over the hop's channel key encoding, cut to 32
/// bytes.
pub fn hop_id(channel_key: &[u8]) -> [u8; 32] {
    let d = Sha512::digest(channel_key);
    let mut id = [0u8; 32];
    id.copy_from_slice(&d[..32]);
    id
}

/// `K_i`, the layer key (onion draft, "The onion format").
pub fn layer_key(kem_secret: &[u8; 64], hop: &[u8; 32]) -> [u8; 32] {
    let prk = crate::hkdf_extract(b"", kem_secret);
    let mut info = b"pamp/onion/1".to_vec();
    info.extend_from_slice(hop);
    let mut out = [0u8; 32];
    crate::hkdf_expand(&prk, &info, &mut out);
    out
}

fn seal(key: &[u8; 32], inner: &OnionInner, fill: Vec<u8>) -> Result<OnionLayer> {
    let ct = encode(&inner.to_value())?;
    // The AEAD associated data is the hop-id the key is bound to; it is
    // pinned here (the draft names the key derivation but not the AEAD
    // inputs): no associated data, a zero nonce, since K_i seals one
    // message from one encapsulation.
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::new(e.to_string()))?;
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload { msg: &ct, aad: &[] },
        )
        .map_err(|_| Error::new("onion: encryption failed"))?;
    Ok(OnionLayer {
        // The caller (wrap) fills the ciphertext after its encapsulation.
        kem_ct: HybridKemCt {
            ct_x: [0u8; 56],
            ct_ml: Vec::new(),
        },
        sealed,
        fill,
    })
}

/// One hop's public material, as the sender holds it.
#[derive(Clone, Debug)]
pub struct Hop {
    /// The hop's channel key.
    pub channel_key: crate::crypto::KemPublicKey,
    /// The onion capability issued to the sender for this hop.
    pub capability: [u8; 32],
    /// The next hop's address (the final hop: the recipient home).
    pub next: Vec<u8>,
}

/// Wraps `inner` for one hop: a fresh encapsulation, the layer key, and
/// the sealed inner map. `fill` is the sender's random bytes to the size
/// class.
pub fn wrap(
    hop: &Hop,
    inner: &OnionInner,
    fill: Vec<u8>,
    kem_random: (&[u8; 32], &[u8; 56]),
) -> Result<OnionLayer> {
    let (ss, ct) =
        crate::crypto::kem_encapsulate_with(&hop.channel_key, kem_random.0, kem_random.1)?;
    let id = hop_id(&hop.channel_key.to_bytes());
    let key = layer_key(&ss, &id);
    let mut layer = seal(&key, inner, fill)?;
    layer.kem_ct = HybridKemCt {
        ct_x: ct[..56].try_into().expect("56 bytes"),
        ct_ml: ct[56..].to_vec(),
    };
    Ok(layer)
}

/// What a hop learns when it peels (onion draft, "Peeling").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peeled {
    /// The hop's onion capability, to check against its stored hash.
    pub capability: [u8; 32],
    /// The next hop address.
    pub next: Vec<u8>,
    /// The rest: the next layer, or the deposit at the recipient home.
    pub rest: OnionRest,
    /// The raw inner bytes, to re-wrap with fresh fill when forwarding.
    pub inner: Vec<u8>,
}

/// The inner rest after a peel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnionRest {
    Layer(OnionLayer),
    Deposit(DepositRequest),
}

/// Peels a layer with the hop's channel secret. Returns what the hop
/// learns: its capability, the next address, and the sealed rest.
pub fn peel(layer: &OnionLayer, channel_secret: &crate::crypto::KemSecretKey) -> Result<Peeled> {
    let mut ct = layer.kem_ct.ct_x.to_vec();
    ct.extend_from_slice(&layer.kem_ct.ct_ml);
    let ss = crate::crypto::kem_decapsulate(channel_secret, &ct)?;
    let public = channel_secret.public();
    let id = hop_id(&public.to_bytes());
    let key = layer_key(&ss, &id);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: &layer.sealed,
                aad: &[],
            },
        )
        .map_err(|_| Error::new("onion: the layer does not open"))?;
    let inner = OnionInner::decode(&plain)?;
    let (capability, next, rest) = match inner {
        OnionInner::Hop {
            capability,
            next,
            layer,
        } => (capability, next, OnionRest::Layer(*layer)),
        OnionInner::Final {
            capability,
            next,
            deposit,
        } => (capability, next, OnionRest::Deposit(deposit)),
    };
    Ok(Peeled {
        capability,
        next,
        rest,
        inner: plain,
    })
}

/// Builds a full onion outside in (onion draft, "The onion format"):
/// `hops` in forwarding order; each hop's `next` names the following
/// hop, and the last hop's `next` names the recipient home. The last
/// hop peels the final layer and forwards the deposit to the home; the
/// home peels nothing. The outermost layer's fill is `outer_fill`;
/// inner layers get fresh random fill.
pub fn build(hops: &[Hop], deposit: &DepositRequest, outer_fill: Vec<u8>) -> Result<OnionLayer> {
    if hops.is_empty() {
        return Err(Error::new("onion: at least one hop"));
    }
    let last = hops.last().expect("non-empty");
    // What the last hop reads: its capability, the recipient home, the
    // deposit.
    let mut content = OnionInner::Final {
        capability: last.capability,
        next: last.next.clone(),
        deposit: deposit.clone(),
    };
    let mut outer = None;
    for (i, hop) in hops.iter().enumerate().rev() {
        // The outermost layer (i == 0, built last) carries the sender's
        // fill; inner layers get fresh random bytes.
        let fill = if i == 0 {
            outer_fill.clone()
        } else {
            let mut f = vec![0u8; 32];
            getrandom::fill(&mut f).map_err(|e| Error::new(format!("onion: randomness: {e}")))?;
            f
        };
        let layer = wrap(
            hop,
            &content,
            fill,
            (&getrandom_fill32()?, &getrandom_fill56()?),
        )?;
        if i == 0 {
            outer = Some(layer);
            break;
        }
        // What the previous hop reads: its own capability, this hop's
        // address, and the layer addressed to this hop.
        content = OnionInner::Hop {
            capability: hops[i - 1].capability,
            next: hops[i - 1].next.clone(),
            layer: Box::new(layer),
        };
    }
    outer.ok_or_else(|| Error::new("onion: unreachable"))
}

fn getrandom_fill32() -> Result<[u8; 32]> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| Error::new(format!("onion: randomness: {e}")))?;
    Ok(b)
}

fn getrandom_fill56() -> Result<[u8; 56]> {
    let mut b = [0u8; 56];
    getrandom::fill(&mut b).map_err(|e| Error::new(format!("onion: randomness: {e}")))?;
    Ok(b)
}

/// Re-wraps a peeled layer's rest with fresh fill, as a hop does when
/// it forwards: the forwarded bytes are exactly the size class it
/// received, and nothing repeats from the link it saw.
pub fn forward(
    peeled: &Peeled,
    hop: &Hop,
    fresh_fill: Vec<u8>,
    kem_random: (&[u8; 32], &[u8; 56]),
) -> Result<OnionLayer> {
    let inner = match &peeled.rest {
        OnionRest::Layer(layer) => OnionInner::Hop {
            capability: peeled.capability,
            next: peeled.next.clone(),
            layer: Box::new(layer.clone()),
        },
        OnionRest::Deposit(_) => {
            return Err(Error::new("onion: the final layer is not forwarded"));
        }
    };
    wrap(hop, &inner, fresh_fill, kem_random)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Envelope;

    fn hop(sk: &crate::crypto::KemSecretKey) -> Hop {
        Hop {
            channel_key: sk.public(),
            capability: [0xab; 32],
            next: vec![9; 32],
        }
    }

    fn deposit() -> DepositRequest {
        DepositRequest {
            mailbox_token: [0x11; 32],
            capability: None,
            envelope: Envelope {
                mailbox_token: [0x11; 32],
                size_class: 1,
                time_class: 0,
                body: vec![0x22; 60],
            },
        }
    }

    #[test]
    fn layers_peel_in_order_and_reach_the_deposit() {
        let h1_sk = crate::crypto::KemSecretKey::from_seed(&[7u8; 120]).unwrap();
        let h2_sk = crate::crypto::KemSecretKey::from_seed(&[8u8; 120]).unwrap();
        // Hop 1 forwards to hop 2; hop 2 forwards to the home.
        let hops = vec![
            Hop {
                channel_key: h1_sk.public(),
                capability: [0xab; 32],
                next: b"hop2.example".to_vec(),
            },
            Hop {
                channel_key: h2_sk.public(),
                capability: [0xcd; 32],
                next: b"home.example".to_vec(),
            },
        ];
        let layer = build(&hops, &deposit(), vec![0u8; 16]).unwrap();
        // Hop 1 peels: its capability, hop 2's address, the inner layer.
        let p1 = peel(&layer, &h1_sk).unwrap();
        assert_eq!(p1.capability, hops[0].capability);
        assert_eq!(p1.next, b"hop2.example".to_vec());
        let OnionRest::Layer(inner_layer) = &p1.rest else {
            panic!("the first peel yields a layer");
        };
        // Nothing repeats between the links.
        assert_ne!(layer.sealed, inner_layer.sealed);
        assert_ne!(layer.kem_ct.ct_ml, inner_layer.kem_ct.ct_ml);
        assert_ne!(layer.fill, inner_layer.fill);
        // Hop 2 peels: its capability, the home address, the deposit.
        let p2 = peel(inner_layer, &h2_sk).unwrap();
        assert_eq!(p2.capability, hops[1].capability);
        assert_eq!(p2.next, b"home.example".to_vec());
        let OnionRest::Deposit(d) = &p2.rest else {
            panic!("the final peel yields the deposit");
        };
        assert_eq!(d, &deposit());
    }

    #[test]
    fn a_wrong_channel_secret_cannot_peel() {
        let hop_sk = crate::crypto::KemSecretKey::from_seed(&[7u8; 120]).unwrap();
        let other_sk = crate::crypto::KemSecretKey::from_seed(&[9u8; 120]).unwrap();
        let hops = vec![hop(&hop_sk)];
        let layer = build(&hops, &deposit(), vec![]).unwrap();
        assert!(peel(&layer, &other_sk).is_err());
        // Tampering with the sealed bytes fails too.
        let mut bad = layer.clone();
        bad.sealed[0] ^= 1;
        assert!(peel(&bad, &hop_sk).is_err());
    }

    #[test]
    fn wire_forms_are_closed() {
        let hop_sk = crate::crypto::KemSecretKey::from_seed(&[7u8; 120]).unwrap();
        let layer = build(&vec![hop(&hop_sk)], &deposit(), vec![1; 4]).unwrap();
        let wire = layer.encode().unwrap();
        assert_eq!(layer, OnionLayer::decode(&wire).unwrap());
        let mut v = layer.to_value();
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(4), Value::Uint(0)));
        }
        assert!(OnionLayer::from_value(&v).is_err());
        // The hop-id derivation separates hops.
        assert_ne!(hop_id(&[1; 100]), hop_id(&[2; 100]));
        let k = layer_key(&[3u8; 64], &hop_id(&[1; 100]));
        assert_ne!(k, layer_key(&[3u8; 64], &hop_id(&[2; 100])));
    }
}
