//! Session handshake CBOR types (cddl/session.cddl).

use crate::cbor::{MapReader, Value, decode, encode, fixed_bytes};
use crate::{Error, Result};

/// crypto.cddl `hybrid-kem-ct`: `{1: ct_x (56 bytes), 2: ct_ml (1568
/// bytes)}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemCt {
    pub ct_x: [u8; 56],
    pub ct_ml: Vec<u8>, // 1568
}

impl HybridKemCt {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.ct_x.to_vec())),
            (Value::Uint(2), Value::Bytes(self.ct_ml.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = crate::cbor::MapReader::new(v, "hybrid-kem-ct")?;
        let out = HybridKemCt {
            ct_x: r.fixed(1)?,
            ct_ml: r.sized(2, crate::crypto::MLKEM1024_PUB_SIZE)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// crypto.cddl `hybrid-kem-pk`: `{1: pk_x (56 bytes), 2: pk_ml (1568
/// bytes)}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemPk {
    pub pk_x: [u8; 56],
    pub pk_ml: Vec<u8>, // 1568
}

impl HybridKemPk {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.pk_x.to_vec())),
            (Value::Uint(2), Value::Bytes(self.pk_ml.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = crate::cbor::MapReader::new(v, "hybrid-kem-pk")?;
        let out = HybridKemPk {
            pk_x: r.fixed(1)?,
            pk_ml: r.sized(2, crate::crypto::MLKEM1024_PUB_SIZE)?,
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

/// session.cddl `session-init`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInit {
    pub account_id: [u8; 48],
    pub device_id: [u8; 16],
    pub hybrid_kem_ct: HybridKemCt,
    pub ratchet_pk: HybridKemPk,
    /// PSK commitment; absent in an unpaired first message (the
    /// session then rests on the intro KEM alone).
    pub psk_commit: Option<[u8; 32]>,
    pub profile_id: u64,
    /// The sender's epoch announcement for its own mailboxes, sent
    /// sealed with the first message. (relay draft, "The first message
    /// and the reply path")
    pub epoch_announcement: Option<EpochAnnouncement>,
}

impl SessionInit {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(3), self.hybrid_kem_ct.to_value()),
            (Value::Uint(4), self.ratchet_pk.to_value()),
        ];
        if let Some(c) = self.psk_commit {
            m.push((Value::Uint(5), Value::Bytes(c.to_vec())));
        }
        m.push((Value::Uint(6), Value::Uint(self.profile_id)));
        if let Some(a) = &self.epoch_announcement {
            m.push((Value::Uint(7), a.to_value()));
        }
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "session-init")?;
        let out = SessionInit {
            account_id: r.fixed(1)?,
            device_id: r.fixed(2)?,
            hybrid_kem_ct: HybridKemCt::from_value(r.req(3)?)?,
            ratchet_pk: HybridKemPk::from_value(r.req(4)?)?,
            psk_commit: r.opt_fixed(5)?,
            profile_id: r.uint(6)?,
            epoch_announcement: r.opt(7).map(EpochAnnouncement::from_value).transpose()?,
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

/// session.cddl `rekey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rekey {
    pub new_ratchet_pk: HybridKemPk,
    /// Encapsulation to the peer's latest offer. Absent when this
    /// rekey only offers a new key (no encapsulation is possible
    /// before the peer has offered one).
    pub hybrid_kem_ct: Option<HybridKemCt>,
    /// Count of rekeys this side has sent in the session. A receiver
    /// orders offers by round and drops a stale one.
    pub round: u64,
}

impl Rekey {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), self.new_ratchet_pk.to_value())];
        if let Some(ct) = &self.hybrid_kem_ct {
            m.push((Value::Uint(2), ct.to_value()));
        }
        m.push((Value::Uint(3), Value::Uint(self.round)));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "rekey")?;
        let out = Rekey {
            new_ratchet_pk: HybridKemPk::from_value(r.req(1)?)?,
            hybrid_kem_ct: r.opt(2).map(HybridKemCt::from_value).transpose()?,
            round: r.uint(3)?,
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

// ---------------------------------------------------------------------------
// Epoch announcements (relay draft, "The first message and the reply
// path"; session.cddl `epoch-announcement`)
// ---------------------------------------------------------------------------

/// A mailbox epoch announcement, sent sealed: the new epoch, its
/// mailbox key (random for epochs > 0; epoch 0's key is derived from
/// `K_root`, see the relay draft's "Mailbox token") and, for each of
/// the announcer's homes, a fresh delivery capability for the
/// announcer's mailbox at that home. It travels in `session-init`
/// field 7 on first contact and as content type 20 afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochAnnouncement {
    pub epoch: u64,
    pub mailbox_key: [u8; 32],
    /// One `[home-id, delivery-capability]` pair per home.
    pub homes: Vec<([u8; 32], [u8; 32])>,
}

impl EpochAnnouncement {
    pub fn to_value(&self) -> Value {
        let homes = Value::Array(
            self.homes
                .iter()
                .map(|(h, c)| {
                    Value::Array(vec![Value::Bytes(h.to_vec()), Value::Bytes(c.to_vec())])
                })
                .collect(),
        );
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.epoch)),
            (Value::Uint(2), Value::Bytes(self.mailbox_key.to_vec())),
            (Value::Uint(3), homes),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "epoch-announcement")?;
        let epoch = r.uint(1)?;
        let mailbox_key = r.fixed(2)?;
        let mut homes = Vec::new();
        for h in r.array(3)? {
            match h {
                Value::Array(pair) if pair.len() == 2 => homes.push((
                    fixed_bytes::<32>(&pair[0], "epoch-announcement home-id")?,
                    fixed_bytes::<32>(&pair[1], "epoch-announcement capability")?,
                )),
                _ => {
                    return Err(Error::new(
                        "epoch-announcement: a home is a [home-id, capability] pair",
                    ));
                }
            }
        }
        r.finish()?;
        Ok(EpochAnnouncement {
            epoch,
            mailbox_key,
            homes,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

// ---------------------------------------------------------------------------
// First-message container (implementation-defined framing, to be
// pinned in session.cddl at -01)
// ---------------------------------------------------------------------------

/// The body of a first-contact envelope: the clear `session-init` map
/// and the first sealed content item, the latter in the ordinary body
/// layout (counter || nonce || ciphertext). The session-init cannot be
/// sealed: its encapsulation to the recipient's intro key is what
/// establishes the keys that seal the rest. The recipient finds this
/// map in the body of an envelope fetched from its intro mailbox
/// (relay draft, "Intro mailbox"; core draft, "Intro key").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstMessage {
    pub init: SessionInit,
    pub sealed: Vec<u8>,
}

impl FirstMessage {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.init.to_value()),
            (Value::Uint(2), Value::Bytes(self.sealed.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "first message")?;
        let out = FirstMessage {
            init: SessionInit::from_value(r.req(1)?)?,
            sealed: r.bytes(2)?.to_vec(),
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

/// session.cddl `session-state`: a session's ratchet position. Field 6
/// (the root key) is marked "in memory only" and is required, so the
/// whole map is an in-memory structure: it is never written to storage
/// or sent. A client that persists sessions uses its own store format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub session_id: [u8; 32],
    pub send_counter: u64,
    pub recv_counter: u64,
    /// 4: skipped message keys used, at most MAX-SKIPPED-KEYS.
    pub skipped_used: u64,
    pub chain_key: [u8; 64],
    pub root_key: [u8; 64],
}

impl SessionState {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.session_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.send_counter)),
            (Value::Uint(3), Value::Uint(self.recv_counter)),
            (Value::Uint(4), Value::Uint(self.skipped_used)),
            (Value::Uint(5), Value::Bytes(self.chain_key.to_vec())),
            (Value::Uint(6), Value::Bytes(self.root_key.to_vec())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "session-state")?;
        let out = SessionState {
            session_id: r.fixed(1)?,
            send_counter: r.uint(2)?,
            recv_counter: r.uint(3)?,
            skipped_used: r.uint(4)?,
            chain_key: r.fixed(5)?,
            root_key: r.fixed(6)?,
        };
        r.finish()?;
        if out.skipped_used > crate::common::MAX_SKIPPED_KEYS as u64 {
            return Err(Error::new(
                "session-state: skipped keys exceed MAX-SKIPPED-KEYS",
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_state_roundtrip_and_bounds() {
        let st = SessionState {
            session_id: [1; 32],
            send_counter: 4,
            recv_counter: 2,
            skipped_used: 3,
            chain_key: [5; 64],
            root_key: [6; 64],
        };
        let b = encode(&st.to_value()).unwrap();
        assert_eq!(st, SessionState::from_value(&decode(&b).unwrap()).unwrap());
        let mut over = st.clone();
        over.skipped_used = 1001;
        assert!(SessionState::from_value(&over.to_value()).is_err());
    }

    #[test]
    fn session_maps_are_closed() {
        let mut v = sample_announcement().to_value();
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(4), Value::Uint(0)));
        }
        assert!(EpochAnnouncement::from_value(&v).is_err());
        let bad_pair = Value::Map(vec![
            (Value::Uint(1), Value::Uint(1)),
            (Value::Uint(2), Value::Bytes(vec![0; 32])),
            (
                Value::Uint(3),
                Value::Array(vec![Value::Array(vec![Value::Bytes(vec![0; 32])])]),
            ),
        ]);
        assert!(EpochAnnouncement::from_value(&bad_pair).is_err());
    }

    fn sample_announcement() -> EpochAnnouncement {
        EpochAnnouncement {
            epoch: 1,
            mailbox_key: [0x1c; 32],
            homes: vec![([0x2a; 32], [0x2b; 32])],
        }
    }

    #[test]
    fn session_init_roundtrip() {
        let si = SessionInit {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            hybrid_kem_ct: HybridKemCt {
                ct_x: [0x33; 56],
                ct_ml: vec![0x44; 1568],
            },
            ratchet_pk: HybridKemPk {
                pk_x: [0x55; 56],
                pk_ml: vec![0x56; 1568],
            },
            psk_commit: Some([0x66; 32]),
            profile_id: 1,
            epoch_announcement: Some(sample_announcement()),
        };
        let b = si.encode().unwrap();
        assert_eq!(si, SessionInit::decode(&b).unwrap());
        std::fs::write("/tmp/session_init_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn session_init_absent_psk_roundtrip() {
        let si = SessionInit {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            hybrid_kem_ct: HybridKemCt {
                ct_x: [0x33; 56],
                ct_ml: vec![0x44; 1568],
            },
            ratchet_pk: HybridKemPk {
                pk_x: [0x55; 56],
                pk_ml: vec![0x56; 1568],
            },
            psk_commit: None,
            profile_id: 1,
            epoch_announcement: Some(sample_announcement()),
        };
        let b = si.encode().unwrap();
        assert_eq!(si, SessionInit::decode(&b).unwrap());
        assert!(!b.windows(32).any(|w| w.iter().all(|&x| x == 0x66)));
    }

    #[test]
    fn epoch_announcement_roundtrip() {
        let a = sample_announcement();
        let b = a.encode().unwrap();
        assert_eq!(a, EpochAnnouncement::decode(&b).unwrap());
    }

    #[test]
    fn session_init_without_announcement_roundtrip() {
        let si = SessionInit {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            hybrid_kem_ct: HybridKemCt {
                ct_x: [0x33; 56],
                ct_ml: vec![0x44; 1568],
            },
            ratchet_pk: HybridKemPk {
                pk_x: [0x55; 56],
                pk_ml: vec![0x56; 1568],
            },
            psk_commit: Some([0x66; 32]),
            profile_id: 1,
            epoch_announcement: None,
        };
        let b = si.encode().unwrap();
        assert_eq!(si, SessionInit::decode(&b).unwrap());
    }

    #[test]
    fn first_message_roundtrip() {
        let fm = FirstMessage {
            init: SessionInit {
                account_id: [0x11; 48],
                device_id: [0x22; 16],
                hybrid_kem_ct: HybridKemCt {
                    ct_x: [0x33; 56],
                    ct_ml: vec![0x44; 1568],
                },
                ratchet_pk: HybridKemPk {
                    pk_x: [0x55; 56],
                    pk_ml: vec![0x56; 1568],
                },
                psk_commit: None,
                profile_id: 1,
                epoch_announcement: Some(sample_announcement()),
            },
            sealed: vec![0x9a; 40],
        };
        let b = fm.encode().unwrap();
        assert_eq!(fm, FirstMessage::decode(&b).unwrap());
    }

    #[test]
    fn rekey_absent_ct_roundtrip() {
        let r = Rekey {
            new_ratchet_pk: HybridKemPk {
                pk_x: [0x77; 56],
                pk_ml: vec![0x78; 1568],
            },
            hybrid_kem_ct: None,
            round: 4,
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Rekey::decode(&b).unwrap());
    }

    #[test]
    fn rekey_roundtrip() {
        let r = Rekey {
            new_ratchet_pk: HybridKemPk {
                pk_x: [0x77; 56],
                pk_ml: vec![0x78; 1568],
            },
            hybrid_kem_ct: Some(HybridKemCt {
                ct_x: [0x88; 56],
                ct_ml: vec![0x99; 1568],
            }),
            round: 3,
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Rekey::decode(&b).unwrap());
        std::fs::write("/tmp/rekey_hex.txt", hex_full(&b)).unwrap();
    }
}

fn hex_full(b: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(LUT[(x >> 4) as usize] as char);
        s.push(LUT[(x & 0x0f) as usize] as char);
    }
    s
}
