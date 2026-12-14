//! Session handshake CBOR types (cddl/session.cddl).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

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
        let m = as_map(v)?;
        let x = as_bytes(get(m, 1)?)?;
        if x.len() != 56 {
            return Err(Error::new("ct_x size"));
        }
        let mut ct_x = [0u8; 56];
        ct_x.copy_from_slice(x);
        Ok(HybridKemCt {
            ct_x,
            ct_ml: as_bytes(get(m, 2)?)?.to_vec(),
        })
    }
}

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
        let m = as_map(v)?;
        let x = as_bytes(get(m, 1)?)?;
        if x.len() != 56 {
            return Err(Error::new("pk_x size"));
        }
        let mut pk_x = [0u8; 56];
        pk_x.copy_from_slice(x);
        Ok(HybridKemPk {
            pk_x,
            pk_ml: as_bytes(get(m, 2)?)?.to_vec(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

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
        let m = as_map(v)?;
        let acct = as_bytes(get(m, 1)?)?;
        if acct.len() != 48 {
            return Err(Error::new("account id size"));
        }
        let mut account_id = [0u8; 48];
        account_id.copy_from_slice(acct);
        let dev = as_bytes(get(m, 2)?)?;
        if dev.len() != 16 {
            return Err(Error::new("device id size"));
        }
        let mut device_id = [0u8; 16];
        device_id.copy_from_slice(dev);
        let ratchet_pk = HybridKemPk::from_value(get(m, 4)?)?;
        let psk_commit = match m.iter().find(|(kk, _)| *kk == Value::Uint(5)) {
            Some((_, v)) => {
                let psk = as_bytes(v)?;
                if psk.len() != 32 {
                    return Err(Error::new("psk commit size"));
                }
                let mut c = [0u8; 32];
                c.copy_from_slice(psk);
                Some(c)
            }
            None => None,
        };
        let epoch_announcement = match m.iter().find(|(kk, _)| *kk == Value::Uint(7)) {
            Some((_, v)) => Some(EpochAnnouncement::from_value(v)?),
            None => None,
        };
        Ok(SessionInit {
            account_id,
            device_id,
            hybrid_kem_ct: HybridKemCt::from_value(get(m, 3)?)?,
            ratchet_pk,
            psk_commit,
            profile_id: as_uint(get(m, 6)?)?,
            epoch_announcement,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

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
        let m = as_map(v)?;
        let new_ratchet_pk = HybridKemPk::from_value(get(m, 1)?)?;
        let hybrid_kem_ct = match m.iter().find(|(kk, _)| *kk == Value::Uint(2)) {
            Some((_, v)) => Some(HybridKemCt::from_value(v)?),
            None => None,
        };
        Ok(Rekey {
            new_ratchet_pk,
            hybrid_kem_ct,
            round: as_uint(get(m, 3)?)?,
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
                    Value::Array(vec![
                        Value::Bytes(h.to_vec()),
                        Value::Bytes(c.to_vec()),
                    ])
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
        let m = as_map(v)?;
        let key = as_bytes(get(m, 2)?)?;
        if key.len() != 32 {
            return Err(Error::new("mailbox key size"));
        }
        let mut mailbox_key = [0u8; 32];
        mailbox_key.copy_from_slice(key);
        let homes_v = match get(m, 3)? {
            Value::Array(a) => a,
            _ => return Err(Error::new("expected array")),
        };
        let mut homes = Vec::new();
        for h in homes_v {
            let pair = match h {
                Value::Array(p) => p,
                _ => return Err(Error::new("expected home pair")),
            };
            if pair.len() != 2 {
                return Err(Error::new("home pair length"));
            }
            let hb = as_bytes(&pair[0])?;
            let cb = as_bytes(&pair[1])?;
            if hb.len() != 32 || cb.len() != 32 {
                return Err(Error::new("home pair size"));
            }
            let mut home_id = [0u8; 32];
            home_id.copy_from_slice(hb);
            let mut cap = [0u8; 32];
            cap.copy_from_slice(cb);
            homes.push((home_id, cap));
        }
        Ok(EpochAnnouncement {
            epoch: as_uint(get(m, 1)?)?,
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
        let m = as_map(v)?;
        Ok(FirstMessage {
            init: SessionInit::from_value(get(m, 1)?)?,
            sealed: as_bytes(get(m, 2)?)?.to_vec(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

// helpers
fn get(m: &[(Value, Value)], k: u64) -> Result<&Value> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .map(|(_, vv)| vv)
        .ok_or_else(|| Error::new(format!("missing field {}", k)))
}
fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(Error::new("expected map")),
    }
}
fn as_uint(v: &Value) -> Result<u64> {
    match v {
        Value::Uint(n) => Ok(*n),
        _ => Err(Error::new("expected uint")),
    }
}
fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::new("expected bytes")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
