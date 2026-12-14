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
        Ok(SessionInit {
            account_id,
            device_id,
            hybrid_kem_ct: HybridKemCt::from_value(get(m, 3)?)?,
            ratchet_pk,
            psk_commit,
            profile_id: as_uint(get(m, 6)?)?,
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
        };
        let b = si.encode().unwrap();
        assert_eq!(si, SessionInit::decode(&b).unwrap());
        assert!(!b.windows(32).any(|w| w.iter().all(|&x| x == 0x66)));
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
