//! Envelope fragmentation for the BLE and LoRa bindings
//! (cddl/lora.cddl and the BLE frame rule).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

/// The BLE usable frame size. A client must not assume a larger MTU.
pub const BLE_FRAME: usize = 182;

/// Splits an envelope into BLE notification chunks of `BLE_FRAME` bytes.
pub fn fragment_ble(envelope: &[u8]) -> Vec<Vec<u8>> {
    envelope.chunks(BLE_FRAME).map(|c| c.to_vec()).collect()
}

/// Joins BLE chunks in arrival order. BLE keeps the order on one link.
pub fn reassemble_ble(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(c);
    }
    out
}

/// One LoRa fragment (cddl `fragment`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub set_id: [u8; 16],
    pub seq: u64,
    pub total: u64,
    pub body: Vec<u8>,
}

impl Fragment {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.set_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.seq)),
            (Value::Uint(3), Value::Uint(self.total)),
            (Value::Uint(4), Value::Bytes(self.body.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let id = as_bytes(get(m, 1)?)?;
        if id.len() != 16 {
            return Err(Error::new("fragment set id size"));
        }
        let mut set_id = [0u8; 16];
        set_id.copy_from_slice(id);
        Ok(Fragment {
            set_id,
            seq: as_uint(get(m, 2)?)?,
            total: as_uint(get(m, 3)?)?,
            body: as_bytes(get(m, 4)?)?.to_vec(),
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// Splits an envelope into LoRa fragments whose encoded size is no larger
/// than `frame` bytes. `frame` is the negotiated usable size, 51 to 222.
pub fn fragment_lora(envelope: &[u8], frame: usize, set_id: [u8; 16]) -> Result<Vec<Fragment>> {
    if !(51..=222).contains(&frame) {
        return Err(Error::new("lora frame size out of range"));
    }
    let mut chunk = frame.saturating_sub(4 + 16 + 8).max(1);
    let mut pieces: Vec<Fragment> = Vec::new();
    let mut pos = 0;
    while pos < envelope.len() || pieces.is_empty() {
        let end = (pos + chunk).min(envelope.len());
        let body = envelope[pos..end].to_vec();
        let piece = Fragment {
            set_id,
            seq: pieces.len() as u64,
            total: 0,
            body,
        };
        // Shrink the body until the encoded fragment fits the frame.
        let mut candidate = piece;
        while candidate.encode()?.len() > frame && candidate.body.len() > 1 {
            candidate.body.pop();
        }
        if candidate.encode()?.len() > frame {
            return Err(Error::new("lora frame too small"));
        }
        pos += candidate.body.len();
        pieces.push(candidate);
        if pos >= envelope.len() {
            break;
        }
    }
    let total = pieces.len() as u64;
    for (i, p) in pieces.iter_mut().enumerate() {
        p.seq = i as u64;
        p.total = total;
    }
    Ok(pieces)
}

/// Reassembles a LoRa fragment set. Rejects missing, duplicate or mixed
/// fragments.
pub fn reassemble_lora(fragments: &[Fragment]) -> Result<Vec<u8>> {
    if fragments.is_empty() {
        return Err(Error::new("empty fragment set"));
    }
    let total = fragments[0].total;
    let set = fragments[0].set_id;
    if total as usize != fragments.len() {
        return Err(Error::new("fragment count mismatch"));
    }
    let mut parts: Vec<Option<&[u8]>> = vec![None; fragments.len()];
    for f in fragments {
        if f.set_id != set {
            return Err(Error::new("mixed fragment sets"));
        }
        if f.seq >= total {
            return Err(Error::new("fragment sequence out of range"));
        }
        if parts[f.seq as usize].replace(&f.body).is_some() {
            return Err(Error::new("duplicate fragment"));
        }
    }
    let mut out = Vec::new();
    for p in parts {
        match p {
            Some(b) => out.extend_from_slice(b),
            None => return Err(Error::new("missing fragment")),
        }
    }
    Ok(out)
}

fn get(m: &[(Value, Value)], k: u64) -> Result<&Value> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .map(|(_, vv)| vv)
        .ok_or_else(|| Error::new(format!("missing field {k}")))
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
    fn ble_roundtrip() {
        let envelope = vec![0x5a; BLE_FRAME * 2 + 3];
        let chunks = fragment_ble(&envelope);
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|c| c.len() <= BLE_FRAME));
        assert_eq!(reassemble_ble(&chunks), envelope);
    }

    #[test]
    fn lora_roundtrip() {
        let envelope = vec![0x33; 500];
        let frags = fragment_lora(&envelope, 51, [7u8; 16]).unwrap();
        assert!(frags.len() > 1);
        for f in &frags {
            assert!(f.encode().unwrap().len() <= 51);
        }
        assert_eq!(reassemble_lora(&frags).unwrap(), envelope);
        let mut dup = frags.clone();
        dup.push(frags[0].clone());
        assert!(reassemble_lora(&dup).is_err());
    }
}
