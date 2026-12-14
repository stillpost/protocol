//! Envelope CBOR types (cddl/envelope.cddl) and the envelope-file
//! container (envelopefile draft).

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};

pub const ENVELOPE_VERSION: u64 = 1;

pub type MailboxToken = [u8; 32];
pub type EnvelopeNonce = [u8; 12];

/// envelope.cddl `envelope`: routing label, size class, time class,
/// sealed body. The body decrypts to envelope.cddl `envelope-body`
/// ([`crate::SealedBody`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub mailbox_token: MailboxToken,
    pub size_class: u64,
    pub time_class: u64,
    pub body: Vec<u8>,
}

impl Envelope {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.size_class)),
            (Value::Uint(3), Value::Uint(self.time_class)),
            (Value::Uint(4), Value::Bytes(self.body.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = crate::cbor::MapReader::new(v, "envelope")?;
        let out = Envelope {
            mailbox_token: r.fixed(1)?,
            size_class: crate::common::size_class(r.uint(2)?)?,
            time_class: crate::common::time_class(r.uint(3)?)?,
            body: r.bytes(4)?.to_vec(),
        };
        r.finish()?;
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = decode(data)?;
        Self::from_value(&v)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeEntry {
    pub mailbox_token: MailboxToken,
    pub size_class: u64,
    pub time_class: u64,
    pub body: Vec<u8>,
    pub nonce: EnvelopeNonce,
}

impl EnvelopeEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.size_class)),
            (Value::Uint(3), Value::Uint(self.time_class)),
            (Value::Uint(4), Value::Bytes(self.body.clone())),
            (Value::Uint(5), Value::Bytes(self.nonce.to_vec())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(p) => p,
            _ => return Err(Error::new("entry: not a map")),
        };
        let get = |k: u64| -> Result<&Value> {
            m.iter()
                .find(|(kk, _)| *kk == Value::Uint(k))
                .map(|(_, vv)| vv)
                .ok_or_else(|| Error::new(format!("entry: missing field {}", k)))
        };
        let mailbox_token = get_bytes::<32>(get(1)?)?;
        let size_class = as_uint(get(2)?)?;
        let time_class = as_uint(get(3)?)?;
        let body = as_bytes(get(4)?)?.to_vec();
        let nonce = get_bytes::<12>(get(5)?)?;
        Ok(EnvelopeEntry {
            mailbox_token,
            size_class,
            time_class,
            body,
            nonce,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// envelopefile draft `envelope-file`: `{1: version, 2: [1*
/// envelope-entry], 3: signature or empty}`. Field 3 is a hybrid
/// signature by the writing device over [`EnvelopeFile::sig_input`]; it
/// may be empty when the writer does not want the file linked to a
/// device.
pub struct EnvelopeFile {
    pub version: u64,
    pub entries: Vec<EnvelopeEntry>,
    /// 3: a hybrid signature (4741 bytes), or empty when unsigned.
    pub signature: Vec<u8>,
}

impl EnvelopeFile {
    /// The bytes field 3 signs (envelopefile draft, "File format"):
    /// the deterministic CBOR of `{1: "pamp/envelope-file/sig/1",
    /// 2: version, 3: entries}`, built from container fields 1 and 2.
    pub fn sig_input(&self) -> Result<Vec<u8>> {
        crate::cbor::encode(&Value::Map(vec![
            (
                Value::Uint(1),
                Value::Text("pamp/envelope-file/sig/1".into()),
            ),
            (Value::Uint(2), Value::Uint(self.version)),
            (
                Value::Uint(3),
                Value::Array(self.entries.iter().map(|e| e.to_value()).collect()),
            ),
        ]))
    }

    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (
                Value::Uint(2),
                Value::Array(self.entries.iter().map(|e| e.to_value()).collect()),
            ),
            (Value::Uint(3), Value::Bytes(self.signature.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = crate::cbor::MapReader::new(v, "envelope-file")?;
        let out = EnvelopeFile {
            version: r.uint(1)?,
            entries: r
                .array(2)?
                .iter()
                .map(EnvelopeEntry::from_value)
                .collect::<Result<Vec<_>>>()?,
            signature: r.bytes(3)?.to_vec(),
        };
        r.finish()?;
        if out.entries.is_empty() {
            return Err(Error::new("envelope-file: at least one entry"));
        }
        if !out.signature.is_empty() && out.signature.len() != crate::crypto::HYBRID_SIG_SIZE {
            return Err(Error::new("envelope-file: a signature is 4741 bytes"));
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = decode(data)?;
        Self::from_value(&v)
    }
}

// helpers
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

fn as_array(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Error::new("expected array")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let e = Envelope {
            mailbox_token: [0x11; 32],
            size_class: 3,
            time_class: 2,
            body: vec![0xaa, 0xbb, 0xcc],
        };
        let b = e.encode().unwrap();
        let d = Envelope::decode(&b).unwrap();
        assert_eq!(e, d);
    }

    #[test]
    fn envelope_file_roundtrip() {
        let f = EnvelopeFile {
            version: 1,
            entries: vec![EnvelopeEntry {
                mailbox_token: [0x22; 32],
                size_class: 1,
                time_class: 0,
                body: vec![0xde, 0xad],
                nonce: [0x33; 12],
            }],
            signature: Vec::new(),
        };
        let b = f.encode().unwrap();
        let d = EnvelopeFile::decode(&b).unwrap();
        assert_eq!(f, d);
        // An unsigned file is fine; a malformed signature is refused.
        let mut short = f.clone();
        short.signature = vec![0x44; 16];
        assert!(EnvelopeFile::decode(&short.encode().unwrap()).is_err());
        // The signature input covers version and entries under the
        // envelope-file label, and signing it round-trips.
        let (sk, pk) = crate::crypto::device_sig_keygen().unwrap();
        let mut signed = f.clone();
        signed.signature = crate::crypto::device_sign(&sk, &f.sig_input().unwrap());
        assert_eq!(
            signed,
            EnvelopeFile::decode(&signed.encode().unwrap()).unwrap()
        );
        crate::crypto::device_verify(&pk, &signed.sig_input().unwrap(), &signed.signature).unwrap();
        let mut tampered = signed.clone();
        tampered.version = 2;
        assert!(
            crate::crypto::device_verify(&pk, &tampered.sig_input().unwrap(), &signed.signature)
                .is_err()
        );
    }

    #[test]
    fn print_envelope_vector() {
        let e = Envelope {
            mailbox_token: [0x11; 32],
            size_class: 3,
            time_class: 2,
            body: vec![0xaa, 0xbb, 0xcc],
        };
        let b = e.encode().unwrap();
        println!("ENVELOPE_HEX={}", hex(&b));
        let f = EnvelopeFile {
            version: 1,
            entries: vec![EnvelopeEntry {
                mailbox_token: [0x22; 32],
                size_class: 1,
                time_class: 0,
                body: vec![0xde, 0xad],
                nonce: [0x33; 12],
            }],
            signature: vec![0x44; 16],
        };
        let b2 = f.encode().unwrap();
        println!("ENVELOPE_FILE_HEX={}", hex(&b2));
    }
}

fn hex(b: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(LUT[(x >> 4) as usize] as char);
        s.push(LUT[(x & 0x0f) as usize] as char);
    }
    s
}

fn get_bytes<const N: usize>(v: &Value) -> Result<[u8; N]> {
    match v {
        Value::Bytes(b) if b.len() == N => {
            let mut arr = [0u8; N];
            arr.copy_from_slice(b);
            Ok(arr)
        }
        _ => Err(Error::new("expected bytes of fixed size")),
    }
}
