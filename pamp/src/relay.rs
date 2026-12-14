//! Relay operation CBOR types (cddl/relay.cddl, cddl/envelope.cddl).

use crate::cbor::{Value, decode, encode};
use crate::envelope::Envelope;
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryCapability(pub [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositRequest {
    pub mailbox_token: [u8; 32],
    /// The delivery capability. Omitted in the HTTPS binding, which
    /// carries the capability in the Authorization header only
    /// (https draft, "Operation paths").
    pub capability: Option<[u8; 32]>,
    pub envelope: Envelope,
}

impl DepositRequest {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        if let Some(c) = self.capability {
            m.push((Value::Uint(2), Value::Bytes(c.to_vec())));
        }
        m.push((Value::Uint(3), self.envelope.to_value()));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        if mt.len() != 32 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        let capability = match m.iter().find(|(kk, _)| *kk == Value::Uint(2)) {
            Some((_, v)) => {
                let cap = as_bytes(v)?;
                if cap.len() != 32 {
                    return Err(Error::new("size mismatch"));
                }
                let mut c = [0u8; 32];
                c.copy_from_slice(cap);
                Some(c)
            }
            None => None,
        };
        Ok(DepositRequest {
            mailbox_token,
            capability,
            envelope: Envelope::from_value(get(m, 3)?)?,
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
pub struct FetchRequest {
    pub mailbox_token: [u8; 32],
    /// The delivery capability. Omitted in the HTTPS binding, which
    /// carries the capability in the Authorization header only
    /// (https draft, "Operation paths").
    pub capability: Option<[u8; 32]>,
    pub from_counter: u64,
}

impl FetchRequest {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        if let Some(c) = self.capability {
            m.push((Value::Uint(2), Value::Bytes(c.to_vec())));
        }
        m.push((Value::Uint(3), Value::Uint(self.from_counter)));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        if mt.len() != 32 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        let capability = match m.iter().find(|(kk, _)| *kk == Value::Uint(2)) {
            Some((_, v)) => {
                let cap = as_bytes(v)?;
                if cap.len() != 32 {
                    return Err(Error::new("size mismatch"));
                }
                let mut c = [0u8; 32];
                c.copy_from_slice(cap);
                Some(c)
            }
            None => None,
        };
        Ok(FetchRequest {
            mailbox_token,
            capability,
            from_counter: as_uint(get(m, 3)?)?,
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
pub struct Ack {
    pub mailbox_token: [u8; 32],
    /// The delivery capability. Omitted in the HTTPS binding, which
    /// carries the capability in the Authorization header only
    /// (https draft, "Operation paths").
    pub capability: Option<[u8; 32]>,
    pub seq: u64,
}

impl Ack {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        if let Some(c) = self.capability {
            m.push((Value::Uint(2), Value::Bytes(c.to_vec())));
        }
        m.push((Value::Uint(3), Value::Uint(self.seq)));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        if mt.len() != 32 {
            return Err(Error::new("size mismatch"));
        }
        let mut mailbox_token = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        let capability = match m.iter().find(|(kk, _)| *kk == Value::Uint(2)) {
            Some((_, v)) => {
                let cap = as_bytes(v)?;
                if cap.len() != 32 {
                    return Err(Error::new("size mismatch"));
                }
                let mut c = [0u8; 32];
                c.copy_from_slice(cap);
                Some(c)
            }
            None => None,
        };
        Ok(Ack {
            mailbox_token,
            capability,
            seq: as_uint(get(m, 3)?)?,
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
pub struct FailureReport {
    pub mailbox_token: [u8; 32],
    pub counter: u64,
    pub reason: u64,
    pub sig: Vec<u8>,
}

impl FailureReport {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.counter)),
            (Value::Uint(3), Value::Uint(self.reason)),
            (Value::Uint(4), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let mt = as_bytes(get(m, 1)?)?;
        if mt.len() != 32 {
            return Err(Error::new("mailbox token size"));
        }
        let mut mailbox_token = [0u8; 32];
        mailbox_token.copy_from_slice(mt);
        Ok(FailureReport {
            mailbox_token,
            counter: as_uint(get(m, 2)?)?,
            reason: as_uint(get(m, 3)?)?,
            sig: as_bytes(get(m, 4)?)?.to_vec(),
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
pub struct RelayError {
    pub code: u64,
    pub title: String,
    pub detail: String,
}

impl RelayError {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.code)),
            (Value::Uint(2), Value::Text(self.title.clone())),
            (Value::Uint(3), Value::Text(self.detail.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(RelayError {
            code: as_uint(get(m, 1)?)?,
            title: as_text(get(m, 2)?)?.to_string(),
            detail: as_text(get(m, 3)?)?.to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerCapabilities {
    pub max_frame: u64,
    pub resume: bool,
    pub push: bool,
    pub rekey_cadence: u64,
    pub shaping_budget: u64,
}

impl BearerCapabilities {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.max_frame)),
            (Value::Uint(2), Value::Uint(if self.resume { 1 } else { 0 })),
            (Value::Uint(3), Value::Uint(if self.push { 1 } else { 0 })),
            (Value::Uint(4), Value::Uint(self.rekey_cadence)),
            (Value::Uint(5), Value::Uint(self.shaping_budget)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(BearerCapabilities {
            max_frame: as_uint(get(m, 1)?)?,
            resume: as_uint(get(m, 2)?)? != 0,
            push: as_uint(get(m, 3)?)? != 0,
            rekey_cadence: as_uint(get(m, 4)?)?,
            shaping_budget: as_uint(get(m, 5)?)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Mailbox tokens (relay draft, "Mailbox token")
// ---------------------------------------------------------------------------

/// The `home-id` used on bearers with no home (envelope file, BLE,
/// LoRa): 32 zero bytes in the mailbox-token derivation.
/// (relay draft, "Mailbox token")
pub const ZERO_HOME_ID: [u8; 32] = [0u8; 32];

/// The side that fetches a mailbox, in the token derivation: its
/// account identifier, or, in a session between two devices of one
/// account, its device identifier, so each direction of a session has
/// its own tokens. (relay draft, "Mailbox token")
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientId {
    Account([u8; 48]),
    Device([u8; 16]),
}

impl RecipientId {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            RecipientId::Account(a) => a.as_slice(),
            RecipientId::Device(d) => d.as_slice(),
        }
    }
}

/// The epoch-0 mailbox key of a session:
/// `K_mbox(0) = HKDF-Expand(K_root, "pamp/mailbox/key/1", 32)`.
/// Every later epoch's key is 32 random bytes chosen by the recipient
/// and carried in a sealed epoch announcement (session module), so
/// mailbox keys heal with the session and both sides hold the same
/// key for an epoch whatever order messages arrive in.
/// (relay draft, "Mailbox token")
pub fn mailbox_key_epoch0(k_root: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    crate::hkdf_expand(k_root, b"pamp/mailbox/key/1", &mut out);
    out
}

/// A session mailbox token under the mailbox key in force for `epoch`:
/// `HKDF-Expand(K_mbox, "pamp/mailbox/1" || recipient-id || home-id ||
/// uint64(epoch), 32)`, with `epoch` as 8 bytes in network byte order.
/// The derivation is keyed by a session secret, so a home cannot
/// compute or test a token from account identifiers.
/// (relay draft, "Mailbox token")
///
/// `K_mbox` is 32 bytes, so this is the single-block case of
/// HKDF-Expand (RFC 5869): `T(1) = HMAC-SHA-512(K_mbox, info || 0x01)`,
/// cut to 32.
pub fn mailbox_token(
    k_mbox: &[u8; 32],
    recipient: &RecipientId,
    home_id: &[u8; 32],
    epoch: u64,
) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha512;
    let mut m = Hmac::<Sha512>::new_from_slice(k_mbox).expect("hmac accepts any key");
    m.update(b"pamp/mailbox/1");
    m.update(recipient.as_bytes());
    m.update(home_id);
    m.update(&epoch.to_be_bytes());
    m.update(&[1u8]);
    let out = m.finalize().into_bytes();
    let mut t = [0u8; 32];
    t.copy_from_slice(&out[..32]);
    t
}

/// The deposit acknowledgement: `{1: seq, 2: sig, 3: time-bucket}`.
/// `sig` is the home's composite signature over [`ack_input`]. It
/// returns the time bucket so the sender can rebuild the signed
/// input. A client that has not pinned a key for the home accepts an
/// empty `sig`; once it has pinned one, an empty `sig` is a pin break.
/// (relay draft, "deposit"; envelope.cddl `deposit-ack`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositAck {
    pub seq: u64,
    pub sig: Vec<u8>,
    pub time_bucket: u64,
}

impl DepositAck {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.seq)),
            (Value::Uint(2), Value::Bytes(self.sig.clone())),
            (Value::Uint(3), Value::Uint(self.time_bucket)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(DepositAck {
            seq: as_uint(get(m, 1)?)?,
            sig: as_bytes(get(m, 2)?)?.to_vec(),
            time_bucket: as_uint(get(m, 3)?)?,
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
fn as_text(v: &Value) -> Result<&str> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(Error::new("expected text")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_request_roundtrip() {
        let d = DepositRequest {
            mailbox_token: [0x11; 32],
            capability: Some([0x22; 32]),
            envelope: Envelope {
                mailbox_token: [0x33; 32],
                size_class: 2,
                time_class: 1,
                body: vec![0xaa],
            },
        };
        let b = d.encode().unwrap();
        assert_eq!(d, DepositRequest::decode(&b).unwrap());
        std::fs::write("/tmp/deposit_request_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn fetch_request_roundtrip() {
        let f = FetchRequest {
            mailbox_token: [0x44; 32],
            capability: Some([0x45; 32]),
            from_counter: 5,
        };
        let b = f.encode().unwrap();
        assert_eq!(f, FetchRequest::decode(&b).unwrap());
        std::fs::write("/tmp/fetch_request_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn ack_roundtrip() {
        let a = Ack {
            mailbox_token: [0x55; 32],
            capability: Some([0x66; 32]),
            seq: 9,
        };
        let b = a.encode().unwrap();
        assert_eq!(a, Ack::decode(&b).unwrap());
        std::fs::write("/tmp/ack_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn header_only_capability_roundtrips() {
        // The HTTPS binding omits the capability from the body.
        let d = DepositRequest {
            mailbox_token: [0x11; 32],
            capability: None,
            envelope: Envelope {
                mailbox_token: [0x33; 32],
                size_class: 2,
                time_class: 1,
                body: vec![0xaa],
            },
        };
        let b = d.encode().unwrap();
        assert_eq!(d, DepositRequest::decode(&b).unwrap());
        let f = FetchRequest {
            mailbox_token: [0x44; 32],
            capability: None,
            from_counter: 5,
        };
        let b = f.encode().unwrap();
        assert_eq!(f, FetchRequest::decode(&b).unwrap());
        let a = Ack {
            mailbox_token: [0x55; 32],
            capability: None,
            seq: 9,
        };
        let b = a.encode().unwrap();
        assert_eq!(a, Ack::decode(&b).unwrap());
    }

    #[test]
    fn failure_report_roundtrip() {
        let fr = FailureReport {
            mailbox_token: [0x88; 32],
            counter: 99,
            reason: 1,
            sig: vec![0xaa; 64],
        };
        let b = fr.encode().unwrap();
        assert_eq!(fr, FailureReport::decode(&b).unwrap());
        std::fs::write("/tmp/failure_report_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn mailbox_token_separates_inputs() {
        let k = [7u8; 32];
        let acct = RecipientId::Account([1u8; 48]);
        let dev = RecipientId::Device([2u8; 16]);
        let h1 = [3u8; 32];
        let t1 = mailbox_token(&k, &acct, &h1, 0);
        assert_eq!(t1, mailbox_token(&k, &acct, &h1, 0));
        assert_ne!(t1, mailbox_token(&k, &dev, &h1, 0));
        assert_ne!(t1, mailbox_token(&k, &acct, &ZERO_HOME_ID, 0));
        assert_ne!(t1, mailbox_token(&k, &acct, &h1, 1));
        assert_ne!(t1, mailbox_token(&[8u8; 32], &acct, &h1, 0));
    }

    #[test]
    fn mailbox_key_epoch0_binds_root() {
        let a = mailbox_key_epoch0(&[1u8; 64]);
        assert_eq!(a, mailbox_key_epoch0(&[1u8; 64]));
        assert_ne!(a, mailbox_key_epoch0(&[2u8; 64]));
    }

    #[test]
    fn deposit_ack_roundtrip() {
        let d = DepositAck {
            seq: 5,
            sig: vec![0xab; 114],
            time_bucket: 12345,
        };
        let b = d.encode().unwrap();
        assert_eq!(d, DepositAck::decode(&b).unwrap());
        // A client that has not pinned a key accepts an empty sig.
        let empty = DepositAck {
            seq: 1,
            sig: Vec::new(),
            time_bucket: 2,
        };
        let b = empty.encode().unwrap();
        assert_eq!(empty, DepositAck::decode(&b).unwrap());
    }

    #[test]
    fn bearer_capabilities_roundtrip() {
        let bc = BearerCapabilities {
            max_frame: 182,
            resume: true,
            push: false,
            rekey_cadence: 8,
            shaping_budget: 1,
        };
        let v = bc.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = BearerCapabilities::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(bc, d);
        std::fs::write("/tmp/bearer_capabilities_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn relay_error_roundtrip() {
        let re = RelayError {
            code: 2,
            title: "unavailable".into(),
            detail: "mailbox full".into(),
        };
        let v = re.to_value();
        let b = crate::cbor::encode(&v).unwrap();
        let d = RelayError::from_value(&crate::cbor::decode(&b).unwrap()).unwrap();
        assert_eq!(re, d);
        std::fs::write("/tmp/relay_error_hex.txt", hex_full(&b)).unwrap();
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

/// The signed deposit acknowledgement input, per the relay draft's
/// "deposit" section:
/// `{1: "pamp/ack/1", 2: seq, 3: envelope-hash, 4: home-id,
///   5: time-bucket, 6: mailbox-commit}`,
/// deterministically encoded, where `mailbox-commit` is
/// `SHA-512("pamp/ack/mailbox/1" || mailbox-token)` cut to 32. This is
/// the single normative implementation: the relay signs these bytes and
/// the client verifies them.
pub fn ack_input(
    home_id: &[u8; 32],
    seq: u64,
    envelope: &[u8],
    bucket: u64,
    mailbox_token: &[u8; 32],
) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha512};
    let hash = Sha512::digest(envelope);
    let mut mh = Sha512::new();
    mh.update(b"pamp/ack/mailbox/1");
    mh.update(mailbox_token);
    let commit: [u8; 64] = mh.finalize().into();
    let input = Value::Map(vec![
        (Value::Uint(1), Value::Text("pamp/ack/1".into())),
        (Value::Uint(2), Value::Uint(seq)),
        (Value::Uint(3), Value::Bytes(hash[..32].to_vec())),
        (Value::Uint(4), Value::Bytes(home_id.to_vec())),
        (Value::Uint(5), Value::Uint(bucket)),
        (Value::Uint(6), Value::Bytes(commit[..32].to_vec())),
    ]);
    encode(&input)
}

#[cfg(test)]
mod ack_and_types_tests {
    use super::*;
    use crate::{AbuseReport, SenderEpochKey};
    use crate::{franking_key, franking_tag};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn ack_input_is_pinned() {
        let home_id = [3u8; 32];
        let env = vec![5u8; 40];
        let out = ack_input(&home_id, 9, &env, 12345, &[0x0c; 32]).unwrap();
        // Structure pin: map(6), key 1, text "pamp/ack/1" first; the
        // mailbox commitment last.
        assert_eq!(&hex(&out)[..14], "a6016a70616d70", "map(6), key 1, text");
        let v = decode(&out).unwrap();
        let m = as_map(&v).unwrap();
        assert_eq!(as_text(get(m, 1).unwrap()).unwrap(), "pamp/ack/1");
        assert_eq!(as_uint(get(m, 2).unwrap()).unwrap(), 9);
        assert_eq!(as_uint(get(m, 5).unwrap()).unwrap(), 12345);
        assert_eq!(as_bytes(get(m, 6).unwrap()).unwrap().len(), 32);
    }

    #[test]
    fn franking_is_deterministic() {
        let k_mac = [7u8; 32];
        let env = vec![1u8, 2, 3];
        let k1 = franking_key(&k_mac);
        let k2 = franking_key(&k_mac);
        assert_eq!(k1, k2);
        let t1 = franking_tag(&k1, &env);
        let t2 = franking_tag(&k1, &env);
        assert_eq!(t1, t2);
        assert_ne!(t1, franking_tag(&k1, &[9u8, 2, 3]), "binds the envelope");
    }

    #[test]
    fn sender_epoch_key_roundtrip() {
        let k = SenderEpochKey {
            key: [9u8; 32],
            epoch: 4,
        };
        let back = SenderEpochKey::decode(&k.encode().unwrap()).unwrap();
        assert_eq!(k, back);
    }

    #[test]
    fn abuse_report_roundtrip() {
        let r = AbuseReport {
            envelope: vec![7u8; 33],
            tag: [2u8; 32],
        };
        let back = AbuseReport::decode(&r.encode().unwrap()).unwrap();
        assert_eq!(r, back);
    }
}
