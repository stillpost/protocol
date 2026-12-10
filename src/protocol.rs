//! Inner (CMS-protected) payload schemas, mirroring the Go `protocol`
//! package registry. Inner payloads are tolerant-decoded within a known
//! type (unknown labels ignored, specification §30.3).

use crate::cbor::{self, Value};
use crate::{Result, bail};

pub const PEER_CONTENT_TEXT: u64 = 1;
/// Attachment letter (§14): manifest in label 4, optional caption in label 3.
pub const PEER_CONTENT_ATTACHMENT: u64 = 2;
/// Device mirror (§15.9): one device of an account shares its conversation
/// state with the account's other devices. The body is opaque to the relay;
/// the conversation ID is all zeroes, which no real conversation can have.
pub const PEER_CONTENT_DEVICE_MIRROR: u64 = 5;
/// Typing notice: ephemeral, never stored, short-lived (minutes at most).
/// The body is the empty CBOR map. Older clients ignore it (§30.3).
pub const PEER_CONTENT_TYPING: u64 = 6;
/// Read receipt: the body is `{0: message id}`, the highest letter the
/// sender has read. Advisory; receivers ignore unknown ids. Optional and
/// always sent (the specification leaves receipts off by default; the
/// client's choice is UI policy, not wire state).
pub const PEER_CONTENT_READ: u64 = 7;
/// Edit: the body is `{0: message id, 1: text}`. Only the letter's own
/// author may edit it; receivers verify the editor before applying.
/// Older clients render it as an unsupported letter (§30.3).
pub const PEER_CONTENT_EDIT: u64 = 8;
/// Retract: the body is `{0: message id}`. Only the letter's own author
/// may withdraw it; receivers verify before applying. Withdrawal hides
/// the content everywhere it was delivered, subject to delivery.
pub const PEER_CONTENT_RETRACT: u64 = 9;
/// Reaction: the body is `{0: message id, 1: emoji, 2: op}` with op 1 add
/// and 2 remove. Anyone may react to a letter they hold; a removal is
/// honoured only from the account that added the same reaction.
pub const PEER_CONTENT_REACTION: u64 = 10;
/// Pack share: the body is `{0: pack name, 1: items}`, item
/// `{0: name, 1: role (0 sticker, 1 emoji), 2: manifest (JSON text)}`.
/// Anyone may share a pack; receivers import it into their own collection.
pub const PEER_CONTENT_PACK: u64 = 11;

fn get(m: &Value, label: u64) -> Result<&Value> {
    match m.map_get_uint(label) {
        Some(v) => Ok(v),
        None => bail!("protocol: missing label {label}"),
    }
}
fn get_bytes(m: &Value, label: u64) -> Result<Vec<u8>> {
    Ok(cbor::as_bytes(get(m, label)?)?.to_vec())
}
fn get_uint(m: &Value, label: u64) -> Result<u64> {
    cbor::as_uint(get(m, label)?)
}
fn get_text(m: &Value, label: u64) -> Result<String> {
    Ok(cbor::as_text(get(m, label)?)?.to_string())
}
fn decode_map(payload: &[u8]) -> Result<Value> {
    let v = cbor::decode(payload)?;
    cbor::as_map(&v)?;
    Ok(v)
}

// ---------------------------------------------------------------------------
// Control wrapper {0: op|status, 1: body}
// ---------------------------------------------------------------------------

pub fn encode_control(code: u64, body: Value) -> Result<Vec<u8>> {
    cbor::encode(&Value::Map(vec![
        (Value::Uint(0), Value::Uint(code)),
        (Value::Uint(1), body),
    ]))
}

pub fn parse_control(payload: &[u8]) -> Result<(u64, Value)> {
    let m = decode_map(payload)?;
    let code = get_uint(&m, 0)?;
    let body = get(&m, 1)?.clone();
    cbor::as_map(&body)?;
    Ok((code, body))
}

// ---------------------------------------------------------------------------
// Peer message (§12.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerMessage {
    pub conversation_id: Vec<u8>,
    pub content_type: u64,
    pub created_at: u64,
    pub text: Option<String>,
    pub attachment_manifest: Option<Vec<u8>>,
    pub reply_to: Option<Vec<u8>>,
    /// Extension payload (label 6): deterministic CBOR defined by the
    /// content type's registered extension (§32.1).
    pub body: Option<Vec<u8>>,
    /// Inner identity binding (§12.1), additive labels 7..11. Older
    /// senders omit them; a recipient checks them when present.
    pub sender_account_id: Option<Vec<u8>>,
    pub sender_device_id: Option<Vec<u8>>,
    pub recipient_account_id: Option<Vec<u8>>,
    pub recipient_device_id: Option<Vec<u8>>,
    pub message_id: Option<Vec<u8>>,
    /// SPT/1.1 §7.3 (additive label 12): 1 = sealed to the recipient's
    /// flagged last-resort prekey. Receivers show the reduced-secrecy
    /// notice; senders that predate the section omit it.
    pub last_resort: Option<u64>,
    /// SPT/1.1 §10.2 (additive label 13): zero-octet padding sized so
    /// the encoded content lands on a ladder bucket. Receivers ignore
    /// it; senders that predate the section omit it.
    pub pad: Option<Vec<u8>>,
}

pub fn encode_peer_message(p: &PeerMessage) -> Result<Vec<u8>> {
    if p.conversation_id.len() != 48 {
        bail!("protocol: conversation id must be 48 octets");
    }
    let mut pairs = vec![
        (Value::Uint(0), Value::Bytes(p.conversation_id.clone())),
        (Value::Uint(1), Value::Uint(p.content_type)),
        (Value::Uint(2), Value::Uint(p.created_at)),
    ];
    if let Some(t) = &p.text {
        if !t.is_empty() {
            pairs.push((Value::Uint(3), Value::Text(t.clone())));
        }
    }
    if let Some(a) = &p.attachment_manifest {
        pairs.push((Value::Uint(4), Value::Bytes(a.clone())));
    }
    if let Some(r) = &p.reply_to {
        pairs.push((Value::Uint(5), Value::Bytes(r.clone())));
    }
    if let Some(b) = &p.body {
        pairs.push((Value::Uint(6), Value::Bytes(b.clone())));
    }
    // Identity labels ride last so encoders that predate them produce
    // byte-identical output.
    for (label, v) in [
        (7u64, &p.sender_account_id),
        (8, &p.sender_device_id),
        (9, &p.recipient_account_id),
        (10, &p.recipient_device_id),
        (11, &p.message_id),
    ] {
        if let Some(b) = v {
            pairs.push((Value::Uint(label), Value::Bytes(b.clone())));
        }
    }
    // SPT/1.1 §7.3: the last-resort disclosure is a uint flag, not bytes.
    if p.last_resort.unwrap_or(0) == 1 {
        pairs.push((Value::Uint(12), Value::Uint(1)));
    }
    // SPT/1.1 §10.2: the padding rides last as a byte string of zeros.
    if let Some(pad) = &p.pad {
        pairs.push((Value::Uint(13), Value::Bytes(pad.clone())));
    }
    cbor::encode(&Value::Map(pairs))
}

pub fn parse_peer_message(payload: &[u8]) -> Result<PeerMessage> {
    let m = decode_map(payload)?;
    Ok(PeerMessage {
        conversation_id: get_bytes(&m, 0)?,
        content_type: get_uint(&m, 1)?,
        created_at: get_uint(&m, 2)?,
        text: m
            .map_get_uint(3)
            .map(|v| cbor::as_text(v).map(str::to_string))
            .transpose()?,
        attachment_manifest: m
            .map_get_uint(4)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        reply_to: m
            .map_get_uint(5)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        body: m
            .map_get_uint(6)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        sender_account_id: m
            .map_get_uint(7)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        sender_device_id: m
            .map_get_uint(8)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        recipient_account_id: m
            .map_get_uint(9)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        recipient_device_id: m
            .map_get_uint(10)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        message_id: m
            .map_get_uint(11)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
        last_resort: m.map_get_uint(12).map(cbor::as_uint).transpose()?.or(None),
        // §10.2: label 13 is padding; receivers ignore it. Parsed here
        // only so a decoded map round-trips losslessly where needed.
        pad: m
            .map_get_uint(13)
            .map(|v| cbor::as_bytes(v).map(<[u8]>::to_vec))
            .transpose()?,
    })
}

/// Binds the decrypted payload to the verified outer envelope: when the
/// sender wrote identity labels, they must agree with the signature chain
/// and the routing fields (§12.1, §12.3). Absent labels are tolerated so
/// letters from senders that predate the labels still open.
pub fn check_peer_binding(
    pm: &PeerMessage,
    sender_account: &[u8],
    sender_device: &[u8],
    recipient_account: &[u8],
    recipient_device: &[u8],
    message_id: &[u8],
) -> Result<()> {
    if let Some(a) = &pm.sender_account_id {
        if a != sender_account {
            bail!("protocol: inner sender account does not match the outer signature");
        }
    }
    if let Some(d) = &pm.sender_device_id {
        if d != sender_device {
            bail!("protocol: inner sender device does not match the outer signature");
        }
    }
    if let Some(a) = &pm.recipient_account_id {
        if a != recipient_account {
            bail!("protocol: inner recipient account does not match the routing");
        }
    }
    if let Some(d) = &pm.recipient_device_id {
        if d != recipient_device {
            bail!("protocol: inner recipient device does not match the routing");
        }
    }
    if let Some(m) = &pm.message_id {
        if m != message_id {
            bail!("protocol: inner message id does not match the envelope");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Device manifest (§5.7)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub account_id: Vec<u8>,
    pub device_id: Vec<u8>,
    pub signing_fingerprint: Vec<u8>,
    pub encryption_fingerprint: Vec<u8>,
    pub created_at: u64,
    pub epoch: u64,
    pub status: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub label: Option<String>,
}

pub fn encode_manifest(mf: &Manifest) -> Result<Vec<u8>> {
    let mut pairs = vec![
        (Value::Uint(0), Value::Uint(1)),
        (Value::Uint(1), Value::Bytes(mf.account_id.clone())),
        (Value::Uint(2), Value::Bytes(mf.device_id.clone())),
        (Value::Uint(3), Value::Bytes(mf.signing_fingerprint.clone())),
        (
            Value::Uint(4),
            Value::Bytes(mf.encryption_fingerprint.clone()),
        ),
        (Value::Uint(5), Value::Uint(mf.created_at)),
        (Value::Uint(6), Value::Uint(mf.epoch)),
        (Value::Uint(7), Value::Uint(mf.status)),
        (Value::Uint(8), Value::Uint(mf.valid_from)),
        (Value::Uint(9), Value::Uint(mf.valid_until)),
    ];
    if let Some(l) = &mf.label {
        pairs.push((Value::Uint(10), Value::Text(l.clone())));
    }
    cbor::encode(&Value::Map(pairs))
}

pub fn parse_manifest(payload: &[u8]) -> Result<Manifest> {
    let m = decode_map(payload)?;
    if get_uint(&m, 0)? != 1 {
        bail!("protocol: unsupported manifest version");
    }
    let mf = Manifest {
        account_id: get_bytes(&m, 1)?,
        device_id: get_bytes(&m, 2)?,
        signing_fingerprint: get_bytes(&m, 3)?,
        encryption_fingerprint: get_bytes(&m, 4)?,
        created_at: get_uint(&m, 5)?,
        epoch: get_uint(&m, 6)?,
        status: get_uint(&m, 7)?,
        valid_from: get_uint(&m, 8)?,
        valid_until: get_uint(&m, 9)?,
        label: m
            .map_get_uint(10)
            .map(|v| cbor::as_text(v).map(str::to_string))
            .transpose()?,
    };
    if mf.account_id.len() != 48 || mf.status > 2 {
        bail!("protocol: malformed manifest");
    }
    Ok(mf)
}

// ---------------------------------------------------------------------------
// Prekey record (§13.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrekeyRecord {
    pub account_id: Vec<u8>,
    pub device_id: Vec<u8>,
    pub prekey_id: Vec<u8>,
    pub spki: Vec<u8>,
    pub created_at: u64,
    pub expires_at: u64,
    /// SPT/1.1 §7.1 (additive label 6): 1 = the flagged reusable
    /// last-resort prekey; 0/absent = an ordinary one-time prekey.
    pub last_resort: u64,
}

pub fn encode_prekey_record(p: &PrekeyRecord) -> Result<Vec<u8>> {
    if p.prekey_id.len() != 16 {
        bail!("protocol: prekey id must be 16 octets");
    }
    let mut pairs = vec![
        (Value::Uint(0), Value::Bytes(p.account_id.clone())),
        (Value::Uint(1), Value::Bytes(p.device_id.clone())),
        (Value::Uint(2), Value::Bytes(p.prekey_id.clone())),
        (Value::Uint(3), Value::Bytes(p.spki.clone())),
        (Value::Uint(4), Value::Uint(p.created_at)),
        (Value::Uint(5), Value::Uint(p.expires_at)),
    ];
    // Label 6 is absent on ordinary prekeys, so 1.0 bytes are unchanged.
    if p.last_resort == 1 {
        pairs.push((Value::Uint(6), Value::Uint(1)));
    }
    cbor::encode(&Value::Map(pairs))
}

/// Decodes a prekey-record payload; tolerant of the label-6 absence
/// (SPT/1.1 §7.1) and of unknown trailing labels (§30.3).
pub fn parse_prekey_record(payload: &[u8]) -> Result<PrekeyRecord> {
    let v = cbor::decode(payload)?;
    let pairs = cbor::as_map(&v)?;
    let get = |label: u64| -> Option<&Value> {
        pairs.iter().find_map(|(k, v)| match k {
            Value::Uint(l) if *l == label => Some(v),
            _ => None,
        })
    };
    let bytes = |label: u64| -> Result<Vec<u8>> {
        let v = match get(label) {
            Some(v) => v,
            None => bail!("protocol: prekey record missing label {label}"),
        };
        cbor::as_bytes(v).map(|b| b.to_vec())
    };
    let uint = |label: u64| -> Result<u64> {
        let v = match get(label) {
            Some(v) => v,
            None => bail!("protocol: prekey record missing label {label}"),
        };
        cbor::as_uint(v)
    };
    Ok(PrekeyRecord {
        account_id: bytes(0)?,
        device_id: bytes(1)?,
        prekey_id: bytes(2)?,
        spki: bytes(3)?,
        created_at: uint(4)?,
        expires_at: uint(5)?,
        last_resort: match get(6) {
            Some(v) => cbor::as_uint(v)?,
            None => 0,
        },
    })
}

// ---------------------------------------------------------------------------
// Relay descriptor (§7.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Major protocol version (label 0). Minor versions never live here:
    /// they negotiate through capabilities (label 12).
    pub version: u64,
    pub server_id: Vec<u8>,
    pub root_spki: Vec<u8>,
    pub service_signing_spki: Vec<u8>,
    pub service_encryption_spki: Vec<u8>,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub base_url: String,
    pub extensions: Vec<u64>,
    /// Profile policy (§31.5): (any key, keys, max bytes). None = defaults.
    pub profile: Option<(bool, Vec<String>, u64)>,
    /// Web-push VAPID public key (§20, base64url). Empty when the relay
    /// does not send wake-up pings.
    pub vapid_public_key: String,
    /// Optional relay services (label 12), uint64 codes; 1..63 fixed by the
    /// specification series, 64 upward extension-assigned. Empty = none.
    /// Code 1 is reserved for the account sync service.
    pub capabilities: Vec<u64>,
}

/// Serialises the descriptor payload (before COSE signing), mirroring the
/// relay's `EncodeDescriptor`: labels 0-9 always, 10-12 only when set.
pub fn encode_descriptor(d: &Descriptor) -> Result<Vec<u8>> {
    let mut pairs = vec![
        (Value::Uint(0), Value::Uint(d.version)),
        (Value::Uint(1), Value::Bytes(d.server_id.clone())),
        (Value::Uint(2), Value::Bytes(d.root_spki.clone())),
        (Value::Uint(3), Value::Bytes(d.service_signing_spki.clone())),
        (
            Value::Uint(4),
            Value::Bytes(d.service_encryption_spki.clone()),
        ),
        (Value::Uint(5), Value::Uint(d.sequence)),
        (Value::Uint(6), Value::Uint(d.issued_at)),
        (Value::Uint(7), Value::Uint(d.expires_at)),
        (Value::Uint(8), Value::Text(d.base_url.clone())),
        (
            Value::Uint(9),
            Value::Array(d.extensions.iter().map(|e| Value::Uint(*e)).collect()),
        ),
    ];
    if !d.vapid_public_key.is_empty() {
        pairs.push((Value::Uint(11), Value::Text(d.vapid_public_key.clone())));
    }
    if !d.capabilities.is_empty() {
        pairs.push((
            Value::Uint(12),
            Value::Array(d.capabilities.iter().map(|c| Value::Uint(*c)).collect()),
        ));
    }
    cbor::encode(&Value::Map(pairs))
}

pub fn parse_descriptor(payload: &[u8]) -> Result<Descriptor> {
    let m = decode_map(payload)?;
    let version = get_uint(&m, 0)?;
    if version != 1 {
        bail!("protocol: unsupported descriptor version");
    }
    let mut extensions = Vec::new();
    if let Some(v) = m.map_get_uint(9) {
        for e in cbor::as_array(v)? {
            extensions.push(cbor::as_uint(e)?);
        }
    }
    let profile = match m.map_get_uint(10) {
        None => None,
        Some(p) => {
            let keys = p
                .map_get_uint(0)
                .ok_or_else(|| crate::Error::new("protocol: profile policy missing keys"))?;
            let (any, list) = match keys {
                Value::Text(t) if t == "*" => (true, vec![]),
                Value::Array(a) => (
                    false,
                    a.iter()
                        .map(|k| cbor::as_text(k).map(String::from))
                        .collect::<Result<Vec<_>>>()?,
                ),
                _ => bail!("protocol: profile policy keys must be an array or \"*\""),
            };
            let max = get_uint(p, 1)?;
            if max < 4096 {
                bail!("protocol: profile size limit below the required floor");
            }
            Some((any, list, max))
        }
    };
    let mut capabilities = Vec::new();
    if let Some(v) = m.map_get_uint(12) {
        for c in cbor::as_array(v)? {
            capabilities.push(cbor::as_uint(c)?);
        }
    }
    Ok(Descriptor {
        version,
        profile,
        // Web-push wake-ups (§20): absent on relays that do not ping.
        vapid_public_key: m
            .map_get_uint(11)
            .map(|v| cbor::as_text(v).map(String::from).unwrap_or_default())
            .unwrap_or_default(),
        server_id: get_bytes(&m, 1)?,
        root_spki: get_bytes(&m, 2)?,
        service_signing_spki: get_bytes(&m, 3)?,
        service_encryption_spki: get_bytes(&m, 4)?,
        sequence: get_uint(&m, 5)?,
        issued_at: get_uint(&m, 6)?,
        expires_at: get_uint(&m, 7)?,
        base_url: get_text(&m, 8)?,
        extensions,
        capabilities,
    })
}

#[cfg(test)]
mod binding_tests {
    use super::*;

    #[test]
    fn inner_identity_labels_round_trip_and_bind() {
        let pm = PeerMessage {
            conversation_id: vec![1u8; 48],
            content_type: PEER_CONTENT_TEXT,
            created_at: 42,
            text: Some("hi".into()),
            sender_account_id: Some(vec![2u8; 48]),
            sender_device_id: Some(vec![3u8; 16]),
            recipient_account_id: Some(vec![4u8; 48]),
            recipient_device_id: Some(vec![5u8; 16]),
            message_id: Some(vec![6u8; 16]),
            ..Default::default()
        };
        let bytes = encode_peer_message(&pm).unwrap();
        let back = parse_peer_message(&bytes).unwrap();
        assert_eq!(back.sender_account_id, Some(vec![2u8; 48]));
        assert_eq!(back.message_id, Some(vec![6u8; 16]));
        check_peer_binding(
            &back, &[2u8; 48], &[3u8; 16], &[4u8; 48], &[5u8; 16], &[6u8; 16],
        )
        .unwrap();
        // Any mismatch is a rejection; absence is tolerated for old senders.
        assert!(
            check_peer_binding(
                &back, &[9u8; 48], &[3u8; 16], &[4u8; 48], &[5u8; 16], &[6u8; 16]
            )
            .is_err()
        );
        assert!(
            check_peer_binding(
                &back, &[2u8; 48], &[3u8; 16], &[4u8; 48], &[5u8; 16], &[9u8; 16]
            )
            .is_err()
        );
        check_peer_binding(
            &PeerMessage::default(),
            &[2u8; 48],
            &[3u8; 16],
            &[4u8; 48],
            &[5u8; 16],
            &[6u8; 16],
        )
        .unwrap();
    }
}
