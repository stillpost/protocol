//! Message content (cddl/content.cddl; content draft). Every decoder is
//! strict: closed maps, exact sizes, CDDL choices checked.
//!
//! A [`Content`] item carries a type from [`content_type`] and a payload,
//! which is the deterministic CBOR of that type's map: [`TextPayload`],
//! [`Attachment`], [`Reaction`], and so on. `channel-post` (type 16) is in
//! the rooms module; `epoch-announcement` (type 20) in the session module.

use crate::cbor::{MapReader, Value, decode, encode};
use crate::session::Rekey;
use crate::{Error, Result};

/// content.cddl `content-type`.
pub mod content_type {
    pub const TEXT: u64 = 1;
    pub const ATTACHMENT: u64 = 2;
    pub const REACTION: u64 = 3;
    pub const REPLY: u64 = 4;
    pub const EDIT: u64 = 5;
    pub const WITHDRAW: u64 = 6;
    pub const POLL: u64 = 7;
    pub const VOTE: u64 = 8;
    pub const STICKER: u64 = 9;
    pub const VIEW_ONCE: u64 = 10;
    pub const RECEIPT: u64 = 12;
    pub const TYPING: u64 = 13;
    pub const READ_STATE: u64 = 14;
    pub const CALL_CONTROL: u64 = 15;
    pub const CHANNEL_POST: u64 = 16;
    pub const KT_HEAD: u64 = 17;
    pub const SENDER_EPOCH_KEY: u64 = 18;
    pub const ABUSE_REPORT: u64 = 19;
    /// session.cddl `epoch-announcement`.
    pub const EPOCH_ANNOUNCEMENT: u64 = 20;
    /// A room welcome, sealed over a 1:1 session to an initial member.
    /// Not in the -00 registry, which defines no room welcome: pinned
    /// here for -01 (rooms draft; the welcome's form is the reference
    /// client's `room` module).
    pub const ROOM_WELCOME: u64 = 21;
    /// A sent transcript: a copy of a message this account sent from
    /// one of its devices, sealed to its other devices over their own
    /// sessions so every device shows the conversation. Not in -00
    /// (which has per-account sessions and no multi-device sending):
    /// pinned for -01, `{1: peer account id, 2: content type, 3: payload,
    /// 4: parent id}`.
    pub const SENT_TRANSCRIPT: u64 = 22;
    /// The devices draft's `sync-key-rotation` record, which -00 names but
    /// does not encode: `{1: new sync secret, 2: rotation counter, 3: the
    /// rotating device's signature over "pamp/sync-rotate/1" || counter ||
    /// SHA-512/32 of the secret}`, sent over own-device sessions. Pinned
    /// for -01.
    pub const SYNC_KEY_ROTATION: u64 = 23;
    /// A device revocation (identity.cddl `revocation`) delivered to the
    /// account's devices, the revoked one included: for a compromised
    /// device it carries the signed remote-wipe request (core draft,
    /// "Revocation"). Pinned for -01.
    pub const DEVICE_REVOCATION: u64 = 24;
    /// This account's BLE secret for a contact (BLE draft, "Discovery":
    /// the secret is given to each contact when the contact is added,
    /// and drawn anew when a contact is removed): `{1: secret}`, sealed
    /// over the 1:1 session. -00 fixes no item for it; pinned for -01.
    pub const BEARER_SECRET: u64 = 25;
    pub const ALL: &[u64] = &[
        TEXT,
        ATTACHMENT,
        REACTION,
        REPLY,
        EDIT,
        WITHDRAW,
        POLL,
        VOTE,
        STICKER,
        VIEW_ONCE,
        RECEIPT,
        TYPING,
        READ_STATE,
        CALL_CONTROL,
        CHANNEL_POST,
        KT_HEAD,
        SENDER_EPOCH_KEY,
        ABUSE_REPORT,
        EPOCH_ANNOUNCEMENT,
        ROOM_WELCOME,
        SENT_TRANSCRIPT,
        SYNC_KEY_ROTATION,
        DEVICE_REVOCATION,
        BEARER_SECRET,
    ];
}

/// The parent-author values of `content` field 6.
pub mod parent_author {
    pub const PEER: u64 = 0;
    pub const SENDER: u64 = 1;
    pub const ALL: &[u64] = &[PEER, SENDER];
}

/// content.cddl `content`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    /// 1: [`content_type`].
    pub content_type: u64,
    /// 2: the payload, CBOR per type.
    pub payload: Vec<u8>,
    /// 3: TTL in seconds, 0 = no expiry.
    pub ttl_seconds: u64,
    /// 4: thread id, 0 = none.
    pub thread_id: u64,
    /// 5: parent message counter, 0 = none.
    pub parent_id: u64,
    /// 6: parent author, [`parent_author`].
    pub parent_author: Option<u64>,
}

impl Content {
    /// A content item of `content_type` with the deterministic CBOR of
    /// `payload` and no TTL, thread or parent.
    pub fn new(content_type: u64, payload: &Value) -> Result<Self> {
        Ok(Content {
            content_type,
            payload: encode(payload)?,
            ttl_seconds: 0,
            thread_id: 0,
            parent_id: 0,
            parent_author: None,
        })
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Uint(self.content_type)),
            (Value::Uint(2), Value::Bytes(self.payload.clone())),
            (Value::Uint(3), Value::Uint(self.ttl_seconds)),
            (Value::Uint(4), Value::Uint(self.thread_id)),
            (Value::Uint(5), Value::Uint(self.parent_id)),
        ];
        if let Some(a) = self.parent_author {
            m.push((Value::Uint(6), Value::Uint(a)));
        }
        Value::Map(m)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "content")?;
        let out = Content {
            content_type: r.choice(1, content_type::ALL)?,
            payload: r.bytes(2)?.to_vec(),
            ttl_seconds: r.uint(3)?,
            thread_id: r.uint(4)?,
            parent_id: r.uint(5)?,
            parent_author: r
                .opt_uint(6)?
                .map(|a| crate::cbor::choice(a, parent_author::ALL, "content parent author"))
                .transpose()?,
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

    /// The payload, decoded as CBOR.
    pub fn payload_value(&self) -> Result<Value> {
        decode(&self.payload)
    }
}

/// Generates a one-field content payload map.
macro_rules! one_field {
    ($(#[$m:meta])* $name:ident, $cddl:literal, $field:ident: $ty:ty, $put:expr, $get:ident) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            pub $field: $ty,
        }

        impl $name {
            pub fn to_value(&self) -> Value {
                let put: fn(&$ty) -> Value = $put;
                Value::Map(vec![(Value::Uint(1), put(&self.$field))])
            }

            pub fn from_value(v: &Value) -> Result<Self> {
                let mut r = MapReader::new(v, $cddl)?;
                let out = $name {
                    $field: r.$get(1)?.into(),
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
    };
}

one_field!(
    /// content.cddl `text-payload`: `{1: text}` (types 1 and 4).
    TextPayload, "text-payload", text: String, |t| Value::Text(t.clone()), text
);
one_field!(
    /// content.cddl `reaction`: `{1: emoji or short token}`.
    Reaction, "reaction", emoji: String, |t| Value::Text(t.clone()), text
);
one_field!(
    /// content.cddl `edit`: `{1: new text}`.
    Edit, "edit", text: String, |t| Value::Text(t.clone()), text
);
one_field!(
    /// content.cddl `vote`: `{1: option index}`.
    Vote, "vote", option: u64, |n| Value::Uint(*n), uint
);
one_field!(
    /// content.cddl `read-state`: `{1: highest read counter}`.
    ReadState, "read-state", counter: u64, |n| Value::Uint(*n), uint
);
one_field!(
    /// content.cddl `typing`: `{1: typing (true) or stopped (false)}`.
    Typing, "typing", typing: bool, |b| Value::Bool(*b), bool
);

/// The values of `receipt` field 1.
pub mod receipt_kind {
    pub const DELIVERED: u64 = 0;
    pub const READ: u64 = 1;
    pub const ALL: &[u64] = &[DELIVERED, READ];
}

/// content.cddl `receipt`: `{1: 0 delivered, 1 read}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub kind: u64,
}

impl Receipt {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![(Value::Uint(1), Value::Uint(self.kind))])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "receipt")?;
        let out = Receipt {
            kind: r.choice(1, receipt_kind::ALL)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// content.cddl `sticker`: `{1: pack id, 2: index}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sticker {
    pub pack: u64,
    pub index: u64,
}

impl Sticker {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.pack)),
            (Value::Uint(2), Value::Uint(self.index)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "sticker")?;
        let out = Sticker {
            pack: r.uint(1)?,
            index: r.uint(2)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// content.cddl `chunk-ref`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRef {
    pub hash: [u8; 32],
    pub size: u64,
    pub bearer_profile: u64,
}

impl ChunkRef {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.hash.to_vec())),
            (Value::Uint(2), Value::Uint(self.size)),
            (Value::Uint(3), Value::Uint(self.bearer_profile)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "chunk-ref")?;
        let out = ChunkRef {
            hash: r.fixed(1)?,
            size: r.uint(2)?,
            bearer_profile: r.uint(3)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// content.cddl `attachment`: chunks are `[1* chunk-ref]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub mime: String,
    pub size: u64,
    pub content_key: [u8; 32],
    pub chunks: Vec<ChunkRef>,
}

impl Attachment {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.mime.clone())),
            (Value::Uint(2), Value::Uint(self.size)),
            (Value::Uint(3), Value::Bytes(self.content_key.to_vec())),
            (
                Value::Uint(4),
                Value::Array(self.chunks.iter().map(|c| c.to_value()).collect()),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "attachment")?;
        let out = Attachment {
            mime: r.text(1)?.to_string(),
            size: r.uint(2)?,
            content_key: r.fixed(3)?,
            chunks: r
                .array(4)?
                .iter()
                .map(ChunkRef::from_value)
                .collect::<Result<Vec<_>>>()?,
        };
        r.finish()?;
        if out.chunks.is_empty() {
            return Err(Error::new("attachment: at least one chunk"));
        }
        Ok(out)
    }
}

/// content.cddl `poll`: options are `[2* tstr]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poll {
    pub question: String,
    pub options: Vec<String>,
    pub anonymous: bool,
    /// Unix seconds, 0 = never.
    pub closes_at: u64,
}

impl Poll {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.question.clone())),
            (
                Value::Uint(2),
                Value::Array(
                    self.options
                        .iter()
                        .map(|o| Value::Text(o.clone()))
                        .collect(),
                ),
            ),
            (Value::Uint(3), Value::Bool(self.anonymous)),
            (Value::Uint(4), Value::Uint(self.closes_at)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "poll")?;
        let out = Poll {
            question: r.text(1)?.to_string(),
            options: r
                .array(2)?
                .iter()
                .map(|o| crate::cbor::as_text(o).map(str::to_string))
                .collect::<Result<Vec<_>>>()?,
            anonymous: r.bool(3)?,
            closes_at: r.uint(4)?,
        };
        r.finish()?;
        if out.options.len() < 2 {
            return Err(Error::new("poll: at least two options"));
        }
        Ok(out)
    }
}

/// content.cddl `view-once`: a wrapped content type and payload, with a
/// view count (1 by default). The wrapped type must be a registered
/// content type; wrapping a view-once in a view-once is refused by this
/// crate (the CDDL does not exclude it, but it has no meaning).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewOnce {
    pub wrapped_type: u64,
    pub wrapped_payload: Vec<u8>,
    pub view_count: u64,
}

impl ViewOnce {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.wrapped_type)),
            (Value::Uint(2), Value::Bytes(self.wrapped_payload.clone())),
            (Value::Uint(3), Value::Uint(self.view_count)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "view-once")?;
        let out = ViewOnce {
            wrapped_type: r.choice(1, content_type::ALL)?,
            wrapped_payload: r.bytes(2)?.to_vec(),
            view_count: r.uint(3)?,
        };
        r.finish()?;
        if out.wrapped_type == content_type::VIEW_ONCE {
            return Err(Error::new("view-once: a view-once cannot wrap a view-once"));
        }
        Ok(out)
    }
}

/// The actions of `call-control` field 1.
pub mod call_action {
    pub const OFFER: u64 = 0;
    pub const ANSWER: u64 = 1;
    pub const ICE: u64 = 2;
    pub const HANGUP: u64 = 3;
    pub const ALL: &[u64] = &[OFFER, ANSWER, ICE, HANGUP];
}

/// The media schemes of `call-control` field 4.
pub mod media_scheme {
    pub const NATIVE: u64 = 0;
    pub const SFRAME: u64 = 1;
    pub const ALL: &[u64] = &[NATIVE, SFRAME];
}

/// content.cddl `call-control`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallControl {
    /// 1: [`call_action`].
    pub action: u64,
    /// 2: the session description (SDP subset).
    pub sdp: String,
    /// 3: ICE candidates.
    pub candidates: Vec<Vec<u8>>,
    /// 4: [`media_scheme`].
    pub media_scheme: Option<u64>,
    /// 5: offer only: the chain counter of the 1:1 call key.
    pub chain_counter: Option<u64>,
    /// 6: rebase: the rotation counter at which a room call switches to
    /// the new epoch's base.
    pub rebase: Option<u64>,
}

impl CallControl {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Uint(self.action)),
            (Value::Uint(2), Value::Text(self.sdp.clone())),
            (
                Value::Uint(3),
                Value::Array(
                    self.candidates
                        .iter()
                        .map(|c| Value::Bytes(c.clone()))
                        .collect(),
                ),
            ),
        ];
        for (k, v) in [
            (4, self.media_scheme),
            (5, self.chain_counter),
            (6, self.rebase),
        ] {
            if let Some(v) = v {
                m.push((Value::Uint(k), Value::Uint(v)));
            }
        }
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "call-control")?;
        let out = CallControl {
            action: r.choice(1, call_action::ALL)?,
            sdp: r.text(2)?.to_string(),
            candidates: r
                .array(3)?
                .iter()
                .map(|c| crate::cbor::as_bytes(c).map(<[u8]>::to_vec))
                .collect::<Result<Vec<_>>>()?,
            media_scheme: r
                .opt_uint(4)?
                .map(|s| crate::cbor::choice(s, media_scheme::ALL, "call-control scheme"))
                .transpose()?,
            chain_counter: r.opt_uint(5)?,
            rebase: r.opt_uint(6)?,
        };
        r.finish()?;
        if out.chain_counter.is_some() && out.action != call_action::OFFER {
            return Err(Error::new("call-control: field 5 is for an offer only"));
        }
        Ok(out)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// content.cddl `media-frame`: one native call media packet (calls
/// draft).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaFrame {
    /// 1: per-sender sequence.
    pub seq: u64,
    /// 2: the frame nonce (`aead-nonce`, 12 bytes).
    pub nonce: [u8; 12],
    /// 3: the AEAD ciphertext of one media packet.
    pub ciphertext: Vec<u8>,
    /// 4: the truncated HMAC-SHA-512 (`ratchet-mac`, 16 bytes).
    pub mac: [u8; 16],
    /// 5: fill to the media bucket.
    pub fill: Vec<u8>,
    /// 6: the key rotation counter n.
    pub rotation: u64,
}

impl MediaFrame {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.seq)),
            (Value::Uint(2), Value::Bytes(self.nonce.to_vec())),
            (Value::Uint(3), Value::Bytes(self.ciphertext.clone())),
            (Value::Uint(4), Value::Bytes(self.mac.to_vec())),
            (Value::Uint(5), Value::Bytes(self.fill.clone())),
            (Value::Uint(6), Value::Uint(self.rotation)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "media-frame")?;
        let out = MediaFrame {
            seq: r.uint(1)?,
            nonce: r.fixed(2)?,
            ciphertext: r.bytes(3)?.to_vec(),
            mac: r.fixed(4)?,
            fill: r.bytes(5)?.to_vec(),
            rotation: r.uint(6)?,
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

/// content.cddl `kt-head`: a transparency-log head gossiped in-band
/// (type 17): `{1: tree size, 2: root hash}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtHeadGossip {
    pub size: u64,
    pub root: [u8; 32],
}

impl KtHeadGossip {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.size)),
            (Value::Uint(2), Value::Bytes(self.root.to_vec())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "kt-head")?;
        let out = KtHeadGossip {
            size: r.uint(1)?,
            root: r.fixed(2)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `envelope-body`, the content draft's `sealed-body` (the
/// same map). Field 6 (`rekey`) is a pinned extension: the core draft
/// requires a rekey to ride an ordinary message, -00's CDDL has no field
/// for it, and -01 adds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBody {
    pub counter: u64,
    pub nonce: [u8; 12],
    pub mac: [u8; 16],
    pub content: Content,
    pub fill: Vec<u8>,
    pub rekey: Option<Rekey>,
}

impl SealedBody {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Uint(self.counter)),
            (Value::Uint(2), Value::Bytes(self.nonce.to_vec())),
            (Value::Uint(3), Value::Bytes(self.mac.to_vec())),
            (Value::Uint(4), self.content.to_value()),
            (Value::Uint(5), Value::Bytes(self.fill.clone())),
        ];
        if let Some(r) = &self.rekey {
            m.push((Value::Uint(6), r.to_value()));
        }
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "envelope-body")?;
        let out = SealedBody {
            counter: r.uint(1)?,
            nonce: r.fixed(2)?,
            mac: r.fixed(3)?,
            content: Content::from_value(r.req(4)?)?,
            fill: r.bytes(5)?.to_vec(),
            rekey: r.opt(6).map(Rekey::from_value).transpose()?,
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

/// content.cddl `sender-epoch-key` (type 18): the sender's per-epoch
/// sending MAC key in a bounded room, sealed under the collective epoch
/// protection like any other content item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderEpochKey {
    pub key: [u8; 32],
    pub epoch: u64,
}

impl SenderEpochKey {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.key.to_vec())),
            (Value::Uint(2), Value::Uint(self.epoch)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "sender-epoch-key")?;
        let out = SenderEpochKey {
            key: r.fixed(1)?,
            epoch: r.uint(2)?,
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

/// content.cddl `abuse-report` (type 19): the reported sealed envelope,
/// verbatim, and a franking tag both endpoints can recompute; the tag
/// proves nothing to a third party.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbuseReport {
    pub envelope: Vec<u8>,
    pub tag: [u8; 32],
}

impl AbuseReport {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.envelope.clone())),
            (Value::Uint(2), Value::Bytes(self.tag.to_vec())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "abuse-report")?;
        let out = AbuseReport {
            envelope: r.bytes(1)?.to_vec(),
            tag: r.fixed(2)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn text_content() -> Content {
        Content::new(
            content_type::TEXT,
            &TextPayload {
                text: "hello".into(),
            }
            .to_value(),
        )
        .unwrap()
    }

    fn with_extra(mut v: Value, k: u64) -> Value {
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(k), Value::Uint(0)));
        }
        v
    }

    #[test]
    fn content_roundtrip_and_rules() {
        let mut c = text_content();
        c.parent_id = 4;
        c.parent_author = Some(parent_author::SENDER);
        assert_eq!(c, Content::decode(&c.encode().unwrap()).unwrap());
        let mut bad_type = c.clone();
        bad_type.content_type = 11;
        assert!(
            Content::decode(&bad_type.encode().unwrap()).is_err(),
            "11 is unassigned"
        );
        let mut bad_author = c.clone();
        bad_author.parent_author = Some(2);
        assert!(Content::decode(&bad_author.encode().unwrap()).is_err());
        assert!(Content::from_value(&with_extra(c.to_value(), 7)).is_err());
        let text = TextPayload::from_value(&c.payload_value().unwrap()).unwrap();
        assert_eq!(text.text, "hello");
    }

    #[test]
    fn payload_types_roundtrip() {
        let r = Reaction { emoji: "+1".into() };
        assert_eq!(r, Reaction::from_value(&r.to_value()).unwrap());
        let e = Edit {
            text: "fixed".into(),
        };
        assert_eq!(e, Edit::from_value(&e.to_value()).unwrap());
        let v = Vote { option: 1 };
        assert_eq!(v, Vote::from_value(&v.to_value()).unwrap());
        let rs = ReadState { counter: 9 };
        assert_eq!(rs, ReadState::from_value(&rs.to_value()).unwrap());
        let t = Typing { typing: true };
        let tb = encode(&t.to_value()).unwrap();
        assert_eq!(tb, vec![0xa1, 0x01, 0xf5], "typing is a CBOR bool");
        assert_eq!(t, Typing::from_value(&decode(&tb).unwrap()).unwrap());
        let s = Sticker { pack: 2, index: 3 };
        assert_eq!(s, Sticker::from_value(&s.to_value()).unwrap());
        let rc = Receipt {
            kind: receipt_kind::READ,
        };
        assert_eq!(rc, Receipt::from_value(&rc.to_value()).unwrap());
        assert!(Receipt::from_value(&Receipt { kind: 2 }.to_value()).is_err());
        let k = KtHeadGossip {
            size: 5,
            root: [1; 32],
        };
        assert_eq!(k, KtHeadGossip::from_value(&k.to_value()).unwrap());
    }

    #[test]
    fn attachment_and_poll_cardinality() {
        let a = Attachment {
            mime: "image/png".into(),
            size: 1024,
            content_key: [0x11; 32],
            chunks: vec![ChunkRef {
                hash: [0x22; 32],
                size: 512,
                bearer_profile: 1,
            }],
        };
        assert_eq!(a, Attachment::from_value(&a.to_value()).unwrap());
        let mut none = a.clone();
        none.chunks.clear();
        assert!(Attachment::from_value(&none.to_value()).is_err());
        let p = Poll {
            question: "lunch?".into(),
            options: vec!["yes".into(), "no".into()],
            anonymous: true,
            closes_at: 0,
        };
        let pb = encode(&p.to_value()).unwrap();
        assert_eq!(p, Poll::from_value(&decode(&pb).unwrap()).unwrap());
        assert!(
            pb.windows(2).any(|w| w == [0x03, 0xf5]),
            "anonymous is a CBOR bool"
        );
        let mut one = p.clone();
        one.options.truncate(1);
        assert!(Poll::from_value(&one.to_value()).is_err());
    }

    #[test]
    fn view_once_rules() {
        let v = ViewOnce {
            wrapped_type: content_type::TEXT,
            wrapped_payload: vec![1],
            view_count: 1,
        };
        assert_eq!(v, ViewOnce::from_value(&v.to_value()).unwrap());
        let mut nested = v.clone();
        nested.wrapped_type = content_type::VIEW_ONCE;
        assert!(ViewOnce::from_value(&nested.to_value()).is_err());
    }

    #[test]
    fn call_control_fields() {
        let offer = CallControl {
            action: call_action::OFFER,
            sdp: "v=0".into(),
            candidates: vec![vec![1, 2, 3]],
            media_scheme: Some(media_scheme::NATIVE),
            chain_counter: Some(7),
            rebase: None,
        };
        assert_eq!(
            offer,
            CallControl::decode(&offer.encode().unwrap()).unwrap()
        );
        let mut answer = offer.clone();
        answer.action = call_action::ANSWER;
        assert!(
            CallControl::decode(&answer.encode().unwrap()).is_err(),
            "field 5 is offer-only"
        );
        answer.chain_counter = None;
        answer.rebase = Some(3);
        assert_eq!(
            answer,
            CallControl::decode(&answer.encode().unwrap()).unwrap()
        );
        let mut bad = offer.clone();
        bad.media_scheme = Some(2);
        assert!(CallControl::decode(&bad.encode().unwrap()).is_err());
    }

    #[test]
    fn media_frame_roundtrip() {
        let f = MediaFrame {
            seq: 1,
            nonce: [2; 12],
            ciphertext: vec![3; 40],
            mac: [4; 16],
            fill: vec![0; 8],
            rotation: 0,
        };
        assert_eq!(f, MediaFrame::decode(&f.encode().unwrap()).unwrap());
    }

    #[test]
    fn sealed_body_roundtrip() {
        let mut sb = SealedBody {
            counter: 9,
            nonce: [0x11; 12],
            mac: [0x22; 16],
            content: text_content(),
            fill: vec![0x33; 4],
            rekey: None,
        };
        assert_eq!(sb, SealedBody::decode(&sb.encode().unwrap()).unwrap());
        sb.rekey = Some(Rekey {
            new_ratchet_pk: crate::session::HybridKemPk {
                pk_x: [0x55; 56],
                pk_ml: vec![0x56; 1568],
            },
            hybrid_kem_ct: None,
            round: 1,
        });
        assert_eq!(sb, SealedBody::decode(&sb.encode().unwrap()).unwrap());
        assert!(SealedBody::from_value(&with_extra(sb.to_value(), 7)).is_err());
    }
}
