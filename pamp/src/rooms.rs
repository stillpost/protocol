//! Rooms and channels (cddl/rooms.cddl; rooms draft). Every decoder is
//! strict: closed maps, exact sizes, CDDL choices checked.
//!
//! `room-create` is "sent sealed to the initial members only; never
//! readable by the DS". Its field 5 is an opaque sealed member list, so
//! this module never decodes it. Commits are the groups module's
//! `tree-commit`; a DS takeover is its field 8, indexing the candidate
//! list this module carries.

use crate::cbor::{MapReader, Value, decode, encode};
use crate::content::Content;
use crate::crypto::HYBRID_SIG_SIZE;
use crate::{Error, Result};

/// rooms.cddl `room-mode`.
pub mod room_mode {
    pub const PRIVATE_ROOM: u64 = 1;
    pub const CHANNEL: u64 = 2;
    pub const ALL: &[u64] = &[PRIVATE_ROOM, CHANNEL];
}

/// rooms.cddl `room-profile`.
pub mod room_profile {
    /// Per-message signatures, non-repudiable.
    pub const SIGNED: u64 = 1;
    /// Deniable; in-room forgery possible.
    pub const MAC_ONLY: u64 = 2;
    pub const ALL: &[u64] = &[SIGNED, MAC_ONLY];
}

/// rooms.cddl `room-auth-mode`: MAC-only rooms choose at creation.
pub mod room_auth_mode {
    pub const COLLECTIVE: u64 = 1;
    pub const BOUNDED: u64 = 2;
    pub const ALL: &[u64] = &[COLLECTIVE, BOUNDED];
}

/// rooms.cddl `ds-candidate-list`: the DS candidates in priority order,
/// as the fingerprints of their home keys, signed by the owner over
/// fields 1 and 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsCandidateList {
    pub room_id: [u8; 32],
    /// 2: `[1* bytes .size 32]`.
    pub candidates: Vec<[u8; 32]>,
    /// 3: the owner's signature over fields 1 and 2.
    pub sig: Vec<u8>,
}

impl DsCandidateList {
    /// The bytes field 3 signs: fields 1 and 2.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (
                Value::Uint(2),
                Value::Array(
                    self.candidates
                        .iter()
                        .map(|c| Value::Bytes(c.to_vec()))
                        .collect(),
                ),
            ),
        ]))
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (
                Value::Uint(2),
                Value::Array(
                    self.candidates
                        .iter()
                        .map(|c| Value::Bytes(c.to_vec()))
                        .collect(),
                ),
            ),
        ];
        if !self.sig.is_empty() {
            m.push((Value::Uint(3), Value::Bytes(self.sig.clone())));
        }
        Value::Map(m)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "ds-candidate-list")?;
        let out = DsCandidateList {
            room_id: r.fixed(1)?,
            candidates: r
                .array(2)?
                .iter()
                .map(|c| crate::cbor::fixed_bytes::<32>(c, "ds-candidate-list entry"))
                .collect::<Result<Vec<_>>>()?,
            sig: r
                .opt(3)
                .map(|v| crate::cbor::as_bytes(v).map(<[u8]>::to_vec))
                .transpose()?
                .unwrap_or_default(),
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }

    /// Checks the owner's signature.
    pub fn verify(&self, owner: &crate::crypto::RootPublicKey) -> Result<()> {
        crate::crypto::root_verify(owner, &self.signed_bytes()?, &self.sig)
            .map_err(|_| Error::new("ds-candidate-list: the owner signature does not verify"))
    }

    /// At least one candidate (`[1* bytes .size 32]`).
    pub fn check_shape(&self) -> Result<()> {
        if self.candidates.is_empty() {
            return Err(Error::new("ds-candidate-list: at least one candidate"));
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

/// rooms.cddl `room-create`: "sent sealed to the initial members only;
/// never readable by the DS". Field 5 is the sealed member list, opaque
/// here; field 6 is the owner's signature over fields 1 to 5 and 7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomCreate {
    pub room_id: [u8; 32],
    /// 2: [`room_mode`].
    pub mode: u64,
    /// 3: [`room_profile`].
    pub profile: u64,
    /// 4: [`room_auth_mode`], present for MAC-only rooms.
    pub auth_mode: Option<u64>,
    /// 5: the initial member list, sealed to the members.
    pub members_sealed: Vec<u8>,
    /// 6: the owner's hybrid signature over fields 1 to 5 and 7.
    pub owner_sig: Vec<u8>,
    /// 7: the DS candidate list.
    pub ds_candidates: DsCandidateList,
}

impl RoomCreate {
    /// The bytes field 6 signs: fields 1 to 5 and 7, with the candidate
    /// list's own signature (its field 3) omitted.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        let mut candidates = self.ds_candidates.clone();
        candidates.sig = Vec::new();
        encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.mode)),
            (Value::Uint(3), Value::Uint(self.profile)),
            (
                Value::Uint(4),
                match self.auth_mode {
                    Some(a) => Value::Uint(a),
                    None => Value::Bytes(Vec::new()),
                },
            ),
            (Value::Uint(5), Value::Bytes(self.members_sealed.clone())),
            (Value::Uint(7), candidates.to_value()),
        ]))
    }

    /// Field 4 is optional: absent means an empty map on the wire, not a
    /// zero, so the signed bytes need it spelled out.
    fn signed_map_field(&self) -> Value {
        match self.auth_mode {
            Some(a) => Value::Uint(a),
            None => Value::Bytes(Vec::new()),
        }
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.mode)),
            (Value::Uint(3), Value::Uint(self.profile)),
        ];
        if let Some(a) = self.auth_mode {
            m.push((Value::Uint(4), Value::Uint(a)));
        }
        m.push((Value::Uint(5), Value::Bytes(self.members_sealed.clone())));
        m.push((Value::Uint(6), Value::Bytes(self.owner_sig.clone())));
        m.push((Value::Uint(7), self.ds_candidates.to_value()));
        Value::Map(m)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "room-create")?;
        let out = RoomCreate {
            room_id: r.fixed(1)?,
            mode: r.choice(2, room_mode::ALL)?,
            profile: r.choice(3, room_profile::ALL)?,
            auth_mode: r
                .opt_uint(4)?
                .map(|a| crate::cbor::choice(a, room_auth_mode::ALL, "room-create auth mode"))
                .transpose()?,
            members_sealed: r.bytes(5)?.to_vec(),
            owner_sig: r.sized(6, HYBRID_SIG_SIZE)?,
            ds_candidates: DsCandidateList::from_value(r.req(7)?)?,
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }

    /// The profile rules: an auth mode is chosen by MAC-only rooms (the
    /// rooms draft says both modes exist; a signed room has none), and
    /// the candidate list names this room.
    pub fn check_shape(&self) -> Result<()> {
        match self.profile {
            room_profile::MAC_ONLY if self.auth_mode.is_none() => {
                return Err(Error::new(
                    "room-create: a MAC-only room chooses an auth mode",
                ));
            }
            room_profile::SIGNED if self.auth_mode.is_some() => {
                return Err(Error::new(
                    "room-create: a signed room carries no auth mode",
                ));
            }
            _ => {}
        }
        if self.ds_candidates.room_id != self.room_id {
            return Err(Error::new(
                "room-create: the candidate list names another room",
            ));
        }
        Ok(())
    }

    /// Checks the owner's signature over the room it creates.
    pub fn verify(&self, owner: &crate::crypto::RootPublicKey) -> Result<()> {
        self.check_shape()?;
        crate::crypto::root_verify(owner, &self.signed_bytes()?, &self.owner_sig)
            .map_err(|_| Error::new("room-create: the owner signature does not verify"))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }

    #[cfg(test)]
    fn wire_form_check(&self) -> Value {
        let _ = self.signed_map_field();
        self.to_value()
    }
}

/// rooms.cddl `channel-post`: content posted to a channel, signed by
/// its author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelPost {
    pub room_id: [u8; 32],
    pub post_id: u64,
    pub content: Content,
    /// 4: the author's hybrid signature.
    pub author_sig: Vec<u8>,
    /// 5: the time bucket it was posted at.
    pub posted_at: u64,
}

impl ChannelPost {
    /// The bytes field 4 signs: fields 1 to 3 and 5.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.post_id)),
            (Value::Uint(3), self.content.to_value()),
            (Value::Uint(5), Value::Uint(self.posted_at)),
        ]))
    }

    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.room_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.post_id)),
            (Value::Uint(3), self.content.to_value()),
            (Value::Uint(4), Value::Bytes(self.author_sig.clone())),
            (Value::Uint(5), Value::Uint(self.posted_at)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "channel-post")?;
        let out = ChannelPost {
            room_id: r.fixed(1)?,
            post_id: r.uint(2)?,
            content: Content::from_value(r.req(3)?)?,
            author_sig: r.sized(4, HYBRID_SIG_SIZE)?,
            posted_at: r.uint(5)?,
        };
        r.finish()?;
        Ok(out)
    }

    /// Checks the author's signature.
    pub fn verify(&self, author: &crate::crypto::DeviceSigPublicKey) -> Result<()> {
        crate::crypto::device_verify(author, &self.signed_bytes()?, &self.author_sig)
            .map_err(|_| Error::new("channel-post: the author signature does not verify"))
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

    fn candidates() -> DsCandidateList {
        DsCandidateList {
            room_id: [0x11; 32],
            candidates: vec![[0x22; 32], [0x33; 32]],
            sig: Vec::new(),
        }
    }

    fn content() -> Content {
        Content::new(
            crate::content::content_type::TEXT,
            &crate::content::TextPayload {
                text: "hello".into(),
            }
            .to_value(),
        )
        .unwrap()
    }

    #[test]
    fn ds_candidate_list_signs_and_round_trips() {
        let (owner_sk, owner_pk) = crate::crypto::root_keygen().unwrap();
        let mut list = candidates();
        list.sig = crate::crypto::root_sign(&owner_sk, &list.signed_bytes().unwrap());
        list.verify(&owner_pk).unwrap();
        assert_eq!(
            list,
            DsCandidateList::decode(&list.encode().unwrap()).unwrap()
        );
        let mut tampered = list.clone();
        tampered.candidates[0] = [9; 32];
        assert!(tampered.verify(&owner_pk).is_err());
        let mut empty = list.clone();
        empty.candidates.clear();
        assert!(empty.encode().is_err());
    }

    #[test]
    fn room_create_signs_and_enforces_the_profile() {
        let (owner_sk, owner_pk) = crate::crypto::root_keygen().unwrap();
        let mut room = RoomCreate {
            room_id: [0x11; 32],
            mode: room_mode::PRIVATE_ROOM,
            profile: room_profile::MAC_ONLY,
            auth_mode: Some(room_auth_mode::BOUNDED),
            members_sealed: vec![0x44; 40],
            owner_sig: Vec::new(),
            ds_candidates: candidates(),
        };
        room.owner_sig = crate::crypto::root_sign(&owner_sk, &room.signed_bytes().unwrap());
        room.verify(&owner_pk).unwrap();
        assert_eq!(room, RoomCreate::decode(&room.encode().unwrap()).unwrap());
        let _ = room.wire_form_check();

        // A MAC-only room without an auth mode is refused.
        let mut no_mode = room.clone();
        no_mode.auth_mode = None;
        assert!(no_mode.encode().is_err());
        // A signed room with one is refused too.
        let mut signed_mode = room.clone();
        signed_mode.profile = room_profile::SIGNED;
        assert!(signed_mode.encode().is_err());
        signed_mode.auth_mode = None;
        signed_mode.owner_sig =
            crate::crypto::root_sign(&owner_sk, &signed_mode.signed_bytes().unwrap());
        signed_mode.verify(&owner_pk).unwrap();
        // A tampered sealed member list breaks the signature.
        let mut tampered = room.clone();
        tampered.members_sealed[0] ^= 1;
        assert!(tampered.verify(&owner_pk).is_err());
        // A candidate list for another room is refused.
        let mut other = candidates();
        other.room_id = [9; 32];
        let mut stray = room.clone();
        stray.ds_candidates = other;
        assert!(stray.encode().is_err());
    }

    #[test]
    fn channel_post_signs_and_round_trips() {
        let (sk, pk) = crate::crypto::device_sig_keygen().unwrap();
        let mut post = ChannelPost {
            room_id: [0x11; 32],
            post_id: 42,
            content: content(),
            author_sig: Vec::new(),
            posted_at: 1700000000 / 60,
        };
        post.author_sig = crate::crypto::device_sign(&sk, &post.signed_bytes().unwrap());
        post.verify(&pk).unwrap();
        assert_eq!(post, ChannelPost::decode(&post.encode().unwrap()).unwrap());
        let mut tampered = post.clone();
        tampered.content.payload[0] ^= 1;
        assert!(tampered.verify(&pk).is_err());
    }
}
