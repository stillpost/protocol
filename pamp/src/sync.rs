//! Sync blob and backup container (cddl/sync.cddl; devices draft, "Sync
//! blob" and "Backup container").
//!
//! The devices draft fixes the key and token derivations:
//!
//! ```text
//! sync-key   = HKDF-Expand(HKDF-Extract("", sync-secret), "pamp/sync/1", 32)
//! sync-token = HKDF-Expand(HKDF-Extract("", sync-secret),
//!                "pamp/sync-mailbox/1" || home-id || uint64(epoch), 32)
//! ```
//!
//! and requires "a monotone version counter and a hybrid signature from a
//! current roster device over the version and the ciphertext". It does
//! not fix the cipher or the byte forms. This crate pins them, and they
//! are recorded for -01:
//!
//! - field 2 is `nonce (12) || AES-256-GCM(ciphertext || tag)` under the
//!   sync key, with the deterministic CBOR of the sync payload as the
//!   plaintext and no associated data;
//! - field 3 is the device's hybrid signature over the deterministic
//!   CBOR of `{1: version, 2: field 2}`.
//!
//! `sync-payload` fields 1 and 2 are `[1* ...]` in -00's CDDL, so a
//! payload with no conversations or no watermarks is invalid as written;
//! this crate follows the CDDL and the defect is recorded for -01.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

use crate::cbor::{MapReader, Value, decode, encode, fixed_bytes};
use crate::crypto::{DeviceSigPublicKey, DeviceSigSecretKey, HYBRID_SIG_SIZE};
use crate::{Error, Result};

const NONCE_LEN: usize = 12;

/// The backup container format version.
pub const BACKUP_VERSION: u64 = 1;

/// sync.cddl `conversation-entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationEntry {
    pub conversation_id: [u8; 32],
    pub archived: bool,
    pub pinned: bool,
    pub last_read: u64,
}

impl ConversationEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.conversation_id.to_vec())),
            (Value::Uint(2), Value::Bool(self.archived)),
            (Value::Uint(3), Value::Bool(self.pinned)),
            (Value::Uint(4), Value::Uint(self.last_read)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "conversation-entry")?;
        let out = ConversationEntry {
            conversation_id: r.fixed(1)?,
            archived: r.bool(2)?,
            pinned: r.bool(3)?,
            last_read: r.uint(4)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// sync.cddl `read-watermark`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadWatermark {
    pub conversation_id: [u8; 32],
    pub counter: u64,
    pub at: u64,
}

impl ReadWatermark {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.conversation_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.counter)),
            (Value::Uint(3), Value::Uint(self.at)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "read-watermark")?;
        let out = ReadWatermark {
            conversation_id: r.fixed(1)?,
            counter: r.uint(2)?,
            at: r.uint(3)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// sync.cddl `ack-log-entry`: one fetch or acknowledgement by one of the
/// account's devices, kept for loss attribution (relay draft).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckLogEntry {
    pub home_id: [u8; 32],
    pub mailbox_commit: [u8; 32],
    pub seq: u64,
    pub device_id: [u8; 16],
    pub epoch: u64,
}

impl AckLogEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.home_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.mailbox_commit.to_vec())),
            (Value::Uint(3), Value::Uint(self.seq)),
            (Value::Uint(4), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(5), Value::Uint(self.epoch)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "ack-log-entry")?;
        let out = AckLogEntry {
            home_id: r.fixed(1)?,
            mailbox_commit: r.fixed(2)?,
            seq: r.uint(3)?,
            device_id: r.fixed(4)?,
            epoch: r.uint(5)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// sync.cddl `contact-token-salt`: `bytes .size 16`.
pub type ContactTokenSalt = [u8; 16];

/// sync.cddl `sync-payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPayload {
    /// 1: `[1* conversation-entry]`.
    pub conversations: Vec<ConversationEntry>,
    /// 2: `[1* read-watermark]`.
    pub watermarks: Vec<ReadWatermark>,
    /// 3: settings.
    pub settings: Vec<u8>,
    /// 4: the salts of the account's live contact tokens.
    pub contact_token_salts: Vec<ContactTokenSalt>,
    /// 5: recent fetches and acks by any device.
    pub ack_log: Vec<AckLogEntry>,
}

impl SyncPayload {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (
                Value::Uint(1),
                Value::Array(self.conversations.iter().map(|c| c.to_value()).collect()),
            ),
            (
                Value::Uint(2),
                Value::Array(self.watermarks.iter().map(|w| w.to_value()).collect()),
            ),
            (Value::Uint(3), Value::Bytes(self.settings.clone())),
            (
                Value::Uint(4),
                Value::Array(
                    self.contact_token_salts
                        .iter()
                        .map(|s| Value::Bytes(s.to_vec()))
                        .collect(),
                ),
            ),
            (
                Value::Uint(5),
                Value::Array(self.ack_log.iter().map(|e| e.to_value()).collect()),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "sync-payload")?;
        let out = SyncPayload {
            conversations: r
                .array(1)?
                .iter()
                .map(ConversationEntry::from_value)
                .collect::<Result<Vec<_>>>()?,
            watermarks: r
                .array(2)?
                .iter()
                .map(ReadWatermark::from_value)
                .collect::<Result<Vec<_>>>()?,
            settings: r.bytes(3)?.to_vec(),
            contact_token_salts: r
                .array(4)?
                .iter()
                .map(|s| fixed_bytes::<16>(s, "contact-token-salt"))
                .collect::<Result<Vec<_>>>()?,
            ack_log: r
                .array(5)?
                .iter()
                .map(AckLogEntry::from_value)
                .collect::<Result<Vec<_>>>()?,
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }

    /// The CDDL's `[1* ...]` on fields 1 and 2.
    pub fn check_shape(&self) -> Result<()> {
        if self.conversations.is_empty() || self.watermarks.is_empty() {
            return Err(Error::new(
                "sync-payload: fields 1 and 2 hold at least one entry each",
            ));
        }
        Ok(())
    }
}

fn sync_prk(sync_secret: &[u8; 32]) -> [u8; 64] {
    crate::hkdf_extract(b"", sync_secret)
}

/// `sync-key = HKDF-Expand(HKDF-Extract("", sync-secret), "pamp/sync/1",
/// 32)` (devices draft, "Encryption").
pub fn sync_key(sync_secret: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    crate::hkdf_expand(&sync_prk(sync_secret), b"pamp/sync/1", &mut out);
    out
}

/// A cover mailbox token (shaping draft, "Cover mailboxes"):
/// `HKDF-Expand(HKDF-Extract("", sync-secret), "pamp/cover-mailbox/1"
/// || home-id || uint64(i), 32)` for i from 1 to d. Cover mailboxes are
/// never used for correspondence; the client deposits and fetches
/// across all of its mailboxes so per-mailbox activity lands in the
/// same buckets whether a peer is real or a decoy. d = 0 is the
/// default: no cover.
pub fn cover_mailbox_token(sync_secret: &[u8; 32], home_id: &[u8; 32], i: u64) -> [u8; 32] {
    let mut info = b"pamp/cover-mailbox/1".to_vec();
    info.extend_from_slice(home_id);
    info.extend_from_slice(&i.to_be_bytes());
    let mut out = [0u8; 32];
    crate::hkdf_expand(&sync_prk(sync_secret), &info, &mut out);
    out
}

/// `sync-token = HKDF-Expand(HKDF-Extract("", sync-secret),
/// "pamp/sync-mailbox/1" || home-id || uint64(epoch), 32)`, with `epoch`
/// as 8 bytes in network byte order (devices draft, "Storage").
pub fn sync_token(sync_secret: &[u8; 32], home_id: &[u8; 32], epoch: u64) -> [u8; 32] {
    let mut info = Vec::with_capacity(19 + 32 + 8);
    info.extend_from_slice(b"pamp/sync-mailbox/1");
    info.extend_from_slice(home_id);
    info.extend_from_slice(&epoch.to_be_bytes());
    let mut out = [0u8; 32];
    crate::hkdf_expand(&sync_prk(sync_secret), &info, &mut out);
    out
}

/// sync.cddl `sync-blob`: `{1: version, 2: encrypted payload, 3:
/// signature}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncBlob {
    /// 1: the monotone version counter (rollback detection).
    pub version: u64,
    /// 2: `nonce || ciphertext || tag` (see the module docs).
    pub payload_ct: Vec<u8>,
    /// 3: the roster device's hybrid signature over fields 1 and 2.
    pub signature: Vec<u8>,
}

impl SyncBlob {
    /// The bytes field 3 signs: `{1: version, 2: ciphertext}`.
    pub fn signed_bytes(version: u64, payload_ct: &[u8]) -> Result<Vec<u8>> {
        encode(&Value::Map(vec![
            (Value::Uint(1), Value::Uint(version)),
            (Value::Uint(2), Value::Bytes(payload_ct.to_vec())),
        ]))
    }

    /// Encrypts `payload` under the sync key of `sync_secret` and signs
    /// version and ciphertext with the device's key. `nonce` is 12 random
    /// bytes, fresh per blob.
    pub fn seal_with(
        payload: &SyncPayload,
        version: u64,
        sync_secret: &[u8; 32],
        nonce: &[u8; NONCE_LEN],
        signer: &DeviceSigSecretKey,
    ) -> Result<Self> {
        payload.check_shape()?;
        let key = sync_key(sync_secret);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| Error::new(e.to_string()))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                encode(&payload.to_value())?.as_slice(),
            )
            .map_err(|_| Error::new("sync: encryption failed"))?;
        let mut payload_ct = nonce.to_vec();
        payload_ct.extend_from_slice(&ct);
        let signature =
            crate::crypto::device_sign(signer, &Self::signed_bytes(version, &payload_ct)?);
        Ok(SyncBlob {
            version,
            payload_ct,
            signature,
        })
    }

    /// [`SyncBlob::seal_with`] with a fresh random nonce.
    pub fn seal(
        payload: &SyncPayload,
        version: u64,
        sync_secret: &[u8; 32],
        signer: &DeviceSigSecretKey,
    ) -> Result<Self> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| Error::new(format!("sync: randomness: {e}")))?;
        Self::seal_with(payload, version, sync_secret, &nonce, signer)
    }

    /// Accepts a blob (devices draft, "Rollback detection"): the
    /// signature verifies against the signer's current roster key, and
    /// the version is greater than any the device has seen. Then
    /// decrypts it.
    pub fn open(
        &self,
        sync_secret: &[u8; 32],
        signer: &DeviceSigPublicKey,
        last_seen_version: Option<u64>,
    ) -> Result<SyncPayload> {
        crate::crypto::device_verify(
            signer,
            &Self::signed_bytes(self.version, &self.payload_ct)?,
            &self.signature,
        )
        .map_err(|_| Error::new("sync: the blob signature does not verify"))?;
        if let Some(seen) = last_seen_version {
            if self.version <= seen {
                return Err(Error::new("sync: stale blob (rollback)"));
            }
        }
        if self.payload_ct.len() < NONCE_LEN {
            return Err(Error::new("sync: short blob"));
        }
        let key = sync_key(sync_secret);
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| Error::new(e.to_string()))?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&self.payload_ct[..NONCE_LEN]),
                &self.payload_ct[NONCE_LEN..],
            )
            .map_err(|_| Error::new("sync: decryption failed"))?;
        SyncPayload::from_value(&decode(&plain)?)
    }

    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), Value::Bytes(self.payload_ct.clone())),
            (Value::Uint(3), Value::Bytes(self.signature.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "sync-blob")?;
        let out = SyncBlob {
            version: r.uint(1)?,
            payload_ct: r.bytes(2)?.to_vec(),
            signature: r.sized(3, HYBRID_SIG_SIZE)?,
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

/// sync.cddl `backup-container`: format version 1, a 16-byte salt, a
/// 12-byte AEAD nonce, and the AES-256-GCM ciphertext and tag. The key is
/// Argon2id over the phrase and salt (`crypto::backup_key`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupContainer {
    pub version: u64,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub payload_ct: Vec<u8>,
}

impl BackupContainer {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), Value::Bytes(self.salt.clone())),
            (Value::Uint(3), Value::Bytes(self.nonce.clone())),
            (Value::Uint(4), Value::Bytes(self.payload_ct.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "backup-container")?;
        let out = BackupContainer {
            version: r.uint(1)?,
            salt: r.sized(2, 16)?,
            nonce: r.sized(3, NONCE_LEN)?,
            payload_ct: r.bytes(4)?.to_vec(),
        };
        r.finish()?;
        if out.version != BACKUP_VERSION {
            return Err(Error::new("backup-container: unknown format version"));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> SyncPayload {
        SyncPayload {
            conversations: vec![ConversationEntry {
                conversation_id: [0x11; 32],
                archived: false,
                pinned: true,
                last_read: 9,
            }],
            watermarks: vec![ReadWatermark {
                conversation_id: [0x22; 32],
                counter: 3,
                at: 1700000000,
            }],
            settings: vec![0x33; 4],
            contact_token_salts: vec![[0x44; 16]],
            ack_log: vec![AckLogEntry {
                home_id: [1; 32],
                mailbox_commit: [2; 32],
                seq: 7,
                device_id: [3; 16],
                epoch: 1,
            }],
        }
    }

    #[test]
    fn payload_roundtrip_and_cddl_rules() {
        let sp = payload();
        let b = encode(&sp.to_value()).unwrap();
        assert_eq!(sp, SyncPayload::from_value(&decode(&b).unwrap()).unwrap());
        let mut empty = sp.clone();
        empty.conversations.clear();
        assert!(SyncPayload::from_value(&empty.to_value()).is_err());
        // Booleans are CBOR bools on the wire.
        let e = encode(&sp.conversations[0].to_value()).unwrap();
        assert!(e.windows(2).any(|w| w == [0x03, 0xf5]));
    }

    #[test]
    fn blob_seals_opens_and_detects_rollback() {
        let (sk, pk) = crate::crypto::device_sig_keygen().unwrap();
        let secret = [9u8; 32];
        let blob = SyncBlob::seal(&payload(), 5, &secret, &sk).unwrap();
        let back = SyncBlob::decode(&blob.encode().unwrap()).unwrap();
        assert_eq!(back.open(&secret, &pk, Some(4)).unwrap(), payload());
        // Rollback: a version not greater than the last seen is refused.
        assert!(back.open(&secret, &pk, Some(5)).is_err());
        // The version is signed: bumping it breaks the signature.
        let mut bumped = back.clone();
        bumped.version = 6;
        assert!(bumped.open(&secret, &pk, Some(5)).is_err());
        // Another sync secret cannot read it.
        assert!(back.open(&[8u8; 32], &pk, None).is_err());
    }

    #[test]
    fn cover_tokens_separate_homes_and_indices() {
        let s = [1u8; 32];
        let t = cover_mailbox_token(&s, &[2; 32], 1);
        assert_ne!(t, cover_mailbox_token(&s, &[2; 32], 2));
        assert_ne!(t, cover_mailbox_token(&s, &[3; 32], 1));
        assert_ne!(t, sync_token(&s, &[2; 32], 0), "the labels separate");
    }

    #[test]
    fn derivations_separate_inputs() {
        let s = [1u8; 32];
        assert_ne!(sync_key(&s), sync_key(&[2u8; 32]));
        let t = sync_token(&s, &[3; 32], 0);
        assert_ne!(t, sync_token(&s, &[3; 32], 1));
        assert_ne!(t, sync_token(&s, &[4; 32], 0));
        assert_ne!(t, sync_key(&s), "the two labels separate key and token");
    }

    #[test]
    fn backup_container_rules() {
        let bc = BackupContainer {
            version: 1,
            salt: vec![0xdd; 16],
            nonce: vec![0xee; 12],
            payload_ct: vec![0xcc; 32],
        };
        assert_eq!(bc, BackupContainer::decode(&bc.encode().unwrap()).unwrap());
        let mut v2 = bc.clone();
        v2.version = 2;
        assert!(BackupContainer::decode(&v2.encode().unwrap()).is_err());
        let mut short = bc.clone();
        short.salt = vec![0; 8];
        assert!(BackupContainer::decode(&short.encode().unwrap()).is_err());
    }
}
