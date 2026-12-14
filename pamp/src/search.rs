//! Device-local encrypted search index (cddl/search.cddl; devices
//! draft, "Search").
//!
//! The index never leaves the device (SEARCH-1): it is a local
//! computation, stored in the device vault, and no query, token or index
//! byte is ever sent anywhere. A searchable index on a server would be a
//! metadata channel no shaping profile can close, so the protocol does
//! not create one.
//!
//! The derivations (devices draft):
//!
//! ```text
//! index-key = HKDF-Expand(HKDF-Extract("", vault-key), "pamp/search-index/1", 32)
//! subkey(c) = HKDF-Expand(index-key, "pamp/search-conv/1" || conversation-id(c), 32)
//! masked(c) = HMAC-SHA-512(index-key, "pamp/search-id/1" || conversation-id(c)), cut to 16
//! token(t)  = HMAC-SHA-512(subkey(c), normalise(t)), cut to 16
//! ```
//!
//! `normalise(t)` is the UTF-8 text normalised with NFKC and
//! lowercased. Postings store the message counter only, never the text.
//! Postings are AEAD-encrypted under the index key; the whole index
//! lives in the device vault, whose envelope is not this module's.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha512;

use crate::cbor::{MapReader, Value, decode, encode, fixed_bytes};
use crate::{Error, Result};

/// The search index format version.
pub const SEARCH_VERSION: u64 = 1;

/// cddl/search.cddl `search-posting`: a token and the message counter
/// it points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchPosting {
    /// 1: the HMAC of the normalised text, 16 bytes.
    pub token: [u8; 16],
    /// 2: the message counter.
    pub counter: u64,
}

impl SearchPosting {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.token.to_vec())),
            (Value::Uint(2), Value::Uint(self.counter)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "search-posting")?;
        let out = SearchPosting {
            token: r.fixed(1)?,
            counter: r.uint(2)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// cddl/search.cddl `search-conversation`: a masked conversation id
/// and its postings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchConversation {
    /// 1: the conversation id, HMAC-masked (16 bytes).
    pub masked_id: [u8; 16],
    /// 2: the postings.
    pub postings: Vec<SearchPosting>,
}

impl SearchConversation {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.masked_id.to_vec())),
            (
                Value::Uint(2),
                Value::Array(self.postings.iter().map(|p| p.to_value()).collect()),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "search-conversation")?;
        let out = SearchConversation {
            masked_id: r.fixed(1)?,
            postings: r
                .array(2)?
                .iter()
                .map(SearchPosting::from_value)
                .collect::<Result<Vec<_>>>()?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// cddl/search.cddl `search-conversations`: `[* search-conversation]`.
pub type SearchConversations = Vec<SearchConversation>;

fn conversations_value(list: &SearchConversations) -> Value {
    Value::Array(list.iter().map(|c| c.to_value()).collect())
}

fn conversations_from_value(v: &Value) -> Result<SearchConversations> {
    match v {
        Value::Array(items) => items.iter().map(SearchConversation::from_value).collect(),
        _ => Err(Error::new("search-conversations: expected an array")),
    }
}

/// cddl/search.cddl `search-index`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchIndex {
    /// 1: format version (1).
    pub version: u64,
    /// 2: the conversations.
    pub conversations: SearchConversations,
}

impl SearchIndex {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.version)),
            (Value::Uint(2), conversations_value(&self.conversations)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "search-index")?;
        let out = SearchIndex {
            version: r.uint(1)?,
            conversations: conversations_from_value(r.req(2)?)?,
        };
        r.finish()?;
        if out.version != SEARCH_VERSION {
            return Err(Error::new("search-index: unknown format version"));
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

/// `index-key = HKDF-Expand(HKDF-Extract("", vault-key),
/// "pamp/search-index/1", 32)`. The vault key never leaves the device.
pub fn index_key(vault_key: &[u8; 32]) -> [u8; 32] {
    let prk = crate::hkdf_extract(b"", vault_key);
    let mut out = [0u8; 32];
    crate::hkdf_expand(&prk, b"pamp/search-index/1", &mut out);
    out
}

/// A conversation's subkey: `HKDF-Expand(index-key,
/// "pamp/search-conv/1" || conversation-id, 32)`.
pub fn conversation_key(key: &[u8; 32], conversation_id: &[u8]) -> Result<[u8; 32]> {
    if conversation_id.is_empty() {
        return Err(Error::new("search: a conversation id is not empty"));
    }
    // HKDF-Expand, single block (RFC 5869): T(1) = HMAC-SHA-512(key,
    // info || 0x01), cut to 32.
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("any key");
    mac.update(b"pamp/search-conv/1");
    mac.update(conversation_id);
    mac.update(&[1u8]);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    Ok(out)
}

/// The masked conversation id stored in the index:
/// `HMAC-SHA-512(index-key, "pamp/search-id/1" || conversation-id)`,
/// cut to 16 bytes. The id itself never appears.
pub fn masked_conversation(key: &[u8; 32], conversation_id: &[u8]) -> Result<[u8; 16]> {
    let mut mac =
        Hmac::<Sha512>::new_from_slice(key).map_err(|_| Error::new("search: hmac key"))?;
    mac.update(b"pamp/search-id/1");
    mac.update(conversation_id);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    Ok(out)
}

/// Normalises query and indexed text: NFKC, then lowercase. The crate
/// has no Unicode tables (it is dependency-light), so normalisation is
/// done with the `unicode-normalization` crate the phrase module
/// already leans on. Callers that cannot accept the dependency may
/// normalise before calling and pass the result as `text` with
/// [`token_of_bytes`].
pub fn normalise(text: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    text.nfkc().flat_map(|c| c.to_lowercase()).collect()
}

/// The search token of already-normalised bytes: HMAC-SHA-512 with the
/// conversation subkey, cut to 16.
pub fn token_of_bytes(conversation_key: &[u8; 32], normalised: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<Sha512>::new_from_slice(conversation_key).expect("any key");
    mac.update(normalised);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// The search token of a text: NFKC-normalise, lowercase, HMAC with the
/// conversation subkey, cut to 16.
pub fn token(conversation_key: &[u8; 32], text: &str) -> [u8; 16] {
    token_of_bytes(conversation_key, normalise(text).as_bytes())
}

/// Seals the index under the index key, as the vault stores it. The
/// nonce is fresh per sealing; the vault's outer envelope is its own.
pub fn seal_index(index: &SearchIndex, key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::new(e.to_string()))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &index.encode()?,
                aad: b"pamp/search-index/1",
            },
        )
        .map_err(|_| Error::new("search: encryption failed"))
}

/// Opens a sealed index.
pub fn open_index(sealed: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<SearchIndex> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: b"pamp/search-index/1",
            },
        )
        .map_err(|_| Error::new("search: decryption failed"))?;
    SearchIndex::decode(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> SearchIndex {
        SearchIndex {
            version: SEARCH_VERSION,
            conversations: vec![SearchConversation {
                masked_id: [0x11; 16],
                postings: vec![
                    SearchPosting {
                        token: [0x22; 16],
                        counter: 4,
                    },
                    SearchPosting {
                        token: [0x33; 16],
                        counter: 9,
                    },
                ],
            }],
        }
    }

    #[test]
    fn index_roundtrip_is_closed_and_versioned() {
        let i = index();
        assert_eq!(i, SearchIndex::decode(&i.encode().unwrap()).unwrap());
        let mut v = i.to_value();
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(3), Value::Uint(0)));
        }
        assert!(SearchIndex::from_value(&v).is_err());
        let mut bad_version = i.clone();
        bad_version.version = 2;
        assert!(SearchIndex::decode(&bad_version.encode().unwrap()).is_err());
    }

    #[test]
    fn derivations_separate_and_mask() {
        let vault = [1u8; 32];
        let key = index_key(&vault);
        assert_ne!(key, index_key(&[2u8; 32]));
        let sub = conversation_key(&key, b"conv-1").unwrap();
        assert_ne!(sub, conversation_key(&key, b"conv-2").unwrap());
        let masked = masked_conversation(&key, b"conv-1").unwrap();
        assert_ne!(masked, masked_conversation(&key, b"conv-2").unwrap());
        // The masked id is 16 bytes and does not contain the id.
        assert!(!masked.iter().any(|b| *b == b'-'));
    }

    #[test]
    fn tokens_are_stable_and_normalisation_aware() {
        let key = [5u8; 32];
        let sub = conversation_key(&key, b"c").unwrap();
        assert_eq!(token(&sub, "Hello"), token(&sub, "hello"));
        // NFKC folds the composed and decomposed forms of é.
        assert_eq!(
            token(&sub, "café"),
            token(&sub, "cafe\u{301}"),
            "NFKC composes before the HMAC"
        );
        assert_ne!(token(&sub, "hello"), token(&sub, "hell"));
        let other = conversation_key(&key, b"d").unwrap();
        assert_ne!(token(&sub, "hello"), token(&other, "hello"));
    }

    #[test]
    fn sealed_index_round_trips_under_its_key() {
        let key = index_key(&[9u8; 32]);
        let sealed = seal_index(&index(), &key, &[3u8; 12]).unwrap();
        assert_eq!(open_index(&sealed, &key, &[3u8; 12]).unwrap(), index());
        // Another key, or a moved nonce, fails.
        let other = index_key(&[8u8; 32]);
        assert!(open_index(&sealed, &other, &[3u8; 12]).is_err());
        assert!(open_index(&sealed, &key, &[4u8; 12]).is_err());
    }
}
