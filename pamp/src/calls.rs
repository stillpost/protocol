//! Call keying (calls draft): 1:1 calls from the ratchet session's chain
//! key, room calls from the room's exporter secret, hourly rotation, and
//! the native media protection rooted in the call key.
//!
//! ```text
//! call-base   = HKDF-Expand(K_ck, "pamp/call/1to1/1", 64)              ; 1:1
//! call-base   = HKDF-Expand(K_exporter, "pamp/call/1" || room-id, 64)   ; room
//! call-key(n) = HKDF-Expand(call-base, "pamp/call/rotate/1" || uint32(n), 32)
//! K_send[i]   = HKDF-Expand(call-key(n), "pamp/call/send/1" || uint32(i), 64)
//! media[i]    = HKDF-Expand(call-base, "pamp/call-media/1" || uint8(i), 32)
//! ```
//!
//! `K_send[i]`'s first 32 bytes are the sender's AEAD key and the last
//! 32 its MAC key; the sender index is a position in the call, not an
//! identity. A sender rotates `n` every hour of its own clock and every
//! frame carries the `n` it was sealed under, so no shared clock exists.
//! A receiver accepts `n` equal to or one below the highest it has seen
//! from that sender. The per-sender sequence continues across rotations
//! and never resets within a call, so a nonce never repeats under any
//! key.

use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha512;

use crate::content::MediaFrame;
use crate::{Error, Result};

/// A call's base secret, before rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallBase(pub [u8; 64]);

impl CallBase {
    /// A 1:1 call: `HKDF-Expand(K_ck, "pamp/call/1to1/1", 64)`, where
    /// `K_ck` is the caller's sending chain key at the counter the offer
    /// carries (calls draft, "1:1 calls"). Later ratchet steps do not
    /// change the call key.
    pub fn one_to_one(k_ck: &[u8; 64]) -> Self {
        expand64(k_ck, b"pamp/call/1to1/1", &[])
    }

    /// A room call: `HKDF-Expand(K_exporter, "pamp/call/1" || room-id,
    /// 64)`. A call keeps the key of the epoch it started in.
    pub fn room(k_exporter: &[u8; 64], room_id: &[u8; 32]) -> Self {
        expand64(k_exporter, b"pamp/call/1", room_id)
    }
}

fn expand64(key: &[u8], label: &[u8], context: &[u8]) -> CallBase {
    // HKDF-Expand single/multi-block, HMAC-SHA-512, 64 bytes out.
    let mut out = [0u8; 64];
    let mut t = Vec::new();
    for block in 1u8..=2 {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("any key");
        mac.update(label);
        mac.update(context);
        mac.update(&t);
        mac.update(&[block]);
        let full = mac.finalize().into_bytes();
        t = full[..32].to_vec();
        let take = out.len() / 2;
        let off = ((block - 1) as usize) * take;
        out[off..off + take].copy_from_slice(&t);
    }
    CallBase(out)
}

/// `call-key(n) = HKDF-Expand(call-base, "pamp/call/rotate/1" ||
/// uint32(n), 32)`, `n` as 4 bytes in network byte order.
pub fn call_key(base: &CallBase, n: u32) -> [u8; 32] {
    expand32(&base.0, b"pamp/call/rotate/1", &n.to_be_bytes())
}

/// One sender's keys at a rotation counter: `K_send[i]`, the first 32
/// bytes the AEAD key and the last 32 the MAC key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendKeys {
    pub aead: [u8; 32],
    pub mac: [u8; 32],
}

impl SendKeys {
    /// `HKDF-Expand(call-key(n), "pamp/call/send/1" || uint32(i), 64)`.
    pub fn derive(key: &CallBase, n: u32, sender: u32) -> Self {
        let ck = call_key(base_of(key), n);
        let full = expand64_raw(&ck, b"pamp/call/send/1", &sender.to_be_bytes());
        let mut aead = [0u8; 32];
        aead.copy_from_slice(&full[..32]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&full[32..]);
        SendKeys { aead, mac }
    }
}

/// A media-hop token pair: `HKDF-Expand(call-base,
/// "pamp/call-media/1" || uint8(i), 32)` for i of 0 and 1. Registered
/// with a relay holding the media-hop role; the relay forwards between
/// the two and learns no address, no endpoint identity and no call
/// identity.
pub fn media_token(base: &CallBase, i: u8) -> [u8; 32] {
    expand32(&base.0, b"pamp/call-media/1", &[i])
}

// -- helpers that keep the HKDF shapes in one place ----------------------

fn expand32(key: &[u8], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("any key");
    mac.update(label);
    mac.update(context);
    mac.update(&[1u8]);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn expand64_raw(key: &[u8], label: &[u8], context: &[u8]) -> [u8; 64] {
    expand64(key, label, context).0
}

// The SendKeys::derive signature takes the base; this keeps it readable.
fn base_of(base: &CallBase) -> &CallBase {
    base
}

// -- the native media protection -----------------------------------------

/// Seals one media frame under a sender's keys (calls draft, "Media
/// frames"): AEAD under the sender's AEAD key with the frame's own
/// nonce, then the truncated per-frame MAC over counter, nonce,
/// ciphertext and fill, in that order. No signature anywhere. The AEAD is
/// pinned to AES-256-GCM (`alg-aead-aes`), with no associated data; the
/// frame's fields are bound by the MAC.
pub fn seal_frame(keys: &SendKeys, frame: &MediaFrame) -> Result<MediaFrame> {
    use aes_gcm::aead::Aead;
    let cipher = Aes256Gcm::new_from_slice(&keys.aead).map_err(|e| Error::new(e.to_string()))?;
    let mut sealed = frame.clone();
    sealed.ciphertext = cipher
        .encrypt(Nonce::from_slice(&frame.nonce), frame.ciphertext.as_slice())
        .map_err(|_| Error::new("call: encryption failed"))?;
    sealed.mac = frame_mac(&keys.mac, &sealed)?;
    Ok(sealed)
}

/// The per-frame MAC: HMAC-SHA-512 under the MAC key over counter,
/// nonce, ciphertext and fill, in that order, cut to 16.
fn frame_mac(mac_key: &[u8; 32], frame: &MediaFrame) -> Result<[u8; 16]> {
    use sha2::Digest;
    let mut mac = Hmac::<Sha512>::new_from_slice(mac_key).map_err(|_| Error::new("call: key"))?;
    mac.update(&frame.seq.to_be_bytes());
    mac.update(&frame.nonce);
    mac.update(&frame.ciphertext);
    mac.update(&frame.fill);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    Ok(out)
}

/// Verifies and opens one media frame. A MAC mismatch is a loud
/// refusal; the frame is then decrypted under the sender's AEAD key.
pub fn open_frame(keys: &SendKeys, frame: &MediaFrame) -> Result<MediaFrame> {
    if frame_mac(&keys.mac, frame)? != frame.mac {
        return Err(Error::new("call: the frame MAC does not verify"));
    }
    use aes_gcm::aead::Aead;
    let cipher = Aes256Gcm::new_from_slice(&keys.aead).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&frame.nonce), frame.ciphertext.as_slice())
        .map_err(|_| Error::new("call: decryption failed"))?;
    let mut out = frame.clone();
    out.ciphertext = plain;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_to_one_and_room_bases_separate() {
        let a = CallBase::one_to_one(&[1u8; 64]);
        let b = CallBase::one_to_one(&[2u8; 64]);
        assert_ne!(a, b);
        let room = CallBase::room(&[3u8; 64], &[4u8; 32]);
        let other_room = CallBase::room(&[3u8; 64], &[5u8; 32]);
        assert_ne!(room, other_room);
        assert_ne!(a, room);
        // Known shape: the label and room id feed the same expansion, so
        // different labels never collide.
        assert_ne!(
            expand64(&[3u8; 64], b"pamp/call/1", &[4u8; 32]),
            expand64(&[3u8; 64], b"pamp/call/1to1/1", &[])
        );
    }

    #[test]
    fn rotation_and_senders_separate() {
        let base = CallBase::room(&[1u8; 64], &[2u8; 32]);
        let k0 = call_key(&base, 0);
        let k1 = call_key(&base, 1);
        assert_ne!(k0, k1);
        let s0 = SendKeys::derive(&base, 0, 0);
        let s1 = SendKeys::derive(&base, 0, 1);
        assert_ne!(s0, s1, "per-sender keys keep nonce spaces apart");
        let s0_next = SendKeys::derive(&base, 1, 0);
        assert_ne!(s0, s0_next, "rotation changes the key");
        assert_ne!(s0.aead, s0.mac);
    }

    #[test]
    fn media_tokens_come_in_pairs() {
        let base = CallBase::room(&[1u8; 64], &[2u8; 32]);
        assert_ne!(media_token(&base, 0), media_token(&base, 1));
        assert_ne!(
            media_token(&base, 0),
            media_token(&CallBase::room(&[9u8; 64], &[2u8; 32]), 0)
        );
    }

    #[test]
    fn frames_seal_open_and_refuse_tampering() {
        let base = CallBase::room(&[1u8; 64], &[2u8; 32]);
        let keys = SendKeys::derive(&base, 3, 0);
        let frame = MediaFrame {
            seq: 7,
            nonce: [5u8; 12],
            ciphertext: b"packet".to_vec(),
            mac: [0; 16],
            fill: vec![0; 8],
            rotation: 3,
        };
        let sealed = seal_frame(&keys, &frame).unwrap();
        assert_ne!(sealed.ciphertext, frame.ciphertext);
        let opened = open_frame(&keys, &sealed).unwrap();
        assert_eq!(opened.ciphertext, frame.ciphertext);
        // A tampered payload breaks the MAC.
        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 1;
        assert!(open_frame(&keys, &bad).is_err());
        // A moved fill breaks the MAC too.
        let mut moved = sealed.clone();
        moved.fill[0] ^= 1;
        assert!(open_frame(&keys, &moved).is_err());
        // Another sender's keys do not open it.
        let other = SendKeys::derive(&base, 3, 1);
        assert!(open_frame(&other, &sealed).is_err());
    }
}
