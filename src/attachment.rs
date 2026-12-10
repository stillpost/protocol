//! Attachments (specification §14): per-file key, 1 MiB AES-256-GCM chunks
//! with nonce = prefix ‖ uint32be(index), and associated data binding every
//! chunk to its file, position, count, length, and manifest.
//!
//! The manifest is split in two. The *core* (labels 0–10) is what chunks are
//! bound to through `manifest_hash`. Presentation fields (11+: thumbnail,
//! duration, dimensions, kind) and storage locations are outside the hash,
//! so one ciphertext can be uploaded to several relays (groups) and a
//! thumbnail can be attached without re-encrypting; both still travel
//! inside the signed, end-to-end encrypted peer message.

use serde_json::{Value as Json, json};
use sha2::{Digest, Sha384};

use crate::cbor::{self, Value};
use crate::conformance::{hex, unhex};
use crate::crypto;
use crate::{Error, Result, bail};

pub const CHUNK_SIZE: u64 = 1 << 20;
/// The chunk index is a 32-bit field of the nonce, so a file has at most
/// 2^32 chunks (4 PiB). There is no smaller per-file limit; relays bound
/// storage with per-account quotas instead (§14.5).
pub const MAX_CHUNKS: u64 = 1 << 32;
pub const VERSION: u64 = 1;
pub const MAX_THUMB: usize = 48 * 1024;
const AAD_LABEL: &str = "Stillpost SPT/1 attachment";

fn ju(j: &Json, k: &str) -> Result<u64> {
    j.get(k)
        .and_then(Json::as_u64)
        .ok_or_else(|| Error::new(format!("attachment: missing {k}")))
}
fn jhex(j: &Json, k: &str) -> Result<Vec<u8>> {
    unhex(
        j.get(k)
            .and_then(Json::as_str)
            .ok_or_else(|| Error::new(format!("attachment: missing {k}")))?,
    )
}
fn jtext<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

fn core_map(m: &Json) -> Result<Value> {
    let fid = jhex(m, "file_id")?;
    let key = jhex(m, "file_key")?;
    let np = jhex(m, "nonce_prefix")?;
    let digest = jhex(m, "digest")?;
    if fid.len() != 16 || key.len() != 32 || np.len() != 8 || digest.len() != 48 {
        bail!("attachment: malformed manifest core");
    }
    let size = ju(m, "size")?;
    let cs = ju(m, "chunk_size")?;
    let count = ju(m, "chunk_count")?;
    if cs != CHUNK_SIZE || count != chunks_for(size) || count > MAX_CHUNKS {
        bail!("attachment: chunking outside profile");
    }
    let mut labels: Vec<(Value, Value)> = vec![
        (Value::Uint(0), Value::Uint(VERSION)),
        (Value::Uint(1), Value::Bytes(fid)),
        (Value::Uint(2), Value::Bytes(key)),
        (Value::Uint(3), Value::Bytes(np)),
        (Value::Uint(4), Value::Uint(cs)),
        (Value::Uint(5), Value::Uint(count)),
        (Value::Uint(6), Value::Uint(size)),
        (Value::Uint(7), Value::Bytes(digest)),
        (Value::Uint(8), Value::Text(jtext(m, "name").into())),
        (Value::Uint(9), Value::Text(jtext(m, "media_type").into())),
        (Value::Uint(10), Value::Uint(ju(m, "expires_at")?)),
    ];
    // SPT/1.1 §10.3 (additive label 19): the total the chunks occupy on
    // the wire. Absent = unpadded. Integrity-critical, so it rides in
    // the hashed core, not the presentation area.
    if let Some(p) = m.get("padded_size").and_then(Json::as_u64) {
        if p < size || p > cs * count {
            bail!("attachment: padded_size outside the chunking profile");
        }
        labels.push((Value::Uint(19), Value::Uint(p)));
    }
    Ok(Value::Map(labels))
}

/// Chunk count for a size: at least one chunk, so empty files still have an
/// authenticated (empty) final chunk.
pub fn chunks_for(size: u64) -> u64 {
    size.div_ceil(CHUNK_SIZE).max(1)
}

/// SHA-384 over the deterministic CBOR of the manifest core.
pub fn manifest_hash(m: &Json) -> Result<Vec<u8>> {
    Ok(crypto::fingerprint(&cbor::encode(&core_map(m)?)?))
}

/// Fresh manifest core for a file whose size and digest are known.
pub fn new_file(
    size: u64,
    digest: &str,
    name: &str,
    media_type: &str,
    expires_at: u64,
) -> Result<Json> {
    let chunks = chunks_for(size);
    if chunks > MAX_CHUNKS {
        bail!("attachment: file too large (limit 4 PiB)");
    }
    let mut m = json!({
        "file_id": hex(&crypto::random_vec(16)?), "file_key": hex(&crypto::random_vec(32)?),
        "nonce_prefix": hex(&crypto::random_vec(8)?), "chunk_size": CHUNK_SIZE, "chunk_count": chunks,
        "size": size, "digest": digest, "name": name, "media_type": media_type, "expires_at": expires_at,
    });
    // §10.3: pad the last chunk to a ladder bucket, always on. A tail
    // that already sits on a bucket (or is a full chunk) stays unpadded.
    #[cfg(feature = "spt1_1")]
    {
        let tail = size.saturating_sub(CHUNK_SIZE * (chunks - 1));
        if tail > 0 {
            let pad = crate::pad::attachment_pad_bucket(tail, CHUNK_SIZE);
            if pad > tail {
                m["padded_size"] = json!(CHUNK_SIZE * (chunks - 1) + pad);
            }
        }
    }
    let mh = manifest_hash(&m)?;
    m["manifest_hash"] = json!(hex(&mh));
    Ok(m)
}

/// (file key, nonce base, associated-data prefix, plaintext length) of one chunk.
type ChunkParams = (Vec<u8>, Vec<u8>, Vec<u8>, u64);

fn chunk_params(m: &Json, index: u64) -> Result<ChunkParams> {
    let count = ju(m, "chunk_count")?;
    let size = ju(m, "size")?;
    if index >= count {
        bail!("attachment: chunk index out of range");
    }
    let len = if index + 1 == count {
        // §10.3: with padded_size present, the last chunk binds (and
        // occupies) the padded length; full chunks are unchanged.
        match m.get("padded_size").and_then(Json::as_u64) {
            Some(p) => p - CHUNK_SIZE * index,
            None => size - CHUNK_SIZE * index,
        }
    } else {
        CHUNK_SIZE
    };
    let mut nonce = jhex(m, "nonce_prefix")?;
    nonce.extend_from_slice(&(index as u32).to_be_bytes());
    let aad = cbor::encode(&Value::Array(vec![
        Value::Text(AAD_LABEL.into()),
        Value::Uint(VERSION),
        Value::Bytes(jhex(m, "file_id")?),
        Value::Uint(index),
        Value::Uint(count),
        Value::Uint(len),
        Value::Bytes(manifest_hash(m)?),
    ]))?;
    Ok((jhex(m, "file_key")?, nonce, aad, len))
}

/// Encrypts chunk `index`; returns ciphertext ‖ tag. When the manifest
/// carries `padded_size` and this is the last chunk, the true tail is
/// extended with zero octets to the padded length (§10.3).
pub fn seal_chunk(m: &Json, index: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
    let (key, nonce, aad, len) = chunk_params(m, index)?;
    let count = ju(m, "chunk_count")?;
    let mut plain = plaintext.to_vec();
    if index + 1 == count && m.get("padded_size").and_then(Json::as_u64).is_some() {
        let tail = ju(m, "size")? - CHUNK_SIZE * index;
        if plain.len() as u64 != tail {
            bail!("attachment: chunk {index} must be {tail} bytes");
        }
        plain.resize(len as usize, 0);
    }
    if plain.len() as u64 != len {
        bail!("attachment: chunk {index} must be {len} bytes");
    }
    let (mut ct, tag) = crypto::aes_gcm_encrypt(&key, &nonce, &plain, &aad)?;
    ct.extend_from_slice(&tag);
    Ok(ct)
}

/// Verifies and decrypts chunk `index` (§14.6).
pub fn open_chunk(m: &Json, index: u64, sealed: &[u8]) -> Result<Vec<u8>> {
    let (key, nonce, aad, len) = chunk_params(m, index)?;
    if sealed.len() as u64 != len + 16 {
        bail!("attachment: chunk {index} has the wrong length");
    }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    crypto::aes_gcm_decrypt(&key, &nonce, ct, tag, &aad)
        .map_err(|_| Error::new("attachment: chunk failed authentication"))
}

/// §10.3: the plaintext of chunk `index` with the zero padding stripped
/// from the last chunk when the manifest carries `padded_size`. Full
/// chunks and unpadded manifests pass through unchanged.
pub fn true_chunk(m: &Json, index: u64, plain: Vec<u8>) -> Vec<u8> {
    let count = match ju(m, "chunk_count") {
        Ok(c) => c,
        Err(_) => return plain,
    };
    if index + 1 != count {
        return plain;
    }
    match (
        m.get("padded_size").and_then(Json::as_u64),
        ju(m, "size").ok(),
    ) {
        (_pad, Some(size)) => {
            let tail = size - CHUNK_SIZE * index;
            plain[..tail as usize].to_vec()
        }
        _ => plain,
    }
}

/// Peer-message attachment field (label 4): {0: manifest, 1: [locations]}.
pub fn encode_payload(m: &Json, locations: &Json) -> Result<Vec<u8>> {
    let Value::Map(mut pairs) = core_map(m)? else {
        unreachable!()
    };
    if let Some(t) = m
        .get("thumb")
        .and_then(Json::as_str)
        .filter(|t| !t.is_empty())
    {
        let t = unhex(t)?;
        if t.len() > MAX_THUMB {
            bail!("attachment: thumbnail larger than {MAX_THUMB} bytes");
        }
        pairs.push((Value::Uint(11), Value::Bytes(t)));
        pairs.push((Value::Uint(12), Value::Text(jtext(m, "thumb_type").into())));
    }
    for (l, k) in [(13, "duration_ms"), (14, "width"), (15, "height")] {
        if let Some(v) = m.get(k).and_then(Json::as_u64) {
            pairs.push((Value::Uint(l), Value::Uint(v)));
        }
    }
    if let Some(k) = m
        .get("kind")
        .and_then(Json::as_str)
        .filter(|k| !k.is_empty())
    {
        pairs.push((Value::Uint(16), Value::Text(k.into())));
    }
    if let Some(true) = m.get("sticker").and_then(Json::as_bool) {
        pairs.push((Value::Uint(17), Value::Uint(1)));
    }
    if let Some(k) = m
        .get("comp")
        .and_then(Json::as_str)
        .filter(|k| !k.is_empty())
    {
        pairs.push((Value::Uint(18), Value::Text(k.into())));
    }
    let mut locs = vec![];
    for l in locations
        .as_array()
        .ok_or_else(|| Error::new("attachment: locations must be a list"))?
    {
        let sid = jhex(l, "server_id")?;
        let tid = jhex(l, "transfer_id")?;
        if sid.len() != 48 || tid.len() != 16 {
            bail!("attachment: malformed location");
        }
        locs.push(Value::Map(vec![
            (Value::Uint(0), Value::Bytes(sid)),
            (Value::Uint(1), Value::Bytes(tid)),
        ]));
    }
    if locs.is_empty() {
        bail!("attachment: at least one location");
    }
    cbor::encode(&Value::Map(vec![
        (Value::Uint(0), Value::Map(pairs)),
        (Value::Uint(1), Value::Array(locs)),
    ]))
}

/// Parses and validates a received attachment field.
pub fn parse_payload(b: &[u8]) -> Result<Json> {
    let v = cbor::decode(b)?;
    let m = v
        .map_get_uint(0)
        .ok_or_else(|| Error::new("attachment: missing manifest"))?;
    let g = |l: u64| {
        m.map_get_uint(l)
            .ok_or_else(|| Error::new(format!("attachment: missing label {l}")))
    };
    if cbor::as_uint(g(0)?)? != VERSION {
        bail!("attachment: unsupported manifest version");
    }
    let mut out = json!({
        "file_id": hex(cbor::as_bytes(g(1)?)?), "file_key": hex(cbor::as_bytes(g(2)?)?),
        "nonce_prefix": hex(cbor::as_bytes(g(3)?)?), "chunk_size": cbor::as_uint(g(4)?)?,
        "chunk_count": cbor::as_uint(g(5)?)?, "size": cbor::as_uint(g(6)?)?,
        "digest": hex(cbor::as_bytes(g(7)?)?), "name": cbor::as_text(g(8)?)?,
        "media_type": cbor::as_text(g(9)?)?, "expires_at": cbor::as_uint(g(10)?)?,
    });
    // SPT/1.1 §10.3: padded_size (label 19), part of the hashed core.
    if let Some(p) = m.map_get_uint(19) {
        out["padded_size"] = json!(cbor::as_uint(p)?);
    }
    out["manifest_hash"] = json!(hex(&manifest_hash(&out)?)); // validates the core
    if let Some(t) = m.map_get_uint(11) {
        let t = cbor::as_bytes(t)?;
        if t.len() <= MAX_THUMB {
            out["thumb"] = json!(hex(t));
            out["thumb_type"] = json!(
                m.map_get_uint(12)
                    .map(cbor::as_text)
                    .transpose()?
                    .unwrap_or("")
            );
        }
    }
    for (l, k) in [(13, "duration_ms"), (14, "width"), (15, "height")] {
        if let Some(x) = m.map_get_uint(l) {
            out[k] = json!(cbor::as_uint(x)?);
        }
    }
    if let Some(k) = m.map_get_uint(16) {
        out["kind"] = json!(cbor::as_text(k)?);
    }
    if let Some(v) = m.map_get_uint(17) {
        if cbor::as_uint(v)? == 1 {
            out["sticker"] = json!(true);
        }
    }
    // Label 18: the stored byte stream is gzip-compressed (§14.2). The
    // digest and chunk contents describe the compressed bytes; the name
    // and media type describe the file after decompression. Presentation
    // area - it travels in the signed peer message, never in the hash.
    if let Some(k) = m.map_get_uint(18) {
        let k = cbor::as_text(k)?;
        if !k.is_empty() {
            out["comp"] = json!(k);
        }
    }
    let mut locs = vec![];
    for l in cbor::as_array(
        v.map_get_uint(1)
            .ok_or_else(|| Error::new("attachment: missing locations"))?,
    )? {
        locs.push(json!({
            "server_id": hex(cbor::as_bytes(l.map_get_uint(0).ok_or_else(|| Error::new("attachment: location"))?)?),
            "transfer_id": hex(cbor::as_bytes(l.map_get_uint(1).ok_or_else(|| Error::new("attachment: location"))?)?),
        }));
    }
    out["locations"] = json!(locs);
    Ok(out)
}

/// Incremental SHA-384 for whole-file digests.
#[derive(Default)]
pub struct FileHasher(Sha384);

impl FileHasher {
    pub fn update(&mut self, b: &[u8]) {
        self.0.update(b);
    }
    pub fn finish(self) -> Vec<u8> {
        self.0.finalize().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(bytes: &[u8]) -> Json {
        let d = hex(&crypto::fingerprint(bytes));
        new_file(
            bytes.len() as u64,
            &d,
            "clip.mp4",
            "video/mp4",
            1_800_000_000,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_multi_chunk() {
        let data: Vec<u8> = (0..(CHUNK_SIZE as usize * 2 + 777))
            .map(|i| (i % 251) as u8)
            .collect();
        let m = file(&data);
        assert_eq!(m["chunk_count"], 3);
        let mut out = vec![];
        for i in 0..3u64 {
            let s = (i * CHUNK_SIZE) as usize;
            let e = ((i + 1) * CHUNK_SIZE).min(data.len() as u64) as usize;
            let sealed = seal_chunk(&m, i, &data[s..e]).unwrap();
            out.extend(true_chunk(&m, i, open_chunk(&m, i, &sealed).unwrap()));
        }
        assert_eq!(out, data);
        // Empty files: one empty, authenticated chunk.
        let e = file(b"");
        assert_eq!(e["chunk_count"], 1);
        assert!(
            open_chunk(&e, 0, &seal_chunk(&e, 0, b"").unwrap())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn substitution_reorder_truncation_and_cross_file_fail() {
        let data = vec![7u8; CHUNK_SIZE as usize + 10];
        let m = file(&data);
        let c0 = seal_chunk(&m, 0, &data[..CHUNK_SIZE as usize]).unwrap();
        let c1 = seal_chunk(&m, 1, &data[CHUNK_SIZE as usize..]).unwrap();
        assert!(open_chunk(&m, 1, &c0).is_err(), "reorder");
        // Truncation: claim the file ended at chunk 0 (different count/size).
        let mut short = m.clone();
        short["size"] = json!(CHUNK_SIZE);
        short["chunk_count"] = json!(1);
        assert!(
            open_chunk(&short, 0, &c0).is_err(),
            "truncation changes the AAD"
        );
        // Cross-file: same key material but another file ID.
        let mut other = m.clone();
        other["file_id"] = json!(hex(&[9u8; 16]));
        assert!(open_chunk(&other, 1, &c1).is_err(), "cross-file mixing");
        // Renaming the file changes the manifest hash, so chunks no longer open.
        let mut renamed = m.clone();
        renamed["name"] = json!("evil.exe");
        assert!(open_chunk(&renamed, 0, &c0).is_err(), "manifest binding");
        let mut flipped = c1.clone();
        flipped[3] ^= 1;
        assert!(open_chunk(&m, 1, &flipped).is_err(), "tamper");
    }

    #[test]
    fn payload_round_trip_keeps_presentation_out_of_the_hash() {
        let m = file(b"hello");
        let mut with_thumb = m.clone();
        with_thumb["thumb"] = json!("ffd8ff00");
        with_thumb["thumb_type"] = json!("image/jpeg");
        with_thumb["duration_ms"] = json!(1500);
        let locs = json!([{ "server_id": hex(&[1; 48]), "transfer_id": hex(&[2; 16]) }]);
        let p = parse_payload(&encode_payload(&with_thumb, &locs).unwrap()).unwrap();
        assert_eq!(p["manifest_hash"], m["manifest_hash"]);
        assert_eq!(p["duration_ms"], 1500);
        assert_eq!(p["locations"][0]["transfer_id"], hex(&[2; 16]));
        let sealed = seal_chunk(&m, 0, b"hello").unwrap();
        // §10.3: the sealed chunk carries the padded tail; true_chunk
        // strips it back to the true tail.
        assert_eq!(
            true_chunk(&p, 0, open_chunk(&p, 0, &sealed).unwrap()),
            b"hello"
        );
        #[cfg(feature = "spt1_1")]
        assert!(
            open_chunk(&p, 0, &sealed).unwrap().len() > 5,
            "the last chunk is padded"
        );
    }
}
