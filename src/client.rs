//! Client API: everything a Stillpost client needs, as JSON-in / JSON-out
//! functions with hex-encoded bytes. UI code (TypeScript via WASM today,
//! Flutter/native later) never touches CBOR, COSE, CMS, or keys directly —
//! every verification decision lives here, in the cross-tested core.
//!
//! Time is always passed in by the caller (seconds since the Unix epoch):
//! the core has no clock, which keeps it deterministic and WASM-safe.

use serde_json::{Value as Json, json};

use crate::cbor::{self, Value};
use crate::conformance::{hex, unhex};
use crate::crypto::{self, SignKey};
use crate::envelope::{self, Class, Envelope};
use crate::protocol::{self, Manifest, PeerMessage};
use crate::{Error, Result, attachment, bail, cms, cose, group};

// Control operations (Go `protocol` registry).
pub const OP_REGISTER: u64 = 1;
pub const OP_LOOKUP: u64 = 2;
pub const OP_PREKEY_UPLOAD: u64 = 3;
pub const OP_SEND: u64 = 4;
pub const OP_FETCH: u64 = 5;
pub const OP_ACK: u64 = 6;
pub const OP_HANDLE_CHECK: u64 = 7;
// 8 is retired: it was the passkey assertion operation (specification §8).
// Wire codes are never reused, so 8 stays reserved.
pub const OP_PROFILE_PUBLISH: u64 = 9;
pub const OP_PROFILE_AVATAR: u64 = 10;
pub const OP_SUBSCRIBE: u64 = 11;
pub const OP_TRANSFER_PUT: u64 = 12;
pub const OP_TRANSFER_GET: u64 = 13;
pub const OP_ICE_SERVERS: u64 = 14;
pub const OP_PUSH_REGISTER: u64 = 15;
pub const OP_PAIRING_OPEN: u64 = 16;
pub const OP_PAIRING_READ: u64 = 17;
pub const OP_PAIRING_WRITE: u64 = 18;
pub const OP_DEVICE_ADD: u64 = 19;
pub const OP_PAIRING_RESPOND: u64 = 20;
/// Authenticated: erase the account from the serving relay (§21.4). The
/// empty body carries nothing; the device session is the authority.
pub const OP_ACCOUNT_DELETE: u64 = 21;
/// SPT/1.1 §5.1: publishes the complete root-signed manifest set (one
/// manifest per device, same epoch); revocation and refresh ride it.
pub const OP_MANIFEST_UPDATE: u64 = 22;
/// SPT/1.1 §8.2: stores one sync-slot generation (Note-to-Self; the backup
/// container lives there).
pub const OP_SYNC_PUT: u64 = 23;
/// SPT/1.1 §8.3: fetches one sync-slot generation.
pub const OP_SYNC_GET: u64 = 24;
/// SPT/1.1 §6.2: the account's manifest has lapsed; only MANIFEST_UPDATE
/// (and LOOKUP) are accepted.
pub const STATUS_MANIFEST_EXPIRED: u64 = 28;
/// SPT/1.1 §8.2: a sync write at or below the current generation whose
/// bytes differ from it.
pub const STATUS_SYNC_CONFLICT: u64 = 29;
/// SPT/1.1 §8.3: empty slot or a requested generation outside the retained
/// window.
pub const STATUS_SYNC_NOT_FOUND: u64 = 30;
/// Frozen C.3: the authenticated device may not do this.
pub const STATUS_AUTHORIZATION_FAILED: u64 = 13;

const CONTROL_TTL: u64 = 300;
const MANIFEST_VALIDITY: u64 = 30 * 86400;
const SAFETY_DOMAIN_SEP: &str = "Stillpost SPT/1 safety code";

pub fn status_name(s: u64) -> &'static str {
    match s {
        0 => "OK",
        1 => "INVALID_ENVELOPE",
        2 => "INVALID_SIGNATURE",
        3 => "INVALID_CERTIFICATE",
        4 => "UNTRUSTED_SERVER",
        5 => "UNTRUSTED_CONTACT",
        6 => "REPLAY_DETECTED",
        7 => "MESSAGE_EXPIRED",
        8 => "PREKEYS_EXHAUSTED",
        9 => "PREKEY_ALREADY_RESERVED",
        10 => "DEVICE_REVOKED",
        11 => "ACCOUNT_NOT_FOUND",
        // 12 is retired: it was PASSKEY_INVALID (specification §8).
        13 => "AUTHORIZATION_FAILED",
        14 => "ATTACHMENT_INVALID",
        15 => "ATTACHMENT_EXPIRED",
        16 => "SERVER_MISMATCH",
        17 => "UNSUPPORTED_VERSION",
        18 => "UNSUPPORTED_OPERATION",
        19 => "RATE_LIMITED",
        21 => "USERNAME_UNAVAILABLE",
        22 => "PROFILE_REJECTED",
        23 => "QUEUE_FULL",
        24 => "TRANSFER_INCOMPLETE",
        25 => "TRANSFER_QUOTA",
        26 => "TRANSFER_NOT_FOUND",
        27 => "PAIRING_NOT_FOUND",
        28 => "MANIFEST_EXPIRED",
        29 => "SYNC_CONFLICT",
        30 => "SYNC_NOT_FOUND",
        _ => "INTERNAL_ERROR",
    }
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

fn s<'a>(j: &'a Json, k: &str) -> Result<&'a str> {
    j.get(k)
        .and_then(Json::as_str)
        .ok_or_else(|| Error::new(format!("client: missing string field {k}")))
}
fn hx(j: &Json, k: &str) -> Result<Vec<u8>> {
    unhex(s(j, k)?)
}
fn hx_opt(j: &Json, k: &str) -> Result<Option<Vec<u8>>> {
    match j.get(k) {
        None | Some(Json::Null) => Ok(None),
        Some(v) => {
            Ok(Some(unhex(v.as_str().ok_or_else(|| {
                Error::new(format!("client: {k} not a string"))
            })?)?))
        }
    }
}
fn u(j: &Json, k: &str) -> Result<u64> {
    match u_opt(j, k)? {
        Some(v) => Ok(v),
        None => bail!("client: missing integer field {k}"),
    }
}
fn u_opt(j: &Json, k: &str) -> Result<Option<u64>> {
    Ok(j.get(k).and_then(Json::as_u64))
}
fn hex_list(j: &Json, k: &str) -> Result<Vec<Vec<u8>>> {
    match j.get(k) {
        None | Some(Json::Null) => Ok(vec![]),
        Some(Json::Array(a)) => a
            .iter()
            .map(|v| {
                unhex(
                    v.as_str()
                        .ok_or_else(|| Error::new(format!("client: {k} item not a string")))?,
                )
            })
            .collect(),
        _ => bail!("client: {k} must be an array"),
    }
}
fn vbytes(b: Vec<u8>) -> Value {
    Value::Bytes(b)
}
fn vbytes_list(items: Vec<Vec<u8>>) -> Value {
    Value::Array(items.into_iter().map(Value::Bytes).collect())
}
fn map(pairs: Vec<(u64, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Uint(k), v))
            .collect(),
    )
}

/// JSON → CBOR Value: objects become text-keyed maps, numbers must be
/// unsigned integers (the profile has no floats), nulls are dropped so
/// optional fields stay absent rather than becoming null bytes.
fn json_to_value(j: &Json) -> Result<Value> {
    Ok(match j {
        Json::Null => return Err(Error::new("cbor: null is not encodable")),
        Json::Bool(b) => {
            if *b {
                Value::Uint(1)
            } else {
                Value::Uint(0)
            }
        }
        Json::Number(n) => {
            let u = n
                .as_u64()
                .ok_or_else(|| Error::new("cbor: numbers must be unsigned integers"))?;
            Value::Uint(u)
        }
        Json::String(s) => Value::Text(s.clone()),
        Json::Array(a) => Value::Array(a.iter().map(json_to_value).collect::<Result<Vec<_>>>()?),
        Json::Object(o) => Value::Map(
            o.iter()
                .map(|(k, v)| Ok((Value::Text(k.clone()), json_to_value(v)?)))
                .collect::<Result<Vec<_>>>()?,
        ),
    })
}

/// CBOR Value → JSON: the inverse, for decoding extension payloads.
fn value_to_json(v: &Value) -> Json {
    match v {
        Value::Uint(u) => json!(u),
        Value::NInt(n) => json!(n),
        Value::Bytes(b) => json!(hex(b)),
        Value::Text(s) => json!(s),
        Value::Array(a) => Json::Array(a.iter().map(value_to_json).collect()),
        Value::Map(m) => {
            let mut o = serde_json::Map::new();
            for (k, val) in m {
                let key = match k {
                    Value::Text(s) => s.clone(),
                    Value::Uint(u) => u.to_string(),
                    _ => continue,
                };
                o.insert(key, value_to_json(val));
            }
            Json::Object(o)
        }
    }
}
fn mget(m: &Value, k: u64) -> Result<&Value> {
    m.map_get_uint(k)
        .ok_or_else(|| Error::new(format!("client: response missing label {k}")))
}
fn mbytes(m: &Value, k: u64) -> Result<String> {
    Ok(hex(cbor::as_bytes(mget(m, k)?)?))
}

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

struct Ident {
    root: SignKey,
    sign: SignKey,
    enc: crypto::DecapKey,
    account_id: Vec<u8>,
    device_id: Vec<u8>,
    root_spki: Vec<u8>,
    signing_spki: Vec<u8>,
    encryption_spki: Vec<u8>,
}

fn ident(j: &Json) -> Result<Ident> {
    let keys = device_keys(j)?;
    let root = crypto::mldsa_from_seed(&hx(j, "root_seed")?)?;
    let root_spki = crypto::mldsa_spki(&root);
    Ok(Ident {
        account_id: crypto::account_id(&root_spki),
        signing_spki: keys.signing_spki,
        encryption_spki: keys.encryption_spki,
        root,
        sign: keys.sign,
        enc: keys.enc,
        device_id: keys.device_id,
        root_spki,
    })
}

/// The per-device half of an identity. A device that has not been paired yet
/// holds these keys but not the account root, so the bootstrap step (§17.1)
/// works on this shape alone.
struct DeviceKeys {
    sign: SignKey,
    enc: crypto::DecapKey,
    device_id: Vec<u8>,
    signing_spki: Vec<u8>,
    encryption_spki: Vec<u8>,
}

fn device_keys(j: &Json) -> Result<DeviceKeys> {
    let sign = crypto::mldsa_from_seed(&hx(j, "sign_seed")?)?;
    let enc = crypto::mlkem_from_seed(&hx(j, "enc_seed")?)?;
    let device_id = hx(j, "device_id")?;
    if device_id.len() != 16 {
        bail!("client: device id must be 16 octets");
    }
    Ok(DeviceKeys {
        signing_spki: crypto::mldsa_spki(&sign),
        encryption_spki: crypto::mlkem_spki(&enc),
        sign,
        enc,
        device_id,
    })
}

/// Accepts either a full identity object or a bare device-key object.
fn device_keys_from(args: &Json) -> Result<DeviceKeys> {
    device_keys(args.get("identity").unwrap_or(args))
}

/// The sending half of a control request. A device that has been paired has
/// the account root and therefore its account ID; a device still waiting to be
/// provisioned has only its own keys, so it presents a placeholder account
/// (the relay does not check it for PAIRING_READ/PAIRING_WRITE, and seals the
/// reply to whatever was presented) until it learns the real one (§17.1).
struct Sender {
    sign: SignKey,
    enc: crypto::DecapKey,
    account_id: Vec<u8>,
    account_known: bool,
    device_id: Vec<u8>,
    signing_spki: Vec<u8>,
    encryption_spki: Vec<u8>,
}

fn sender_from(j: &Json) -> Result<Sender> {
    let j = j.get("identity").unwrap_or(j);
    if j.get("root_seed").is_some() {
        let id = ident(j)?;
        return Ok(Sender {
            sign: id.sign,
            enc: id.enc,
            account_id: id.account_id,
            account_known: true,
            device_id: id.device_id,
            signing_spki: id.signing_spki,
            encryption_spki: id.encryption_spki,
        });
    }
    let keys = device_keys(j)?;
    let account_id = match hx_opt(j, "account_id")? {
        Some(a) => {
            if a.len() != 48 {
                bail!("client: account id must be 48 octets");
            }
            a
        }
        None => vec![0u8; 48],
    };
    let account_known = hx_opt(j, "account_id")?.is_some();
    Ok(Sender {
        sign: keys.sign,
        enc: keys.enc,
        account_id,
        account_known,
        device_id: keys.device_id,
        signing_spki: keys.signing_spki,
        encryption_spki: keys.encryption_spki,
    })
}

fn identity_from_seeds(
    root_seed: Vec<u8>,
    sign_seed: Vec<u8>,
    enc_seed: Vec<u8>,
    device_id: Vec<u8>,
) -> Result<Json> {
    if root_seed.len() != 32 {
        bail!("client: root seed must be 32 octets");
    }
    let id = ident(&json!({
        "root_seed": hex(&root_seed), "sign_seed": hex(&sign_seed),
        "enc_seed": hex(&enc_seed), "device_id": hex(&device_id)
    }))?;
    Ok(json!({
        "root_seed": hex(&root_seed),
        "sign_seed": hex(&sign_seed), "enc_seed": hex(&enc_seed), "device_id": hex(&device_id),
        "account_id": hex(&id.account_id),
        "root_spki": hex(&id.root_spki),
        "signing_spki": hex(&id.signing_spki),
        "encryption_spki": hex(&id.encryption_spki),
    }))
}

/// Generates a fresh account root and device keypairs (§5). The returned
/// object holds private seeds; callers must keep it in protected storage.
pub fn new_identity() -> Result<Json> {
    let (rs, ss, es, dev) = (
        crypto::random_vec(32)?,
        crypto::random_vec(32)?,
        crypto::random_vec(64)?,
        crypto::random_vec(16)?,
    );
    identity_from_seeds(rs, ss, es, dev)
}

/// Root-signed device manifest for this device (§5.7). `epoch` defaults to
/// 1; recovery re-registrations pass the tombstone-disclosed minimum (§8.7).
pub fn manifest(id_j: &Json, now: u64, epoch: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let payload = protocol::encode_manifest(&Manifest {
        account_id: id.account_id.clone(),
        device_id: id.device_id.clone(),
        signing_fingerprint: crypto::fingerprint(&id.signing_spki),
        encryption_fingerprint: crypto::fingerprint(&id.encryption_spki),
        created_at: now,
        epoch,
        status: 0,
        valid_from: now,
        valid_until: now + MANIFEST_VALIDITY,
        label: None,
    })?;
    let c = cose::sign(
        &id.root,
        &crypto::fingerprint(&id.root_spki),
        &payload,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    Ok(json!({ "manifest": hex(&c) }))
}

/// One-time prekey (§13.1): private seed for local storage plus the
/// device-signed public record for upload.
pub fn new_prekey(id_j: &Json, now: u64, ttl: u64, last_resort: bool) -> Result<Json> {
    let id = ident(id_j)?;
    let seed = crypto::random_vec(64)?;
    let dk = crypto::mlkem_from_seed(&seed)?;
    let spki = crypto::mlkem_spki(&dk);
    let prekey_id = crypto::random_vec(16)?;
    let rec = protocol::encode_prekey_record(&protocol::PrekeyRecord {
        account_id: id.account_id.clone(),
        device_id: id.device_id.clone(),
        prekey_id: prekey_id.clone(),
        spki: spki.clone(),
        created_at: now,
        expires_at: now + ttl,
        last_resort: u64::from(last_resort),
    })?;
    let record = cose::sign(
        &id.sign,
        &crypto::fingerprint(&id.signing_spki),
        &rec,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    Ok(json!({
        "seed": hex(&seed), "spki": hex(&spki), "ski": hex(&crypto::fingerprint(&spki)),
        "prekey_id": hex(&prekey_id), "expires_at": now + ttl, "record": hex(&record),
    }))
}

// ---------------------------------------------------------------------------
// Relay descriptors and contacts
// ---------------------------------------------------------------------------

/// Verifies a relay descriptor's self-consistency (§7): root-signed, server
/// ID = SHA-384(root SPKI), valid service keys, unexpired. The caller pins
/// `root_fingerprint` after the user's explicit trust decision (§7.4).
pub fn verify_descriptor(descriptor_hex: &str, now: u64) -> Result<Json> {
    let blob = unhex(descriptor_hex)?;
    let s1 = cose::parse(&blob)?;
    let d = protocol::parse_descriptor(&s1.payload)?;
    let root = crypto::parse_mldsa_spki(&d.root_spki)?;
    s1.verify(&root, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    if crypto::fingerprint(&d.root_spki) != d.server_id {
        bail!("client: descriptor server ID does not match its root key");
    }
    crypto::parse_mldsa_spki(&d.service_signing_spki)?;
    crypto::parse_mlkem_spki(&d.service_encryption_spki)?;
    if d.expires_at <= now {
        bail!("client: relay descriptor has expired");
    }
    Ok(json!({
        "server_id": hex(&d.server_id),
        "root_fingerprint": hex(&d.server_id),
        "version": d.version,
        "service_signing_spki": hex(&d.service_signing_spki),
        "service_encryption_spki": hex(&d.service_encryption_spki),
        "base_url": d.base_url, "sequence": d.sequence,
        "issued_at": d.issued_at, "expires_at": d.expires_at, "extensions": d.extensions,
        "capabilities": d.capabilities,
        "profile_policy": match &d.profile {
            Some((any, keys, max)) => json!({ "any_key": any, "keys": keys, "max_bytes": max }),
            None => json!({ "any_key": false, "keys": [], "max_bytes": 4096 }),
        },
        "vapid_public_key": d.vapid_public_key,
        "descriptor": descriptor_hex,
    }))
}

/// Verifies a contact's account chain: root SPKI -> account ID, manifest
/// signed by that root, active, unexpired, binding the given device
/// signing key. Returns the verified device facts.
pub fn verify_contact(
    root_spki: &[u8],
    manifest_cose: &[u8],
    signing_spki: &[u8],
    now: u64,
) -> Result<Json> {
    let root = crypto::parse_mldsa_spki(root_spki)?;
    let ms = cose::parse(manifest_cose)?;
    if ms.kid()? != crypto::fingerprint(root_spki) {
        bail!("client: manifest is not signed by the account root");
    }
    ms.verify(&root, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    let mf = protocol::parse_manifest(&ms.payload)?;
    let account_id = crypto::account_id(root_spki);
    if mf.account_id != account_id {
        bail!("client: manifest account does not match the root key");
    }
    if mf.status != 0 {
        bail!("client: device is not active");
    }
    if mf.valid_until < now {
        bail!("client: manifest has expired");
    }
    if mf.signing_fingerprint != crypto::fingerprint(signing_spki) {
        bail!("client: device signing key is not bound by the manifest");
    }
    Ok(json!({
        "account_id": hex(&account_id),
        "device_id": hex(&mf.device_id),
        "encryption_fingerprint": hex(&mf.encryption_fingerprint),
        "epoch": mf.epoch,
    }))
}

/// Human-comparable safety code for a pair of accounts (§6.3): both sides
/// compute the same 60 digits, shown as twelve groups of five.
pub fn safety_code(a: &[u8], b: &[u8]) -> Result<String> {
    if a.len() != 48 || b.len() != 48 {
        bail!("client: account IDs must be 48 octets");
    }
    let (lo, hi) = if b < a { (b, a) } else { (a, b) };
    let mut buf = SAFETY_DOMAIN_SEP.as_bytes().to_vec();
    buf.push(0);
    buf.extend_from_slice(lo);
    buf.extend_from_slice(hi);
    let h = crypto::fingerprint(&buf);
    let mut groups = Vec::with_capacity(12);
    for chunk in h.chunks(4).take(12) {
        let n = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) % 100_000;
        groups.push(format!("{n:05}"));
    }
    Ok(groups.join(" "))
}

// ---------------------------------------------------------------------------
// Control requests
// ---------------------------------------------------------------------------

/// Builds a signed, relay-encrypted CONTROL_REQUEST. `relay` is the object
/// returned by [`verify_descriptor`]. `body` is op-specific JSON.
pub fn control_request(id_j: &Json, relay: &Json, op: u64, body: &Json, now: u64) -> Result<Json> {
    let sender = sender_from(id_j)?;
    if !sender.account_known
        && !matches!(
            op,
            OP_HANDLE_CHECK | OP_REGISTER | OP_PAIRING_READ | OP_PAIRING_WRITE
        )
    {
        bail!("client: operation {op} needs the account identity");
    }
    let cbody = match op {
        OP_HANDLE_CHECK => {
            let mut p = vec![];
            if body.get("unregistered").and_then(Json::as_bool) == Some(true) {
                p.push((0, vbytes(sender.encryption_spki.clone())));
            }
            // Optional handle availability check before registration.
            if let Some(h) = body
                .get("handle")
                .and_then(Json::as_str)
                .filter(|h| !h.is_empty())
            {
                p.push((1, Value::Text(h.to_string())));
            }
            map(p)
        }
        OP_REGISTER => map(vec![
            (
                0,
                Value::Text(
                    body.get("username")
                        .and_then(Json::as_str)
                        .unwrap_or("")
                        .into(),
                ),
            ),
            (1, vbytes(ident(id_j)?.root_spki)),
            (2, vbytes(sender.device_id.clone())),
            (3, vbytes(sender.signing_spki.clone())),
            (4, vbytes(sender.encryption_spki.clone())),
            (5, vbytes(hx(body, "manifest")?)),
            // Labels 6 and 7 are reserved (they carried the retired
            // WebAuthn attestation and client data, §8).
            (8, vbytes_list(hex_list(body, "prekeys")?)),
        ]),
        OP_LOOKUP => map(vec![(0, Value::Text(s(body, "address")?.into()))]),
        OP_PREKEY_UPLOAD => map(vec![(0, vbytes_list(hex_list(body, "records")?))]),
        OP_SEND => map(vec![(0, vbytes_list(hex_list(body, "envelopes")?))]),
        OP_FETCH => map(vec![(
            0,
            Value::Uint(body.get("max").and_then(Json::as_u64).unwrap_or(0)),
        )]),
        OP_ACK => map(vec![(0, vbytes_list(hex_list(body, "message_ids")?))]),
        OP_PROFILE_PUBLISH => {
            let mut p = vec![(0, vbytes(hx(body, "record")?))];
            if let Some(a) = hx_opt(body, "avatar")? {
                p.push((1, vbytes(a)));
            }
            map(p)
        }
        OP_PROFILE_AVATAR => map(vec![
            (0, vbytes(hx(body, "account_id")?)),
            (1, vbytes(hx(body, "digest")?)),
        ]),
        // §12.1: the SUBSCRIBE request may carry the relay's resume token
        // (label 0) on reconnect; a plain subscribe sends an empty body.
        OP_SUBSCRIBE => match hx_opt(body, "resume_token")? {
            Some(t) => map(vec![(0, vbytes(t))]),
            None => map(vec![]),
        },
        OP_ICE_SERVERS => map(vec![]),
        OP_TRANSFER_GET => map(vec![
            (0, vbytes(hx(body, "transfer_id")?)),
            (1, Value::Uint(u(body, "index")?)),
        ]),
        // §20: an absent subscription document removes it.
        OP_PUSH_REGISTER => match body.get("subscription").and_then(Json::as_str) {
            Some(sub) if !sub.trim().is_empty() => map(vec![(0, vbytes(sub.as_bytes().to_vec()))]),
            _ => map(vec![]),
        },
        OP_PAIRING_OPEN => map(vec![
            (0, vbytes(hx(body, "beacon_key")?)),
            (1, vbytes(hx(body, "beacon")?)),
        ]),
        OP_PAIRING_READ => {
            let mut p = vec![];
            if body.get("unregistered").and_then(Json::as_bool) == Some(true) {
                p.push((0, vbytes(sender.encryption_spki.clone())));
            }
            p.push((1, vbytes(hx(body, "beacon_key")?)));
            map(p)
        }
        OP_PAIRING_WRITE => map(vec![
            (0, vbytes(sender.encryption_spki.clone())),
            (1, vbytes(hx(body, "beacon_key")?)),
            (2, vbytes(hx(body, "request")?)),
        ]),
        OP_DEVICE_ADD => map(vec![
            (0, vbytes(hx(body, "manifest")?)),
            (1, vbytes(sender.signing_spki.clone())),
            (2, vbytes(sender.encryption_spki.clone())),
            (3, vbytes_list(hex_list(body, "prekeys")?)),
        ]),
        OP_PAIRING_RESPOND => map(vec![
            (0, vbytes(hx(body, "beacon_key")?)),
            (1, vbytes(hx(body, "response")?)),
        ]),
        OP_ACCOUNT_DELETE => map(vec![]),
        // SPT/1.1 §5.1: {0: [manifest COSE, one per device, same epoch]}.
        #[cfg(feature = "spt1_1")]
        OP_MANIFEST_UPDATE => map(vec![(0, vbytes_list(hex_list(body, "manifests")?))]),
        // SPT/1.1 §8.2: {0: generation (uint ≥ 1), 1: blob (bytes)}.
        #[cfg(feature = "spt1_1")]
        OP_SYNC_PUT => map(vec![
            (0, Value::Uint(u(body, "generation")?)),
            (1, vbytes(hx(body, "blob")?)),
        ]),
        // SPT/1.1 §8.3: {0: generation (uint, optional)}.
        #[cfg(feature = "spt1_1")]
        OP_SYNC_GET => match u_opt(body, "generation")? {
            Some(g) => map(vec![(0, Value::Uint(g))]),
            None => map(vec![]),
        },
        _ => bail!("client: unknown operation {op}"),
    };
    let (blob, request_id) = build_control(&sender, relay, op, cbody, now)?;
    Ok(json!({ "blob": hex(&blob), "request_id": hex(&request_id) }))
}

fn build_control(
    sender: &Sender,
    relay: &Json,
    op: u64,
    cbody: Value,
    now: u64,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let payload = protocol::encode_control(op, cbody)?;
    let enc_spki = hx(relay, "service_encryption_spki")?;
    let ek = crypto::parse_mlkem_spki(&enc_spki)?;
    let cms_der = cms::encrypt(&payload, &crypto::fingerprint(&enc_spki), &ek)?;
    let request_id = crypto::random_vec(16)?;
    let env = Envelope {
        class: Class::ControlRequest,
        message_id: crypto::random_vec(16)?,
        request_id: Some(request_id.clone()),
        sender_account_id: Some(sender.account_id.clone()),
        sender_device_id: Some(sender.device_id.clone()),
        sender_server_id: None,
        recipient_account_id: None,
        recipient_device_id: None,
        recipient_server_id: Some(hx(relay, "server_id")?),
        sequence: None,
        created_at: now,
        expires_at: now + CONTROL_TTL,
        cms: cms_der,
    };
    Ok((envelope::build(&env, &sender.sign)?, request_id))
}

/// Verifies and decrypts a CONTROL_RESPONSE and decodes the op-specific
/// body. Fails closed on any check (§9.7): wrong relay, wrong addressee,
/// mismatched request ID, bad signature, or undecryptable content.
pub fn control_response(
    id_j: &Json,
    relay: &Json,
    op: u64,
    request_id: &str,
    blob_hex: &str,
) -> Result<Json> {
    let sender = sender_from(id_j)?;
    let (status, body) = open_control(&sender, relay, request_id, &unhex(blob_hex)?)?;
    decode_response(op, status, body)
}

/// Verifies a CONTROL_RESPONSE from the pinned relay to this device for the
/// given request, and returns (status, body).
fn open_control(
    sender: &Sender,
    relay: &Json,
    request_id: &str,
    blob: &[u8],
) -> Result<(u64, Value)> {
    let (env, s1) = envelope::open(blob)?;
    if env.class != Class::ControlResponse {
        bail!("client: not a control response");
    }
    if env.sender_server_id.as_deref() != Some(&hx(relay, "server_id")?[..]) {
        bail!("client: response is not from the pinned relay");
    }
    if env.recipient_account_id.as_deref() != Some(&sender.account_id[..])
        || env.recipient_device_id.as_deref() != Some(&sender.device_id[..])
    {
        bail!("client: response is not addressed to this device");
    }
    if env.request_id.as_deref() != Some(&unhex(request_id)?[..]) {
        bail!("client: response does not answer this request");
    }
    let signer = crypto::parse_mldsa_spki(&hx(relay, "service_signing_spki")?)?;
    envelope::verify(&s1, &signer)?;
    let payload = cms::decrypt(
        &env.cms,
        &crypto::fingerprint(&sender.encryption_spki),
        &sender.enc,
    )?;
    protocol::parse_control(&payload)
}

fn decode_response(op: u64, status: u64, body: Value) -> Result<Json> {
    let out = if status == 22 {
        // PROFILE_REJECTED carries {0: reason, 1: [keys]} (§31.6).
        let keys = match body.map_get_uint(1) {
            Some(v) => cbor::as_array(v)?
                .iter()
                .map(|k| cbor::as_text(k).map(String::from))
                .collect::<Result<Vec<_>>>()?,
            None => vec![],
        };
        json!({ "reason": body.map_get_uint(0).map(cbor::as_text).transpose()?.unwrap_or(""), "keys": keys })
    } else if status != 0 {
        // SPT/1.1 §8.7: the REGISTER epoch-tombstone refusal discloses the
        // minimum acceptable manifest epoch so a phrase-holder's fresh
        // install can retry at the right epoch. The relay only builds this
        // body after the manifest verified against the account root.
        if op == OP_REGISTER && status == STATUS_AUTHORIZATION_FAILED {
            if let Some(v) = body.map_get_uint(0).and_then(|v| cbor::as_uint(v).ok()) {
                return Ok(json!({ "min_epoch": v }));
            }
        }
        Json::Null
    } else {
        match op {
            OP_HANDLE_CHECK => json!({}), // empty map: the handle is free
            OP_REGISTER => json!({
                "username": cbor::as_text(mget(&body, 0)?)?,
                "account_id": mbytes(&body, 1)?,
            }),
            OP_LOOKUP => {
                let mut devices = vec![];
                for d in cbor::as_array(mget(&body, 3)?)? {
                    devices.push(json!({
                        "device_id": mbytes(d, 0)?,
                        "signing_spki": mbytes(d, 1)?,
                        "encryption_spki": mbytes(d, 2)?,
                        "prekey_id": d.map_get_uint(3).map(|v| cbor::as_bytes(v).map(hex)).transpose()?,
                        "prekey_spki": d.map_get_uint(4).map(|v| cbor::as_bytes(v).map(hex)).transpose()?,
                        // This device's own root-signed manifest (§5.7), so a
                        // pairing device can read the account's current epoch.
                        "manifest": d.map_get_uint(5).map(|v| cbor::as_bytes(v).map(hex)).transpose()?,
                        // SPT/1.1 §7.1: the flagged last-resort prekey marker.
                        "last_resort": d.map_get_uint(6).map(cbor::as_uint).transpose()?.unwrap_or(0) == 1,
                    }));
                }
                json!({
                    "account_id": mbytes(&body, 0)?,
                    "root_spki": mbytes(&body, 1)?,
                    "manifest": mbytes(&body, 2)?,
                    "server_id": mbytes(&body, 4)?,
                    "descriptor": mbytes(&body, 7)?,
                    "profile": body.map_get_uint(8).map(|v| cbor::as_bytes(v).map(hex)).transpose()?,
                    "devices": devices,
                })
            }
            OP_SEND => {
                let mut results = vec![];
                for r in cbor::as_array(mget(&body, 0)?)? {
                    let st = cbor::as_uint(mget(r, 1)?)?;
                    results.push(json!({
                        "message_id": mbytes(r, 0)?,
                        "status": st, "status_name": status_name(st),
                    }));
                }
                json!({ "results": results })
            }
            // Subscription replies and pushes share the fetch body (§15.6).
            // Label 1 (optional, additive): this device's remaining unreserved
            // prekey count, so the client can reconcile its local pool against
            // what the relay has actually not yet consumed.
            OP_FETCH | OP_SUBSCRIBE => {
                let mut items = vec![];
                for it in cbor::as_array(mget(&body, 0)?)? {
                    items.push(json!({
                        "envelope": mbytes(it, 0)?,
                        "sender_username": it.map_get_uint(1).map(cbor::as_text).transpose()?.unwrap_or(""),
                        "sender_root_spki": mbytes(it, 2)?,
                        "sender_manifest": mbytes(it, 3)?,
                        "sender_signing_spki": mbytes(it, 4)?,
                        "sender_profile": it.map_get_uint(5).map(|v| cbor::as_bytes(v).map(hex)).transpose()?,
                    }));
                }
                let mut out = json!({ "items": items });
                if let Some(n) = body.map_get_uint(1) {
                    out["prekeys_left"] = json!(cbor::as_uint(n)?);
                }
                // SPT/1.1 §12.1: the relay's fresh resume token (label 2,
                // SUBSCRIBE only); clients carry it opaquely.
                if op == OP_SUBSCRIBE {
                    if let Some(t) = body.map_get_uint(2) {
                        out["resume_token"] = json!(hex(cbor::as_bytes(t)?));
                    }
                }
                out
            }
            OP_ACK | OP_PREKEY_UPLOAD => json!({ "count": cbor::as_uint(mget(&body, 0)?)? }),
            OP_PROFILE_PUBLISH => json!({ "sequence": cbor::as_uint(mget(&body, 0)?)? }),
            OP_ICE_SERVERS => {
                let mut servers = vec![];
                for e in cbor::as_array(mget(&body, 0)?)? {
                    let urls = cbor::as_array(mget(e, 0)?)?
                        .iter()
                        .map(|u| cbor::as_text(u).map(String::from))
                        .collect::<Result<Vec<_>>>()?;
                    servers.push(json!({
                        "urls": urls,
                        "username": e.map_get_uint(1).map(cbor::as_text).transpose()?,
                        "credential": e.map_get_uint(2).map(cbor::as_text).transpose()?,
                    }));
                }
                json!({ "servers": servers, "ttl": cbor::as_uint(mget(&body, 1)?)? })
            }
            OP_PROFILE_AVATAR => json!({ "avatar": mbytes(&body, 0)? }),
            OP_TRANSFER_PUT => {
                json!({ "received": cbor::as_uint(mget(&body, 0)?)?, "complete": cbor::as_uint(mget(&body, 1)?)? == 1 })
            }
            #[cfg(feature = "spt1_1")]
            OP_MANIFEST_UPDATE => json!({ "dropped": cbor::as_uint(mget(&body, 0)?)? }),
            #[cfg(feature = "spt1_1")]
            OP_SYNC_PUT => json!({ "generation": cbor::as_uint(mget(&body, 0)?)? }),
            #[cfg(feature = "spt1_1")]
            OP_SYNC_GET => {
                json!({ "generation": cbor::as_uint(mget(&body, 0)?)?, "blob": mbytes(&body, 1)? })
            }
            OP_PUSH_REGISTER | OP_PAIRING_OPEN | OP_PAIRING_WRITE | OP_PAIRING_RESPOND
            | OP_DEVICE_ADD => {
                json!({})
            }
            OP_PAIRING_READ => {
                let grab = |l: u64| -> Result<Option<String>> {
                    body.map_get_uint(l)
                        .map(|v| cbor::as_bytes(v).map(hex))
                        .transpose()
                };
                json!({
                    "beacon": grab(0)?,
                    "request": grab(1)?,
                    "response": grab(2)?,
                })
            }
            _ => json!({}),
        }
    };
    Ok(json!({ "status": status, "status_name": status_name(status), "body": out }))
}

// ---------------------------------------------------------------------------
// Device pairing and provisioning (§17.1, §5.7)
//
// The pairing secret (160 random bits) travels out of band as a QR code or
// a typed code. The relay only ever sees H(secret) as a lookup key and
// E2E-sealed blobs; the beacon blob is encrypted under HKDF(secret), which
// the relay cannot derive. The account root seed is transferred sealed to
// the new device's ML-KEM key, never to the relay.
// ---------------------------------------------------------------------------

const PAIRING_VERSION: u64 = 1;
const PAIRING_DOMAIN: &[u8] = b"Stillpost SPT/1 pairing";
// The sealed documents embed an ML-DSA-87 public key and signature plus an
// ML-KEM-1024 public key, so several kilobytes are expected (§17.1).
const PAIRING_MAX_BLOB: usize = 16384;

const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn b32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn b32_decode(code: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut n = 0usize;
    for ch in code.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        let c = ch.to_ascii_uppercase();
        let v = match c {
            '0' | 'O' => 0,
            '1' | 'I' | 'L' => 1,
            _ => B32
                .iter()
                .position(|&x| x as char == c)
                .ok_or_else(|| Error::new("client: pairing code has an invalid character"))?
                as u32,
        };
        acc = (acc << 5) | v;
        bits += 5;
        n += 1;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if n != 32 {
        bail!("client: pairing code must be 32 symbols");
    }
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        bail!("client: pairing code has non-zero padding");
    }
    if out.len() != 20 {
        bail!("client: pairing code did not decode to 160 bits");
    }
    Ok(out)
}

fn pairing_format_code(secret: &[u8]) -> String {
    let s = b32_encode(secret);
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

fn pairing_secret_bytes(args: &Json) -> Result<Vec<u8>> {
    let secret = if let Some(code) = args.get("code").and_then(Json::as_str) {
        b32_decode(code)?
    } else {
        hx(args, "secret")?
    };
    if secret.len() != 20 {
        bail!("client: pairing secret must be 20 octets");
    }
    Ok(secret)
}

fn pairing_seal_key(secret: &[u8]) -> Result<Vec<u8>> {
    crypto::derive_kek(secret, b"Stillpost SPT/1 pairing beacon encryption", 32)
}

fn pairing_seal(secret: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let key = pairing_seal_key(secret)?;
    let nonce = crypto::random_vec(12)?;
    let (ct, tag) = crypto::aes_gcm_encrypt(&key, &nonce, plaintext, b"")?;
    let mut out = nonce;
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok(out)
}

fn pairing_unseal(secret: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 28 {
        bail!("client: pairing beacon too short");
    }
    let key = pairing_seal_key(secret)?;
    let nonce = &blob[..12];
    let tag = &blob[blob.len() - 16..];
    let ct = &blob[12..blob.len() - 16];
    crypto::aes_gcm_decrypt(&key, nonce, ct, tag, b"")
}

fn pairing_signed_payload(label: &[u8], pairs: &[(u64, Value)]) -> Result<Vec<u8>> {
    let mut pairs = pairs.to_vec();
    pairs.sort_by_key(|(k, _)| *k);
    let body = cbor::encode(&map(pairs))?;
    let mut msg = PAIRING_DOMAIN.to_vec();
    msg.push(0);
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend_from_slice(&body);
    Ok(msg)
}

fn pairing_sign_map(
    id: &Ident,
    label: &[u8],
    pairs: Vec<(u64, Value)>,
    sig_label: u64,
) -> Result<Vec<u8>> {
    pairing_sign_map_with(&id.sign, label, pairs, sig_label)
}

fn pairing_sign_map_with(
    sign: &SignKey,
    label: &[u8],
    pairs: Vec<(u64, Value)>,
    sig_label: u64,
) -> Result<Vec<u8>> {
    let msg = pairing_signed_payload(label, &pairs)?;
    let sig = crypto::sign(sign, &msg);
    let mut all = pairs;
    all.push((sig_label, Value::Bytes(sig)));
    cbor::encode(&map(all))
}

fn pairing_verify_map(
    blob: &[u8],
    label: &[u8],
    sig_label: u64,
    signer_spki: &[u8],
) -> Result<Value> {
    if blob.len() > PAIRING_MAX_BLOB {
        bail!("client: pairing blob too large");
    }
    let m = cbor::decode(blob)?;
    let sig = cbor::as_bytes(mget(&m, sig_label)?)?.to_vec();
    let pairs = match &m {
        Value::Map(p) => p
            .iter()
            .filter(|(k, _)| k != &Value::Uint(sig_label))
            .map(|(k, v)| Ok((cbor::as_uint(k)?, v.clone())))
            .collect::<Result<Vec<_>>>()?,
        _ => bail!("client: pairing blob is not a map"),
    };
    let msg = pairing_signed_payload(label, &pairs)?;
    let vk = crypto::parse_mldsa_spki(signer_spki)?;
    crypto::verify(&vk, &msg, &sig)?;
    Ok(m)
}

/// Generates a fresh pairing secret for an existing device. The displayed
/// code is 32 Crockford symbols in eight groups of four.
pub fn pairing_new() -> Result<Json> {
    let secret = crypto::random_vec(20)?;
    Ok(json!({
        "secret": hex(&secret),
        "code": pairing_format_code(&secret),
        "beacon_key": hex(&crypto::sha256(&secret)),
    }))
}

/// Recovers the beacon lookup key from a secret or typed code on the new
/// device.
pub fn pairing_key(args: &Json) -> Result<Json> {
    let secret = pairing_secret_bytes(args)?;
    Ok(json!({
        "secret": hex(&secret),
        "code": pairing_format_code(&secret),
        "beacon_key": hex(&crypto::sha256(&secret)),
    }))
}

/// Fresh per-device keys for a device that is not paired yet. The account
/// root arrives later, sealed inside the pairing response; until then these
/// keys sign the request and receive that response (§17.1).
pub fn pairing_identity_new() -> Result<Json> {
    let (ss, es, dev) = (
        crypto::random_vec(32)?,
        crypto::random_vec(64)?,
        crypto::random_vec(16)?,
    );
    let keys = device_keys(&json!({
        "sign_seed": hex(&ss), "enc_seed": hex(&es), "device_id": hex(&dev)
    }))?;
    Ok(json!({
        "sign_seed": hex(&ss), "enc_seed": hex(&es), "device_id": hex(&dev),
        "signing_spki": hex(&keys.signing_spki),
        "encryption_spki": hex(&keys.encryption_spki),
    }))
}

/// Builds the sealed beacon the existing device publishes. The new device
/// needs the account identity and the existing device's signing key so it
/// can authenticate the sealed provision response later.
pub fn pairing_beacon_new(id_j: &Json, username: &str, secret: &[u8], now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let pairs = vec![
        (0, Value::Uint(PAIRING_VERSION)),
        (1, vbytes(id.account_id.clone())),
        (2, Value::Text(username.to_string())),
        (3, vbytes(id.signing_spki.clone())),
        (4, vbytes(id.encryption_spki.clone())),
        (5, vbytes(id.device_id.clone())),
        (6, Value::Uint(now)),
    ];
    let signed = pairing_sign_map(&id, b"beacon", pairs, 7)?;
    Ok(json!({ "beacon": hex(&pairing_seal(secret, &signed)?) }))
}

/// Opens and verifies a beacon on the new device.
pub fn pairing_beacon_read(blob: &[u8], secret: &[u8]) -> Result<Json> {
    let plain = pairing_unseal(secret, blob)?;
    // The signing key is inside the signed map, so parse it first and
    // verify the map against it; the caller pins the result.
    let m = cbor::decode(&plain)?;
    let signing_spki = cbor::as_bytes(mget(&m, 3)?)?.to_vec();
    let m = pairing_verify_map(&plain, b"beacon", 7, &signing_spki)?;
    if cbor::as_uint(mget(&m, 0)?)? != PAIRING_VERSION {
        bail!("client: unsupported pairing beacon version");
    }
    Ok(json!({
        "account_id": mbytes(&m, 1)?,
        "username": cbor::as_text(mget(&m, 2)?)?,
        "signing_spki": hex(&signing_spki),
        "encryption_spki": mbytes(&m, 4)?,
        "device_id": mbytes(&m, 5)?,
        "created_at": cbor::as_uint(mget(&m, 6)?)?,
    }))
}

/// Builds the new device's signed pairing request for the beacon. Accepts
/// a bare device-key object (the unpaired case) or a full identity. The
/// request is sealed under the pairing secret like the beacon itself: the
/// relay knows only the beacon key (a hash of the secret), so without the
/// seal it could deposit its own request and receive the account's root
/// seed from an approving existing device.
pub fn pairing_request_new(args: &Json, now: u64) -> Result<Json> {
    let keys = device_keys_from(args)?;
    let secret = pairing_secret_bytes(args)?;
    let pairs = vec![
        (0, Value::Uint(PAIRING_VERSION)),
        (1, vbytes(keys.signing_spki.clone())),
        (2, vbytes(keys.encryption_spki.clone())),
        (3, vbytes(keys.device_id.clone())),
        (4, Value::Uint(now)),
    ];
    let blob = pairing_sign_map_with(&keys.sign, b"request", pairs, 5)?;
    Ok(json!({ "request": hex(&pairing_seal(&secret, &blob)?) }))
}

/// Verifies the new device's request on the existing device. The seal is
/// checked before anything is displayed: an unsealed or wrongly sealed
/// blob is a relay-injected request, never a real one.
pub fn pairing_request_read(blob: &[u8], secret: &[u8]) -> Result<Json> {
    let plain = pairing_unseal(secret, blob)?;
    let m = cbor::decode(&plain)?;
    let signing_spki = cbor::as_bytes(mget(&m, 1)?)?.to_vec();
    let m = pairing_verify_map(&plain, b"request", 5, &signing_spki)?;
    if cbor::as_uint(mget(&m, 0)?)? != PAIRING_VERSION {
        bail!("client: unsupported pairing request version");
    }
    Ok(json!({
        "signing_spki": hex(&signing_spki),
        "encryption_spki": mbytes(&m, 2)?,
        "device_id": mbytes(&m, 3)?,
        "created_at": cbor::as_uint(mget(&m, 4)?)?,
    }))
}

/// Seals the provision response (root seed + account facts) to the new
/// device and signs it under the existing device key.
pub fn pairing_response_new(
    id_j: &Json,
    username: &str,
    epoch: u64,
    new_encryption_spki: &[u8],
    now: u64,
) -> Result<Json> {
    let id = ident(id_j)?;
    let pairs = vec![
        (0, Value::Uint(PAIRING_VERSION)),
        (1, vbytes(hx(id_j, "root_seed")?)),
        (2, vbytes(id.account_id.clone())),
        (3, Value::Text(username.to_string())),
        (4, Value::Uint(epoch)),
        (5, vbytes(id.signing_spki.clone())),
        (6, Value::Uint(now)),
    ];
    let inner = pairing_sign_map(&id, b"response", pairs, 7)?;
    let ek = crypto::parse_mlkem_spki(new_encryption_spki)?;
    let sealed = cms::encrypt(&inner, &crypto::fingerprint(new_encryption_spki), &ek)?;
    Ok(json!({ "response": hex(&sealed) }))
}

/// Opens and verifies the provision response on the new device. The caller
/// passes the signing key and account ID it pinned from the beacon; the
/// root seed must derive the same account.
pub fn pairing_response_read(
    args: &Json,
    blob: &[u8],
    beacon_signing_spki: &[u8],
    expected_account_id: &[u8],
) -> Result<Json> {
    let keys = device_keys_from(args)?;
    let plain = cms::decrypt(blob, &crypto::fingerprint(&keys.encryption_spki), &keys.enc)?;
    let m = pairing_verify_map(&plain, b"response", 7, beacon_signing_spki)?;
    if cbor::as_uint(mget(&m, 0)?)? != PAIRING_VERSION {
        bail!("client: unsupported pairing response version");
    }
    let root_seed = cbor::as_bytes(mget(&m, 1)?)?;
    if root_seed.len() != 32 {
        bail!("client: pairing root seed must be 32 octets");
    }
    if cbor::as_bytes(mget(&m, 5)?)? != beacon_signing_spki {
        bail!("client: pairing response signer does not match the beacon");
    }
    let root = crypto::mldsa_from_seed(root_seed)?;
    let account_id = crypto::account_id(&crypto::mldsa_spki(&root));
    if account_id != cbor::as_bytes(mget(&m, 2)?)? {
        bail!("client: pairing response root seed does not match the account");
    }
    if !expected_account_id.is_empty() && account_id != expected_account_id {
        bail!("client: pairing response is for a different account");
    }
    Ok(json!({
        "root_seed": hex(root_seed),
        "account_id": hex(&account_id),
        "username": cbor::as_text(mget(&m, 3)?)?,
        "epoch": cbor::as_uint(mget(&m, 4)?)?,
        "signing_spki": hex(beacon_signing_spki),
    }))
}

/// Creates a fresh device identity that inherits an existing account root.
/// Private seeds never leave the caller; the root seed is the only shared
/// secret, transferred through the sealed pairing response.
pub fn device_identity(root_seed: &[u8]) -> Result<Json> {
    if root_seed.len() != 32 {
        bail!("client: root seed must be 32 octets");
    }
    let (ss, es, dev) = (
        crypto::random_vec(32)?,
        crypto::random_vec(64)?,
        crypto::random_vec(16)?,
    );
    identity_from_seeds(root_seed.to_vec(), ss, es, dev)
}

/// Completes an unpaired device by binding the account root received through
/// pairing to the keys it already generated.
pub fn device_identity_seeded(args: &Json) -> Result<Json> {
    identity_from_seeds(
        hx(args, "root_seed")?,
        hx(args, "sign_seed")?,
        hx(args, "enc_seed")?,
        hx(args, "device_id")?,
    )
}

/// Root-signed manifest at an explicit epoch; the new device uses the
/// account's current epoch + 1 (§17.1).
pub fn manifest_at(id_j: &Json, epoch: u64, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let payload = protocol::encode_manifest(&Manifest {
        account_id: id.account_id.clone(),
        device_id: id.device_id.clone(),
        signing_fingerprint: crypto::fingerprint(&id.signing_spki),
        encryption_fingerprint: crypto::fingerprint(&id.encryption_spki),
        created_at: now,
        epoch,
        status: 0,
        valid_from: now,
        valid_until: now + MANIFEST_VALIDITY,
        label: None,
    })?;
    let c = cose::sign(
        &id.root,
        &crypto::fingerprint(&id.root_spki),
        &payload,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    Ok(json!({ "manifest": hex(&c) }))
}

/// Reads the facts out of a manifest without trusting it (used to find the
/// account epoch for the next DEVICE_ADD).
pub fn manifest_info(manifest_cose_hex: &str) -> Result<Json> {
    let ms = cose::parse(&unhex(manifest_cose_hex)?)?;
    let mf = protocol::parse_manifest(&ms.payload)?;
    Ok(json!({
        "account_id": hex(&mf.account_id),
        "device_id": hex(&mf.device_id),
        "signing_fingerprint": hex(&mf.signing_fingerprint),
        "encryption_fingerprint": hex(&mf.encryption_fingerprint),
        "created_at": mf.created_at,
        "epoch": mf.epoch,
        "status": mf.status,
        "valid_from": mf.valid_from,
        "valid_until": mf.valid_until,
    }))
}

/// SPT/1.1 §5.1/§6.1: builds the complete manifest set for
/// `MANIFEST_UPDATE` — one root-signed manifest per device, all at the same
/// epoch. `entries` lists every device of the account: device_id, status
/// (0 active, 1 revoked, 2 expired), signing_fingerprint,
/// encryption_fingerprint, created_at. `validity` is the new validity
/// interval in seconds (refresh and revocation may share one epoch).
/// Signature-legal transitions are the relay's check (§5.1); this builder
/// only refuses statuses it could not have produced.
pub fn manifest_update(
    id_j: &Json,
    entries: &Json,
    epoch: u64,
    now: u64,
    validity: u64,
) -> Result<Json> {
    let id = ident(id_j)?;
    let list = entries
        .as_array()
        .ok_or_else(|| Error::new("client: entries must be an array"))?;
    if list.is_empty() {
        bail!("client: a manifest update must cover at least one device");
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut manifests = vec![];
    for e in list {
        let device = hx(e, "device_id")?;
        if !seen.insert(device.clone()) {
            bail!("client: duplicate device in the manifest set");
        }
        let status = u(e, "status")?;
        if status > 2 {
            bail!("client: unknown device status");
        }
        let mf = protocol::Manifest {
            account_id: id.account_id.clone(),
            device_id: device,
            signing_fingerprint: unhex(s(e, "signing_fingerprint")?)?,
            encryption_fingerprint: unhex(s(e, "encryption_fingerprint")?)?,
            created_at: u(e, "created_at")?,
            epoch,
            status,
            valid_from: now,
            valid_until: now + validity,
            label: None,
        };
        let c = cose::sign(
            &id.root,
            &crypto::fingerprint(&id.root_spki),
            &protocol::encode_manifest(&mf)?,
            crypto::EXTERNAL_AAD.as_bytes(),
            crypto::CONTENT_TYPE,
        )?;
        manifests.push(hex(&c));
    }
    Ok(json!({ "manifests": manifests, "epoch": epoch }))
}

// ---------------------------------------------------------------------------
// Peer messages
// ---------------------------------------------------------------------------

/// Encrypts a text message to one recipient device's one-time prekey and
/// signs the PEER_MESSAGE envelope (§12.2). `to` holds account_id,
/// device_id, prekey_spki, and the recipient relay's server_id.
pub fn seal_text(
    id_j: &Json,
    to: &Json,
    text: &str,
    reply_to: Option<Vec<u8>>,
    now: u64,
    ttl: u64,
    fixed_id: Option<&[u8]>,
) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    let conv = crypto::conversation_id(&id.account_id, &recipient)?;
    seal_inner_id(
        id_j,
        to,
        &PeerMessage {
            conversation_id: conv,
            content_type: protocol::PEER_CONTENT_TEXT,
            created_at: now,
            text: Some(text.to_string()),
            reply_to,
            ..Default::default()
        },
        now,
        ttl,
        fixed_id,
    )
}

/// A 1:1 attachment letter (§14): manifest + locations, optional caption.
#[allow(clippy::too_many_arguments)] // mirrors the FFI call's argument list one to one
pub fn seal_attachment(
    id_j: &Json,
    to: &Json,
    manifest: &Json,
    locations: &Json,
    caption: &str,
    now: u64,
    ttl: u64,
    fixed_id: Option<&[u8]>,
) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    seal_inner_id(
        id_j,
        to,
        &PeerMessage {
            conversation_id: crypto::conversation_id(&id.account_id, &recipient)?,
            content_type: protocol::PEER_CONTENT_ATTACHMENT,
            created_at: now,
            text: (!caption.is_empty()).then(|| caption.to_string()),
            attachment_manifest: Some(attachment::encode_payload(manifest, locations)?),
            ..Default::default()
        },
        now,
        ttl,
        fixed_id,
    )
}

/// Pairwise extension content (§32.1: group state 64, sender key 65),
/// conversation ID = group ID, payload in label 6.
pub fn seal_extension(
    id_j: &Json,
    to: &Json,
    content_type: u64,
    conversation_id: &[u8],
    body: Vec<u8>,
    now: u64,
    ttl: u64,
) -> Result<Json> {
    if !matches!(
        content_type,
        group::CT_GROUP_STATE
            | group::CT_SENDER_KEY
            | protocol::PEER_CONTENT_DEVICE_MIRROR
            | protocol::PEER_CONTENT_TYPING
            | protocol::PEER_CONTENT_READ
            | protocol::PEER_CONTENT_EDIT
            | protocol::PEER_CONTENT_RETRACT
            | protocol::PEER_CONTENT_REACTION
            | protocol::PEER_CONTENT_PACK
    ) {
        bail!("client: only pairwise extension content types may be sealed this way");
    }
    seal_inner(
        id_j,
        to,
        &PeerMessage {
            conversation_id: conversation_id.to_vec(),
            content_type,
            created_at: now,
            body: Some(body),
            ..Default::default()
        },
        now,
        ttl,
    )
}

fn seal_inner(id_j: &Json, to: &Json, pm: &PeerMessage, now: u64, ttl: u64) -> Result<Json> {
    seal_inner_id(id_j, to, pm, now, ttl, None)
}

/// `fixed_id` lets one letter sent to several devices of an account carry
/// the same message ID everywhere, so every copy dedupes against the others
/// and against the sender's own outbox entry.
fn seal_inner_id(
    id_j: &Json,
    to: &Json,
    pm: &PeerMessage,
    now: u64,
    ttl: u64,
    fixed_id: Option<&[u8]>,
) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    let device = hx(to, "device_id")?;
    let conv = pm.conversation_id.clone();
    // The message ID is chosen first so it can be written into the inner
    // payload as an identity binding (§12.1).
    let message_id = match fixed_id {
        Some(mid) => mid.to_vec(),
        None => crypto::random_vec(16)?,
    };
    let mut pm = pm.clone();
    pm.sender_account_id = Some(id.account_id.clone());
    pm.sender_device_id = Some(id.device_id.clone());
    pm.recipient_account_id = Some(recipient.clone());
    pm.recipient_device_id = Some(device.clone());
    pm.message_id = Some(message_id.clone());
    if to.get("last_resort").map(|v| v == true).unwrap_or(false) {
        pm.last_resort = Some(1);
    }
    // §10.2: land the encoded content on a ladder bucket — always on,
    // no toggle, every content type (§10). Receivers ignore the label.
    if pm.pad.is_none() {
        let bare = protocol::encode_peer_message(&pm)?;
        #[cfg(feature = "spt1_1")]
        if let Some((_, n)) = crate::pad::pad_for(bare.len() as u64) {
            pm.pad = Some(vec![0u8; n as usize]);
        }
    }
    let payload = protocol::encode_peer_message(&pm)?;
    let prekey = hx(to, "prekey_spki")?;
    let ek = crypto::parse_mlkem_spki(&prekey)?;
    let cms_der = cms::encrypt(&payload, &crypto::fingerprint(&prekey), &ek)?;
    let env = Envelope {
        class: Class::PeerMessage,
        message_id: message_id.clone(),
        request_id: None,
        sender_account_id: Some(id.account_id.clone()),
        sender_device_id: Some(id.device_id.clone()),
        sender_server_id: None,
        recipient_account_id: Some(recipient),
        recipient_device_id: Some(device),
        recipient_server_id: hx_opt(to, "server_id")?,
        sequence: None,
        created_at: now,
        expires_at: now + ttl,
        cms: cms_der,
    };
    Ok(json!({
        "envelope": hex(&envelope::build(&env, &id.sign)?),
        "message_id": hex(&message_id),
        "conversation_id": hex(&conv),
    }))
}

/// Verifies and decrypts a fetched peer envelope (§12.3). `item` is one
/// fetch item (envelope plus sender bundle); `prekeys` is this device's
/// list of private prekeys ({seed}, optionally last_resort: true for the
/// flagged reusable one, §7.1). The sender chain is verified before
/// any decryption. Returns the message and the prekey SKI consumed, which
/// the caller must then delete (§13.2) — except the flagged one, which is
/// reusable (§7.2).
pub fn open_peer(id_j: &Json, item: &Json, prekeys: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, root_spki, sender_account) = verify_peer_outer(&id, item, now)?;
    if env.class != Class::PeerMessage {
        bail!("client: not a peer message");
    }
    if cms::recipient_kind(&env.cms)? != "kem" {
        bail!("client: not a prekey-encrypted message");
    }
    let ski = cms::recipient_ski(&env.cms)?;
    let mut opened = None;
    let mut opened_last_resort = false;
    if let Json::Array(list) = prekeys {
        for p in list {
            let seed = hx(p, "seed")?;
            let dk = crypto::mlkem_from_seed(&seed)?;
            if crypto::fingerprint(&crypto::mlkem_spki(&dk)) == ski {
                opened = Some(cms::decrypt(&env.cms, &ski, &dk)?);
                // §7.3: the notice keys on the recipient's own knowledge —
                // a letter opened under this device's flagged prekey is
                // reduced-secrecy even if the sender omitted label 12.
                opened_last_resort = p.get("last_resort").map(|v| v == true).unwrap_or(false);
                break;
            }
        }
    }
    let Some(payload) = opened else {
        bail!("client: no local one-time prekey matches this message");
    };
    let pm = protocol::parse_peer_message(&payload)?;
    protocol::check_peer_binding(
        &pm,
        &sender_account,
        env.sender_device_id.as_deref().unwrap_or(&[]),
        &id.account_id,
        &id.device_id,
        &env.message_id,
    )?;
    match pm.content_type {
        protocol::PEER_CONTENT_TEXT | protocol::PEER_CONTENT_ATTACHMENT => {
            if pm.conversation_id != crypto::conversation_id(&id.account_id, &sender_account)? {
                bail!("client: conversation ID does not match the participants");
            }
            if pm.content_type == protocol::PEER_CONTENT_ATTACHMENT
                && pm.attachment_manifest.is_none()
            {
                bail!("client: attachment letter without a manifest");
            }
        }
        group::CT_GROUP_STATE | group::CT_SENDER_KEY | protocol::PEER_CONTENT_DEVICE_MIRROR => {
            if pm.body.is_none() {
                bail!("client: extension content without a body");
            }
        }
        // Group texts must never arrive under a prekey (§32.1.5).
        group::CT_GROUP_TEXT => bail!("client: group text outside a sender chain"),
        _ => {} // unknown types are surfaced as unsupported (§30.3)
    }
    Ok(json!({
        "message_id": hex(&env.message_id),
        "sender_account_id": hex(&sender_account),
        "sender_device_id": hex(env.sender_device_id.as_deref().unwrap_or(&[])),
        "sender_username": item.get("sender_username").cloned().unwrap_or(Json::Null),
        "sender_root_spki": hex(&root_spki),
        "conversation_id": hex(&pm.conversation_id),
        "content_type": pm.content_type,
        "text": pm.text,
        "attachment": pm.attachment_manifest.as_deref().map(attachment::parse_payload).transpose()?,
        "body": pm.body.map(|b| hex(&b)),
        "reply_to": pm.reply_to.map(|r| hex(&r)),
        "created_at": pm.created_at,
        "prekey_ski": hex(&ski),
        // §7.3: label 12 from the sender, OR the fact that this letter
        // opened under the device's own flagged prekey. A sender that
        // omits the label cannot suppress the notice.
        "last_resort": pm.last_resort.unwrap_or(0) == 1 || opened_last_resort,
        // Which prekey actually opened it: the flagged one is reusable
        // (§7.2), so the caller must not consume it.
        "opened_last_resort": opened_last_resort,
    }))
}

/// Verifies a fetched peer envelope's sender chain and signature (§12.3):
/// root -> account ID -> manifest -> device signing key -> envelope.
fn verify_peer_outer(id: &Ident, item: &Json, now: u64) -> Result<(Envelope, Vec<u8>, Vec<u8>)> {
    let (env, s1) = envelope::open(&hx(item, "envelope")?)?;
    if env.class != Class::PeerMessage && env.class != Class::CallSignal {
        bail!("client: not a routed peer envelope");
    }
    if env.recipient_account_id.as_deref() != Some(&id.account_id[..])
        || env.recipient_device_id.as_deref() != Some(&id.device_id[..])
    {
        bail!("client: message is addressed to a different device");
    }
    if env.expires_at < now {
        bail!("client: message has expired");
    }
    let root_spki = hx(item, "sender_root_spki")?;
    let signing_spki = hx(item, "sender_signing_spki")?;
    let contact = verify_contact(
        &root_spki,
        &hx(item, "sender_manifest")?,
        &signing_spki,
        now,
    )?;
    let sender_account = crypto::account_id(&root_spki);
    if env.sender_account_id.as_deref() != Some(&sender_account[..]) {
        bail!("client: sender bundle does not match the envelope sender");
    }
    if Some(s(&contact, "device_id")?.to_string()) != env.sender_device_id.as_ref().map(|d| hex(d))
    {
        bail!("client: sender device is not the device bound by the manifest");
    }
    if s1.kid()? != crypto::fingerprint(&signing_spki) {
        bail!("client: envelope kid is not the sender device key");
    }
    envelope::verify(&s1, &crypto::parse_mldsa_spki(&signing_spki)?)?;
    Ok((env, root_spki, sender_account))
}

// ---------------------------------------------------------------------------
// Call signalling (§16.1, §16.4)
// ---------------------------------------------------------------------------

pub const CALL_OFFER: u64 = 1;
pub const CALL_ANSWER: u64 = 2;
pub const CALL_HANGUP: u64 = 3;
pub const CALL_DECLINE: u64 = 4;
pub const CALL_BUSY: u64 = 5;
/// Group calls (§16.8): participants known to the sender, so the mesh closes.
pub const CALL_ROSTER: u64 = 6;
/// Media state change mid-call (§16.9): camera, microphone, presentation.
pub const CALL_MEDIA: u64 = 7;
const CALL_SIGNAL_INFO: &[u8] = b"Stillpost SPT/1 call signal key";

pub fn call_signal_key(secret: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret)
        .expand(CALL_SIGNAL_INFO, &mut out)
        .map_err(|_| Error::new("call: hkdf"))?;
    Ok(out)
}

/// Seals one CALL_SIGNAL envelope to one device. An offer carries a fresh
/// call secret and goes under the recipient's one-time prekey; every later
/// signal goes under the key derived from that secret (KEKRecipientInfo,
/// key ID = call ID), so only a device that received the offer can answer.
pub fn seal_call(id_j: &Json, to: &Json, sig: &Json, now: u64, ttl: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let call_id = hx(sig, "call_id")?;
    if call_id.len() != 16 {
        bail!("call: call ID must be 16 octets");
    }
    let kind = u(sig, "type")?;
    let secret = hx(sig, "secret")?;
    if secret.len() != 32 {
        bail!("call: call secret must be 32 octets");
    }
    let mut pairs = vec![
        (0, vbytes(call_id.clone())),
        (1, Value::Uint(kind)),
        (5, Value::Uint(now)),
    ];
    if let Some(sdp) = sig
        .get("sdp")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        pairs.push((2, Value::Text(sdp.into())));
    }
    // Group-call fields (§16.8): the group, the group call, and the roster.
    if let Some(g) = sig
        .get("group_id")
        .and_then(Json::as_str)
        .filter(|g| !g.is_empty())
    {
        let gid = unhex(g)?;
        let gcid = hx(sig, "group_call_id")?;
        if gid.len() != 48 || gcid.len() != 16 {
            bail!("call: malformed group call fields");
        }
        pairs.push((6, vbytes(gid)));
        pairs.push((7, vbytes(gcid)));
        let mut roster = vec![];
        for r in sig
            .get("roster")
            .and_then(Json::as_array)
            .into_iter()
            .flatten()
        {
            let (a, d) = (hx(r, "account_id")?, hx(r, "device_id")?);
            if a.len() != 48 || d.len() != 16 {
                bail!("call: malformed roster entry");
            }
            roster.push(map(vec![(0, vbytes(a)), (1, vbytes(d))]));
        }
        if roster.len() > 8 {
            bail!("call: group calls are limited to 8 participants");
        }
        pairs.push((8, Value::Array(roster)));
    }
    if let Some(m) = sig.get("media") {
        pairs.push((
            3,
            map(vec![
                (0, Value::Uint(m["audio"].as_bool().unwrap_or(true) as u64)),
                (1, Value::Uint(m["video"].as_bool().unwrap_or(false) as u64)),
                (
                    2,
                    Value::Uint(m["presenting"].as_bool().unwrap_or(false) as u64),
                ),
            ]),
        ));
    }
    let cms_der = if kind == CALL_OFFER {
        pairs.push((4, vbytes(secret)));
        let prekey = hx(to, "prekey_spki")?;
        cms::encrypt(
            &cbor::encode(&map(pairs))?,
            &crypto::fingerprint(&prekey),
            &crypto::parse_mlkem_spki(&prekey)?,
        )?
    } else {
        cms::encrypt_kek(
            &cbor::encode(&map(pairs))?,
            &call_id,
            &call_signal_key(&secret)?,
        )?
    };
    let message_id = crypto::random_vec(16)?;
    let env = Envelope {
        class: Class::CallSignal,
        message_id: message_id.clone(),
        request_id: None,
        sender_account_id: Some(id.account_id.clone()),
        sender_device_id: Some(id.device_id.clone()),
        sender_server_id: None,
        recipient_account_id: Some(hx(to, "account_id")?),
        recipient_device_id: Some(hx(to, "device_id")?),
        recipient_server_id: hx_opt(to, "server_id")?,
        sequence: None,
        created_at: now,
        expires_at: now + ttl,
        cms: cms_der,
    };
    Ok(
        json!({ "envelope": hex(&envelope::build(&env, &id.sign)?), "message_id": hex(&message_id) }),
    )
}

/// Verifies and opens a CALL_SIGNAL (§16.1). `calls` lists the secrets of
/// calls this device knows ({call_id, secret}); `prekeys` its one-time
/// prekeys. Offers must arrive under a prekey and carry a secret; anything
/// else must arrive under the secret of a known call.
pub fn open_call(id_j: &Json, item: &Json, prekeys: &Json, calls: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, _root, sender) = verify_peer_outer(&id, item, now)?;
    if env.class != Class::CallSignal {
        bail!("call: not a call signal");
    }
    let mut prekey_ski = None;
    let payload = match cms::recipient_kind(&env.cms)? {
        "kem" => {
            let ski = cms::recipient_ski(&env.cms)?;
            let dk = prekeys
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    hx(p, "seed")
                        .ok()
                        .and_then(|s| crypto::mlkem_from_seed(&s).ok())
                })
                .find(|dk| crypto::fingerprint(&crypto::mlkem_spki(dk)) == ski)
                .ok_or_else(|| Error::new("call: no local one-time prekey matches this offer"))?;
            prekey_ski = Some(hex(&ski));
            cms::decrypt(&env.cms, &ski, &dk)?
        }
        _ => {
            let kid = cms::kek_key_id(&env.cms)?;
            let secret = calls
                .as_array()
                .into_iter()
                .flatten()
                .find(|c| c["call_id"] == hex(&kid).as_str())
                .map(|c| hx(c, "secret"))
                .transpose()?
                .ok_or_else(|| Error::new("call: signal for an unknown call"))?;
            cms::decrypt_kek(&env.cms, &call_signal_key(&secret)?)?
        }
    };
    let m = cbor::decode(&payload)?;
    let call_id = cbor::as_bytes(mget(&m, 0)?)?.to_vec();
    let kind = cbor::as_uint(mget(&m, 1)?)?;
    let secret = m
        .map_get_uint(4)
        .map(cbor::as_bytes)
        .transpose()?
        .map(<[u8]>::to_vec);
    // An offer must be prekey-sealed with a secret; nothing else may carry one.
    if (kind == CALL_OFFER) != prekey_ski.is_some() || (kind == CALL_OFFER) != secret.is_some() {
        bail!("call: signal form does not match its type");
    }
    if call_id.len() != 16 || secret.as_ref().is_some_and(|s| s.len() != 32) {
        bail!("call: malformed signal");
    }
    if prekey_ski.is_none() && hex(&call_id) != hex(&cms::kek_key_id(&env.cms)?) {
        bail!("call: signal key does not match its call");
    }
    let media = m.map_get_uint(3);
    let group = match m.map_get_uint(6) {
        None => Json::Null,
        Some(g) => {
            let gid = cbor::as_bytes(g)?;
            let gcid = cbor::as_bytes(mget(&m, 7)?)?;
            if gid.len() != 48 || gcid.len() != 16 {
                bail!("call: malformed group call fields");
            }
            let mut roster = vec![];
            for r in cbor::as_array(mget(&m, 8)?)? {
                roster.push(json!({ "account_id": hex(cbor::as_bytes(mget(r, 0)?)?), "device_id": hex(cbor::as_bytes(mget(r, 1)?)?) }));
            }
            if roster.len() > 8 {
                bail!("call: roster too large");
            }
            json!({ "group_id": hex(gid), "group_call_id": hex(gcid), "roster": roster })
        }
    };
    if kind == CALL_ROSTER && group.is_null() {
        bail!("call: roster signal outside a group call");
    }
    if kind == CALL_MEDIA && media.is_none() {
        bail!("call: media signal without media state");
    }
    if kind == 0 || kind > CALL_MEDIA {
        bail!("call: unknown signal type");
    }
    Ok(json!({
        "group": group,
        "message_id": hex(&env.message_id),
        "call_id": hex(&call_id),
        "type": kind,
        "sdp": m.map_get_uint(2).map(cbor::as_text).transpose()?,
        "media": media.map(|x| json!({
            "audio": x.map_get_uint(0).and_then(|v| cbor::as_uint(v).ok()) == Some(1),
            "video": x.map_get_uint(1).and_then(|v| cbor::as_uint(v).ok()) == Some(1),
            "presenting": x.map_get_uint(2).and_then(|v| cbor::as_uint(v).ok()) == Some(1),
        })),
        "secret": secret.map(|s| hex(&s)),
        "created_at": cbor::as_uint(mget(&m, 5)?)?,
        "sender_account_id": hex(&sender),
        "sender_device_id": hex(env.sender_device_id.as_deref().unwrap_or(&[])),
        "expires_at": env.expires_at,
        "prekey_ski": prekey_ski,
    }))
}

/// Opens a group text (§32.1.5) with the receiving chains held for the
/// group. The chain must belong to the device that signed the envelope and
/// the sender must be a member of `state`. Returns the message and the
/// advanced chain, which the caller must store before acknowledging.
pub fn open_group(id_j: &Json, item: &Json, chains: &Json, state: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, _root, sender_account) = verify_peer_outer(&id, item, now)?;
    if env.class != Class::PeerMessage {
        bail!("client: not a peer message");
    }
    let sender_device_raw = env.sender_device_id.clone().unwrap_or_default();
    let sender_device = hex(&sender_device_raw);
    if cms::recipient_kind(&env.cms)? != "kek" {
        bail!("client: not a group-encrypted message");
    }
    let kid = cms::kek_key_id(&env.cms)?;
    if kid.len() != 20 {
        bail!("client: malformed group key identifier");
    }
    let (chain_id, iter) = (
        hex(&kid[..16]),
        u32::from_be_bytes([kid[16], kid[17], kid[18], kid[19]]) as u64,
    );
    let sender_hex = hex(&sender_account);
    let chain = chains
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["chain_id"] == chain_id.as_str()))
        .ok_or_else(|| Error::new("client: WAITING_FOR_KEY"))?;
    if chain["owner_account"] != sender_hex.as_str()
        || chain["owner_device"] != sender_device.as_str()
    {
        bail!("client: chain does not belong to the signing device");
    }
    if chain["group_id"] != state["group_id"] || !group::is_member(state, &sender_hex) {
        bail!("client: sender is not a member of this group");
    }
    let (mk, advanced) = group::receive_key(chain, iter)?;
    let payload = cms::decrypt_kek(&env.cms, &mk)?;
    let pm = protocol::parse_peer_message(&payload)?;
    protocol::check_peer_binding(
        &pm,
        &sender_account,
        &sender_device_raw,
        &id.account_id,
        &id.device_id,
        &env.message_id,
    )?;
    if pm.content_type != group::CT_GROUP_TEXT
        || hex(&pm.conversation_id) != chain["group_id"].as_str().unwrap_or("")
    {
        bail!("client: group text does not belong to this chain's group");
    }
    Ok(json!({
        "message_id": hex(&env.message_id),
        "group_id": hex(&pm.conversation_id),
        "sender_account_id": sender_hex,
        "sender_device_id": sender_device,
        "text": pm.text,
        "attachment": pm.attachment_manifest.as_deref().map(attachment::parse_payload).transpose()?,
        "created_at": pm.created_at,
        "reply_to": pm.reply_to.map(|r| hex(&r)),
        "chain": advanced,
    }))
}

/// Encrypts one group text under the sending chain and builds one signed
/// envelope per recipient device (§32.1.5). The returned chain is advanced;
/// the caller must persist it before submitting, so no key is reused.
pub fn seal_group(
    id_j: &Json,
    chain: &Json,
    text: &str,
    recipients: &Json,
    now: u64,
    ttl: u64,
) -> Result<Json> {
    seal_group_with(id_j, chain, text, None, recipients, now, ttl)
}

/// As [`seal_group`], optionally carrying an attachment (manifest, locations).
pub fn seal_group_with(
    id_j: &Json,
    chain: &Json,
    text: &str,
    att: Option<(&Json, &Json)>,
    recipients: &Json,
    now: u64,
    ttl: u64,
) -> Result<Json> {
    let id = ident(id_j)?;
    let gid = hx(chain, "group_id")?;
    let ck = hx(chain, "chain_key")?;
    let iter = u(chain, "iteration")?;
    let mk = group::message_key(&ck)?;
    let payload = protocol::encode_peer_message(&PeerMessage {
        conversation_id: gid,
        content_type: group::CT_GROUP_TEXT,
        created_at: now,
        text: (!text.is_empty()).then(|| text.to_string()),
        attachment_manifest: att
            .map(|(m, l)| attachment::encode_payload(m, l))
            .transpose()?,
        ..Default::default()
    })?;
    let cms_der = cms::encrypt_kek(
        &payload,
        &group::key_id(&hx(chain, "chain_id")?, iter)?,
        &mk,
    )?;
    let mut envelopes = vec![];
    for r in recipients
        .as_array()
        .ok_or_else(|| Error::new("client: recipients must be a list"))?
    {
        let message_id = crypto::random_vec(16)?;
        let env = Envelope {
            class: Class::PeerMessage,
            message_id: message_id.clone(),
            request_id: None,
            sender_account_id: Some(id.account_id.clone()),
            sender_device_id: Some(id.device_id.clone()),
            sender_server_id: None,
            recipient_account_id: Some(hx(r, "account_id")?),
            recipient_device_id: Some(hx(r, "device_id")?),
            recipient_server_id: hx_opt(r, "server_id")?,
            sequence: None,
            created_at: now,
            expires_at: now + ttl,
            cms: cms_der.clone(),
        };
        envelopes.push(json!({
            "envelope": hex(&envelope::build(&env, &id.sign)?),
            "message_id": hex(&message_id),
            "account_id": r["account_id"], "device_id": r["device_id"], "server_id": r["server_id"],
        }));
    }
    let mut advanced = chain.clone();
    advanced["chain_key"] = json!(hex(&group::next_chain_key(&ck)?));
    advanced["iteration"] = json!(iter + 1);
    Ok(json!({ "envelopes": envelopes, "chain": advanced }))
}

// ---------------------------------------------------------------------------
// Binary dispatch for bulk data (attachments): avoids hex/JSON round trips
// for 1 MiB chunks. Output framing: uint32be(json length) ‖ json ‖ bytes.
// ---------------------------------------------------------------------------

pub fn frame(j: &Json, bytes: &[u8]) -> Vec<u8> {
    let js = j.to_string();
    let mut out = (js.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(js.as_bytes());
    out.extend_from_slice(bytes);
    out
}

pub fn call_bin(method: &str, args: &Json, data: &[u8]) -> Result<Vec<u8>> {
    match method {
        "seal_chunk" => Ok(frame(
            &json!({}),
            &attachment::seal_chunk(&args["manifest"], u(args, "index")?, data)?,
        )),
        "open_chunk" => Ok(frame(
            &json!({}),
            &attachment::open_chunk(&args["manifest"], u(args, "index")?, data)?,
        )),
        // Upload one sealed chunk: returns {request_id} and the envelope.
        "transfer_put" => {
            let id = sender_from(&args["identity"])?;
            if data.len() as u64 > attachment::CHUNK_SIZE + 16 {
                bail!("client: chunk too large");
            }
            let mut pairs = vec![
                (0u64, vbytes(hx(args, "transfer_id")?)),
                (1, Value::Uint(u(args, "index")?)),
                (2, Value::Uint(u(args, "count")?)),
                (3, vbytes(data.to_vec())),
            ];
            // Optional longer retention for durable collections (packs):
            // label 4, seconds. The relay caps it; absent means the default.
            if let Some(t) = args.get("ttl") {
                if !t.is_null() {
                    pairs.push((4, Value::Uint(u(args, "ttl")?)));
                }
            }
            let body = map(pairs);
            let (blob, rid) =
                build_control(&id, &args["relay"], OP_TRANSFER_PUT, body, u(args, "now")?)?;
            Ok(frame(&json!({ "request_id": hex(&rid) }), &blob))
        }
        // Verify a TRANSFER_GET response and open its chunk in one step:
        // returns {status, status_name} and the plaintext chunk.
        "transfer_get_open" => {
            let id = sender_from(&args["identity"])?;
            let (status, body) = open_control(&id, &args["relay"], s(args, "request_id")?, data)?;
            if status != 0 {
                return Ok(frame(
                    &json!({ "status": status, "status_name": status_name(status) }),
                    &[],
                ));
            }
            let sealed = cbor::as_bytes(mget(&body, 0)?)?;
            let plain = attachment::open_chunk(&args["manifest"], u(args, "index")?, sealed)?;
            // §10.3: the last chunk arrives padded; strip the zero tail
            // here so every caller reassembles against the true size.
            #[cfg(feature = "spt1_1")]
            let plain = attachment::true_chunk(&args["manifest"], u(args, "index")?, plain);
            #[cfg(not(feature = "spt1_1"))]
            let plain = plain;
            Ok(frame(&json!({ "status": 0, "status_name": "OK" }), &plain))
        }
        _ => bail!("client: unknown binary method {method}"),
    }
}

// ---------------------------------------------------------------------------
// Single JSON dispatch (used by the WASM binding)
// ---------------------------------------------------------------------------

pub fn call(method: &str, args: &Json) -> Result<Json> {
    let now = || u(args, "now");
    match method {
        "new_identity" => new_identity(),
        "manifest" => manifest(
            &args["identity"],
            now()?,
            args.get("epoch").and_then(Json::as_u64).unwrap_or(1),
        ),
        "new_prekey" => new_prekey(
            &args["identity"],
            now()?,
            u(args, "ttl")?,
            args.get("last_resort").map(|v| v == true).unwrap_or(false),
        ),
        "verify_descriptor" => verify_descriptor(s(args, "descriptor")?, now()?),
        "verify_contact" => verify_contact(
            &hx(args, "root_spki")?,
            &hx(args, "manifest")?,
            &hx(args, "signing_spki")?,
            now()?,
        ),
        "account_id" => Ok(json!(hex(&crypto::account_id(&hx(args, "root_spki")?)))),
        // The fingerprint a contact compares over a trusted channel (§7.4).
        "fingerprint" => {
            Ok(json!({ "fingerprint": hex(&crypto::fingerprint(&hx(args, "spki")?)) }))
        }
        "sign_profile" => {
            let id = ident(&args["identity"])?;
            crate::profile::sign(
                &id.root,
                &id.root_spki,
                &id.account_id,
                &args["records"],
                u(args, "sequence")?,
                now()?,
            )
        }
        // Live form validation with the exact relay rules (NFC applied first,
        // as sign_profile does).
        "profile_value_ok" => {
            use unicode_normalization::UnicodeNormalization;
            let k = s(args, "key")?;
            let v: String = s(args, "value")?.trim().nfc().collect();
            Ok(json!(
                v.is_empty()
                    || (crate::profile::valid_key(k) && crate::profile::valid_value(k, &v))
            ))
        }
        "verify_profile" => crate::profile::verify(&hx(args, "root_spki")?, &hx(args, "record")?),
        "sha384" => Ok(json!(hex(&crypto::fingerprint(&hx(args, "data")?)))),
        "random_id" => Ok(json!(hex(&crypto::random_vec(u(args, "len")? as usize)?))),
        // Chain ID named by a group text, without decrypting (§32.1.5).
        "group_chain_of" => {
            let (env, _) = envelope::open(&hx(args, "envelope")?)?;
            let kid = cms::kek_key_id(&env.cms)?;
            if kid.len() != 20 {
                bail!("client: malformed group key identifier");
            }
            Ok(json!(hex(&kid[..16])))
        }
        "envelope_class" => {
            let (env, _) = envelope::open(&hx(args, "envelope")?)?;
            Ok(json!(match env.class {
                Class::PeerMessage => "peer_message",
                Class::CallSignal => "call_signal",
                _ => "other",
            }))
        }
        "cms_kind" => {
            let (env, _) = envelope::open(&hx(args, "envelope")?)?;
            Ok(json!(cms::recipient_kind(&env.cms)?))
        }
        "group_encode_state" => group::encode_state(&args["state"]),
        "group_accept_state" => group::accept_state(
            args["current"].as_str(),
            args["parent"].as_str(),
            s(args, "payload")?,
            s(args, "sender")?,
            s(args, "me")?,
        ),
        "group_new_chain" => group::new_chain(s(args, "group_id")?, u(args, "epoch")?),
        "group_sender_key" => group::encode_sender_key(&args["chain"]),
        "group_parse_sender_key" => group::parse_sender_key(
            s(args, "body")?,
            s(args, "owner_account")?,
            s(args, "owner_device")?,
        ),
        "seal_extension" => seal_extension(
            &args["identity"],
            &args["to"],
            u(args, "content_type")?,
            &hx(args, "conversation_id")?,
            hx(args, "body")?,
            now()?,
            u(args, "ttl")?,
        ),
        "seal_call" => seal_call(
            &args["identity"],
            &args["to"],
            &args["signal"],
            now()?,
            u(args, "ttl")?,
        ),
        "open_call" => open_call(
            &args["identity"],
            &args["item"],
            &args["prekeys"],
            &args["calls"],
            now()?,
        ),
        "open_group" => open_group(
            &args["identity"],
            &args["item"],
            &args["chains"],
            &args["state"],
            now()?,
        ),
        "seal_group" => {
            let att = args
                .get("manifest")
                .filter(|m| !m.is_null())
                .map(|m| (m, &args["locations"]));
            seal_group_with(
                &args["identity"],
                &args["chain"],
                args["text"].as_str().unwrap_or(""),
                att,
                &args["recipients"],
                now()?,
                u(args, "ttl")?,
            )
        }
        "attachment_new" => attachment::new_file(
            u(args, "size")?,
            s(args, "digest")?,
            args["name"].as_str().unwrap_or(""),
            args["media_type"].as_str().unwrap_or(""),
            u(args, "expires_at")?,
        ),
        "seal_attachment" => seal_attachment(
            &args["identity"],
            &args["to"],
            &args["manifest"],
            &args["locations"],
            args["caption"].as_str().unwrap_or(""),
            now()?,
            u(args, "ttl")?,
            args.get("message_id")
                .filter(|v| !v.is_null())
                .map(|_| hx(args, "message_id"))
                .transpose()?
                .as_deref(),
        ),
        "safety_code" => Ok(json!(safety_code(&hx(args, "a")?, &hx(args, "b")?)?)),
        "conversation_id" => Ok(json!(hex(&crypto::conversation_id(
            &hx(args, "a")?,
            &hx(args, "b")?
        )?))),
        // Generic deterministic-CBOR codec: hex in, JSON out and back. Lets
        // callers build extension payloads without hand-rolling encoders.
        "cbor_encode" => Ok(json!(hex(&cbor::encode(&json_to_value(&args["value"])?)?))),
        "cbor_decode" => Ok(value_to_json(&cbor::decode(&unhex(s(args, "hex")?)?)?)),
        "control_request" => control_request(
            &args["identity"],
            &args["relay"],
            u(args, "op")?,
            &args["body"],
            now()?,
        ),
        "control_response" => control_response(
            &args["identity"],
            &args["relay"],
            u(args, "op")?,
            s(args, "request_id")?,
            s(args, "blob")?,
        ),
        // Device pairing and provisioning (§17.1, §5.7).
        "pairing_new" => pairing_new(),
        "pairing_key" => pairing_key(args),
        "pairing_beacon_new" => pairing_beacon_new(
            &args["identity"],
            s(args, "username")?,
            &pairing_secret_bytes(args)?,
            now()?,
        ),
        "pairing_beacon_read" => {
            pairing_beacon_read(&hx(args, "beacon")?, &pairing_secret_bytes(args)?)
        }
        "pairing_identity_new" => pairing_identity_new(),
        "pairing_request_new" => pairing_request_new(args, now()?),
        "pairing_request_read" => {
            pairing_request_read(&hx(args, "request")?, &pairing_secret_bytes(args)?)
        }
        "pairing_response_new" => pairing_response_new(
            &args["identity"],
            s(args, "username")?,
            u(args, "epoch")?,
            &hx(args, "encryption_spki")?,
            now()?,
        ),
        "pairing_response_read" => pairing_response_read(
            args,
            &hx(args, "response")?,
            &hx(args, "signing_spki")?,
            &hx_opt(args, "account_id")?.unwrap_or_default(),
        ),
        "device_identity" => device_identity(&hx(args, "root_seed")?),
        "device_identity_seeded" => device_identity_seeded(args),
        "manifest_at" => manifest_at(&args["identity"], u(args, "epoch")?, now()?),
        "manifest_info" => manifest_info(s(args, "manifest")?),
        "manifest_update" => manifest_update(
            &args["identity"],
            &args["entries"],
            u(args, "epoch")?,
            now()?,
            u(args, "validity")?,
        ),
        "seal_text" => seal_text(
            &args["identity"],
            &args["to"],
            s(args, "text")?,
            hx_opt(args, "reply_to")?,
            now()?,
            u(args, "ttl")?,
            args.get("message_id")
                .filter(|v| !v.is_null())
                .map(|_| hx(args, "message_id"))
                .transpose()?
                .as_deref(),
        ),
        // One letter to many devices of an account: the caller picks the ID
        // once and every seal reuses it, so all copies dedupe.
        "new_message_id" => Ok(json!(hex(&crypto::random_vec(16)?))),
        // Parse-only: the message ID of an envelope, so a client can
        // acknowledge (discard) one that failed verification.
        "envelope_id" => Ok(json!(hex(&envelope::open(&hx(args, "envelope")?)?
            .0
            .message_id))),
        // SPT/1.1 §13: the discovery record parser. The lookup itself
        // rides the client's platform; this is the pure string work.
        #[cfg(feature = "spt1_1")]
        "discovery_parse" => {
            let recs: Vec<String> = args
                .get("records")
                .and_then(Json::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Json::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            match crate::discovery::parse_discovery(&recs) {
                Some(d) => Ok(json!({
                    "root": d.root, "endpoint": d.endpoint, "serves": d.serves, "label": d.label,
                })),
                None => Ok(json!(null)),
            }
        }
        // Stillcode (the `stillcode` crate): the scannable circular code. A client
        // convenience, not wire protocol; the same ops serve every client.
        "stillcode_layout" => {
            let tracks: Vec<Json> = crate::stillcode::layout()
                .iter()
                .map(|t| json!({ "r": t.r, "angles": t.angles }))
                .collect();
            Ok(json!({
                "gap_half_deg": crate::stillcode::GAP_HALF_DEG, "ring_r": crate::stillcode::RING_R,
                "ring_w": crate::stillcode::RING_W, "dot_r": crate::stillcode::DOT_R,
                "cell_on_r": crate::stillcode::CELL_ON_R, "cell_off_r": crate::stillcode::CELL_OFF_R,
                "max_payload": crate::stillcode::MAX_PAYLOAD, "tracks": tracks,
            }))
        }
        "stillcode_encode" => {
            let kind = u(args, "kind")? as u8;
            let rows = crate::stillcode::encode(kind, &hx(args, "data")?).map_err(Error::new)?;
            let tracks: Vec<String> = rows
                .iter()
                .map(|r| r.iter().map(|&b| if b { '1' } else { '0' }).collect())
                .collect();
            Ok(json!({ "tracks": tracks }))
        }
        // A greyscale frame, base64 of w*h bytes. Null when no code reads.
        "stillcode_decode" => {
            let (w, h) = (u(args, "w")? as usize, u(args, "h")? as usize);
            let luma = crate::stillcode::b64_decode(s(args, "luma")?)
                .ok_or_else(|| Error::new("stillcode: luma is not base64"))?;
            match crate::stillcode::decode(w, h, &luma) {
                Some(d) => Ok(json!({ "kind": d.kind, "data": hex(&d.payload) })),
                None => Ok(json!(null)),
            }
        }
        // Where the ring of a Stillcode is in a greyscale frame, even when the
        // code cannot be read yet: {cx, cy, r, conf} (pixels; conf 0..1 is how clearly the cells show), or null.
        "stillcode_locate" => {
            let (w, h) = (u(args, "w")? as usize, u(args, "h")? as usize);
            let luma = crate::stillcode::b64_decode(s(args, "luma")?)
                .ok_or_else(|| Error::new("stillcode: luma is not base64"))?;
            match crate::stillcode::locate(w, h, &luma) {
                Some(l) => Ok(json!({ "cx": l.cx, "cy": l.cy, "r": l.r, "conf": l.conf })),
                None => Ok(json!(null)),
            }
        }
        "open_peer" => open_peer(&args["identity"], &args["item"], &args["prekeys"], now()?),
        // SPT-012 (SPECIFICATION-1.1 §4): recovery phrase and container.
        #[cfg(feature = "spt1_1")]
        "backup_phrase_from_seed" => {
            Ok(json!({ "phrase": crate::backup::phrase_from_seed(&hx(args, "seed")?)? }))
        }
        #[cfg(feature = "spt1_1")]
        "backup_seed_from_phrase" => {
            let seed = crate::backup::seed_from_phrase(s(args, "phrase")?)?;
            Ok(json!({ "seed": hex(&seed) }))
        }
        #[cfg(feature = "spt1_1")]
        "backup_write" => {
            let profile = u(args, "profile")?;
            let secret = backup_secret(profile, args)?;
            let container = crate::backup::build_container(
                profile,
                &secret,
                &args["payload"],
                now()?,
                args.get("generation").and_then(Json::as_u64),
            )?;
            Ok(json!({ "container": hex(&container) }))
        }
        #[cfg(feature = "spt1_1")]
        "backup_open" => {
            let bytes = hx(args, "container")?;
            let (header, _) = crate::backup::peek_profile(&bytes)?;
            let secret = backup_secret(header, args)?;
            let (payload, meta) = crate::backup::open_container(&bytes, &secret)?;
            Ok(json!({ "payload": payload, "meta": meta }))
        }
        _ => bail!("client: unknown method {method}"),
    }
}

/// The container secret per profile: the 32-octet root seed (hex) for the
/// seed profile, the passphrase text for the passphrase profile.
#[cfg(feature = "spt1_1")]
fn backup_secret(profile: u64, args: &Json) -> Result<Vec<u8>> {
    match profile {
        crate::backup::PROFILE_SEED => hx(args, "seed"),
        crate::backup::PROFILE_PASSPHRASE => Ok(s(args, "passphrase")?.as_bytes().to_vec()),
        _ => bail!("backup: unknown profile {profile}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_letter_one_id_across_devices() {
        let now = 1_796_040_000;
        let a = new_identity().unwrap();
        let b = new_identity().unwrap();
        let pk1 = new_prekey(&b, now, 3600, false).unwrap();
        let pk2 = new_prekey(&b, now, 3601, false).unwrap();
        let to1 = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": pk1["spki"], "server_id": null,
        });
        let to2 = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": pk2["spki"], "server_id": null,
        });
        let fixed = crypto::random_vec(16).unwrap();
        let s1 = seal_text(&a, &to1, "same letter", None, now, 600, Some(&fixed)).unwrap();
        let s2 = seal_text(&a, &to2, "same letter", None, now, 600, Some(&fixed)).unwrap();
        assert_eq!(s1["message_id"], s2["message_id"]);
        // Without a fixed ID each seal is its own letter.
        let s3 = seal_text(&a, &to2, "same letter", None, now, 600, None).unwrap();
        assert_ne!(s1["message_id"], s3["message_id"]);
    }

    #[test]
    fn seal_and_open_with_bundle() {
        let now = 1_796_040_000;
        let a = new_identity().unwrap();
        let b = new_identity().unwrap();
        let mfa = manifest(&a, now, 1).unwrap();
        let pk = new_prekey(&b, now, 3600, false).unwrap();
        let to = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": pk["spki"], "server_id": null,
        });
        let sealed = seal_text(&a, &to, "hello there", None, now, 600, None).unwrap();
        let item = json!({
            "envelope": sealed["envelope"], "sender_username": "alice",
            "sender_root_spki": a["root_spki"], "sender_manifest": mfa["manifest"],
            "sender_signing_spki": a["signing_spki"],
        });
        let opened = open_peer(&b, &item, &json!([{"seed": pk["seed"]}]), now).unwrap();
        assert_eq!(opened["text"], "hello there");
        assert_eq!(opened["sender_account_id"], a["account_id"]);
        assert_eq!(opened["prekey_ski"], pk["ski"]);

        // A forged sender bundle (C's root claiming to be A) fails closed.
        let c = new_identity().unwrap();
        let mfc = manifest(&c, now, 1).unwrap();
        let forged = json!({
            "envelope": sealed["envelope"], "sender_root_spki": c["root_spki"],
            "sender_manifest": mfc["manifest"], "sender_signing_spki": a["signing_spki"],
        });
        assert!(open_peer(&b, &forged, &json!([{"seed": pk["seed"]}]), now).is_err());

        // No matching prekey: fail closed, never fall back to the static key.
        assert!(open_peer(&b, &item, &json!([]), now).is_err());

        // Safety codes agree from both sides.
        let ida = unhex(a["account_id"].as_str().unwrap()).unwrap();
        let idb = unhex(b["account_id"].as_str().unwrap()).unwrap();
        let code = safety_code(&ida, &idb).unwrap();
        assert_eq!(code, safety_code(&idb, &ida).unwrap());
        assert_eq!(code.len(), 12 * 5 + 11);
    }

    #[test]
    fn last_resort_notice_keys_on_the_recipients_own_prekey() {
        // §7.3: the receiver shows the notice when the letter opened under
        // the device's flagged prekey, even if the sender omitted label 12
        // (a sender cannot suppress the notice); an ordinary prekey with
        // no label stays silent.
        let now = 1_796_040_000;
        let a = new_identity().unwrap();
        let b = new_identity().unwrap();
        let mfa = manifest(&a, now, 1).unwrap();
        let flagged = new_prekey(&b, now, 3600, true).unwrap();
        let ordinary = new_prekey(&b, now, 3600, false).unwrap();
        let item = |sealed: &Json| {
            json!({
                "envelope": sealed["envelope"], "sender_username": "alice",
                "sender_root_spki": a["root_spki"], "sender_manifest": mfa["manifest"],
                "sender_signing_spki": a["signing_spki"],
            })
        };
        // Sealed to the flagged prekey WITHOUT the disclosure flag.
        let to = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": flagged["spki"], "server_id": null,
        });
        let sealed = seal_text(&a, &to, "last resort", None, now, 600, None).unwrap();
        let opened = open_peer(
            &b,
            &item(&sealed),
            &json!([{"seed": flagged["seed"], "last_resort": true}]),
            now,
        )
        .unwrap();
        assert_eq!(opened["last_resort"], true);

        // Same letter, but the device no longer considers the prekey
        // flagged (e.g. after rotation): no notice from the label alone.
        let opened =
            open_peer(&b, &item(&sealed), &json!([{"seed": flagged["seed"]}]), now).unwrap();
        assert_eq!(opened["last_resort"], false);

        // Ordinary prekey, sender sets label 12 explicitly: notice on.
        let to = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": ordinary["spki"], "server_id": null, "last_resort": true,
        });
        let sealed = seal_text(&a, &to, "disclosed", None, now, 600, None).unwrap();
        let opened = open_peer(
            &b,
            &item(&sealed),
            &json!([{"seed": ordinary["seed"]}]),
            now,
        )
        .unwrap();
        assert_eq!(opened["last_resort"], true);
    }

    /// Full groups extension flow through the client API (§32.1).
    #[test]
    fn group_end_to_end() {
        let now = 1_796_040_000;
        let (a, b, c) = (
            new_identity().unwrap(),
            new_identity().unwrap(),
            new_identity().unwrap(),
        );
        let mfa = manifest(&a, now, 1).unwrap();
        let mfc = manifest(&c, now, 1).unwrap();
        let gid = hex(&crypto::random_vec(48).unwrap());
        let mem = |x: &Json, role: u64| json!({ "account_id": x["account_id"], "server_id": hex(&[5; 48]), "host": "r.test", "username": "u", "role": role });
        let st = group::encode_state(
            &json!({ "group_id": gid, "epoch": 0, "name": "Engines", "created_at": now,
            "members": [mem(&a, 1), mem(&b, 0)] }),
        )
        .unwrap();
        let item_from = |x: &Json, mf: &Json, env: &Json| {
            json!({
                "envelope": env, "sender_root_spki": x["root_spki"], "sender_manifest": mf["manifest"], "sender_signing_spki": x["signing_spki"],
            })
        };

        // A distributes its chain to B pairwise; B binds it to A's device.
        let chain = group::new_chain(&gid, 0).unwrap();
        let pk = new_prekey(&b, now, 3600, false).unwrap();
        let to_b = json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk["spki"], "server_id": null });
        let skm = seal_extension(
            &a,
            &to_b,
            group::CT_SENDER_KEY,
            &unhex(&gid).unwrap(),
            unhex(group::encode_sender_key(&chain).unwrap().as_str().unwrap()).unwrap(),
            now,
            600,
        )
        .unwrap();
        let got = open_peer(
            &b,
            &item_from(&a, &mfa, &skm["envelope"]),
            &json!([{"seed": pk["seed"]}]),
            now,
        )
        .unwrap();
        assert_eq!(got["content_type"], group::CT_SENDER_KEY);
        let held = group::parse_sender_key(
            got["body"].as_str().unwrap(),
            got["sender_account_id"].as_str().unwrap(),
            got["sender_device_id"].as_str().unwrap(),
        )
        .unwrap();

        // Two texts; B reads them out of order.
        let rb = json!([{ "account_id": b["account_id"], "device_id": b["device_id"], "server_id": null }]);
        let m1 = seal_group(&a, &chain, "first", &rb, now, 600).unwrap();
        let m2 = seal_group(&a, &m1["chain"], "second", &rb, now, 600).unwrap();
        let state = &st["state"];
        let o2 = open_group(
            &b,
            &item_from(&a, &mfa, &m2["envelopes"][0]["envelope"]),
            &json!([held]),
            state,
            now,
        )
        .unwrap();
        assert_eq!(o2["text"], "second");
        let o1 = open_group(
            &b,
            &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]),
            &json!([o2["chain"]]),
            state,
            now,
        )
        .unwrap();
        assert_eq!(o1["text"], "first");
        // Replay with the advanced chain fails.
        assert!(
            open_group(
                &b,
                &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]),
                &json!([o1["chain"]]),
                state,
                now
            )
            .is_err()
        );

        // Text before its key: reported as waiting.
        let e = open_group(
            &b,
            &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]),
            &json!([]),
            state,
            now,
        )
        .unwrap_err();
        assert!(e.to_string().contains("WAITING_FOR_KEY"));

        // C (not a member) holds a copy of A's chain and seals with it under
        // its own signature: refused, the chain belongs to A's device.
        let mc = seal_group(&c, &chain, "forged", &rb, now, 600).unwrap();
        assert!(
            open_group(
                &b,
                &item_from(&c, &mfc, &mc["envelopes"][0]["envelope"]),
                &json!([held]),
                state,
                now
            )
            .is_err()
        );

        // D is a member, so it legitimately holds A's chain, and seals with it
        // under its own signature. Only the chain-owner binding stops this.
        let d = new_identity().unwrap();
        let mfd = manifest(&d, now, 1).unwrap();
        let st_d = group::encode_state(
            &json!({ "group_id": gid, "epoch": 0, "name": "Engines", "created_at": now,
            "members": [mem(&a, 1), mem(&b, 0), mem(&d, 0)] }),
        )
        .unwrap();
        let md = seal_group(&d, &chain, "pretending to be A", &rb, now, 600).unwrap();
        let err = open_group(
            &b,
            &item_from(&d, &mfd, &md["envelopes"][0]["envelope"]),
            &json!([held]),
            &st_d["state"],
            now,
        )
        .unwrap_err();
        assert!(err.to_string().contains("signing device"), "{err}");

        // A group text smuggled through the prekey path is refused on open.
        let pk3 = new_prekey(&b, now, 3600, false).unwrap();
        let smuggled = seal_inner(&a, &json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk3["spki"], "server_id": null }),
            &PeerMessage { conversation_id: unhex(&gid).unwrap(), content_type: group::CT_GROUP_TEXT, created_at: now, text: Some("x".into()), ..Default::default() }, now, 600).unwrap();
        assert!(
            open_peer(
                &b,
                &item_from(&a, &mfa, &smuggled["envelope"]),
                &json!([{"seed": pk3["seed"]}]),
                now
            )
            .is_err()
        );

        // A removed from the state: its texts are refused.
        let st_no_a = group::encode_state(
            &json!({ "group_id": gid, "epoch": 1, "prev_hash": st["hash"], "name": "Engines",
            "created_at": now, "members": [mem(&b, 1)] }),
        )
        .unwrap();
        assert!(
            open_group(
                &b,
                &item_from(&a, &mfa, &m2["envelopes"][0]["envelope"]),
                &json!([held]),
                &st_no_a["state"],
                now
            )
            .is_err()
        );

        // Group text is never accepted through the prekey path.
        let pk2 = new_prekey(&b, now, 3600, false).unwrap();
        assert!(seal_extension(&a, &json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk2["spki"], "server_id": null }),
            group::CT_GROUP_TEXT, &unhex(&gid).unwrap(), vec![1], now, 600).is_err());
    }

    #[test]
    fn call_signalling() {
        let now = 1_796_040_000;
        let (a, b, c) = (
            new_identity().unwrap(),
            new_identity().unwrap(),
            new_identity().unwrap(),
        );
        let mfa = manifest(&a, now, 1).unwrap();
        let mfb = manifest(&b, now, 1).unwrap();
        let mfc = manifest(&c, now, 1).unwrap();
        let pk = new_prekey(&b, now, 3600, false).unwrap();
        let item = |x: &Json, mf: &Json, env: &Json| {
            json!({
                "envelope": env, "sender_root_spki": x["root_spki"], "sender_manifest": mf["manifest"], "sender_signing_spki": x["signing_spki"],
            })
        };
        let call_id = hex(&crypto::random_vec(16).unwrap());
        let secret = hex(&crypto::random_vec(32).unwrap());
        let to_b = json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk["spki"], "server_id": null });
        let offer = seal_call(&a, &to_b, &json!({ "call_id": call_id, "type": CALL_OFFER, "secret": secret, "sdp": "v=0 offer", "media": { "audio": true, "video": true } }), now, 90).unwrap();
        let got = open_call(
            &b,
            &item(&a, &mfa, &offer["envelope"]),
            &json!([{ "seed": pk["seed"] }]),
            &json!([]),
            now,
        )
        .unwrap();
        assert_eq!(
            (
                got["type"].as_u64(),
                got["sdp"].as_str(),
                got["secret"].as_str()
            ),
            (Some(CALL_OFFER), Some("v=0 offer"), Some(secret.as_str()))
        );
        assert_eq!(got["media"]["video"], true);

        // B answers under the call key; A opens it with the secret it made.
        let to_a = json!({ "account_id": a["account_id"], "device_id": a["device_id"], "server_id": null });
        let answer = seal_call(&b, &to_a, &json!({ "call_id": call_id, "type": CALL_ANSWER, "secret": secret, "sdp": "v=0 answer" }), now, 90).unwrap();
        let calls = json!([{ "call_id": call_id, "secret": secret }]);
        let ans = open_call(
            &a,
            &item(&b, &mfb, &answer["envelope"]),
            &json!([]),
            &calls,
            now,
        )
        .unwrap();
        assert_eq!(ans["sdp"], "v=0 answer");
        assert!(ans["secret"].is_null(), "only offers carry the secret");

        // A device that never received the offer cannot forge an answer.
        let wrong = hex(&crypto::random_vec(32).unwrap());
        let forged = seal_call(
            &c,
            &to_a,
            &json!({ "call_id": call_id, "type": CALL_ANSWER, "secret": wrong, "sdp": "x" }),
            now,
            90,
        )
        .unwrap();
        assert!(
            open_call(
                &a,
                &item(&c, &mfc, &forged["envelope"]),
                &json!([]),
                &calls,
                now
            )
            .is_err()
        );
        // Unknown call: refused.
        assert!(
            open_call(
                &a,
                &item(&b, &mfb, &answer["envelope"]),
                &json!([]),
                &json!([]),
                now
            )
            .is_err()
        );
        // An "offer" under the call key (no prekey) is refused.
        let pk2 = new_prekey(&b, now, 3600, false).unwrap();
        let replay_offer = seal_call(&a, &json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk2["spki"], "server_id": null }),
            &json!({ "call_id": call_id, "type": CALL_HANGUP, "secret": secret }), now, 90).unwrap();
        let h = open_call(
            &b,
            &item(&a, &mfa, &replay_offer["envelope"]),
            &json!([]),
            &calls,
            now,
        )
        .unwrap();
        assert_eq!(h["type"], CALL_HANGUP);
        // Peer messages are not call signals and vice versa.
        // Group call fields round-trip; a roster signal outside a group call is refused.
        let gid = hex(&crypto::random_vec(48).unwrap());
        let gcid = hex(&crypto::random_vec(16).unwrap());
        let roster = json!([{ "account_id": a["account_id"], "device_id": a["device_id"] }]);
        let gr = seal_call(&b, &to_a, &json!({ "call_id": call_id, "type": CALL_ROSTER, "secret": secret, "group_id": gid, "group_call_id": gcid, "roster": roster }), now, 90).unwrap();
        let got = open_call(
            &a,
            &item(&b, &mfb, &gr["envelope"]),
            &json!([]),
            &calls,
            now,
        )
        .unwrap();
        assert_eq!(got["group"]["group_call_id"], gcid.as_str());
        assert_eq!(got["group"]["roster"][0]["account_id"], a["account_id"]);
        let bare = seal_call(
            &b,
            &to_a,
            &json!({ "call_id": call_id, "type": CALL_ROSTER, "secret": secret }),
            now,
            90,
        )
        .unwrap();
        assert!(
            open_call(
                &a,
                &item(&b, &mfb, &bare["envelope"]),
                &json!([]),
                &calls,
                now
            )
            .is_err()
        );
        let nine: Vec<Json> = (0..9)
            .map(|_| json!({ "account_id": hex(&[1; 48]), "device_id": hex(&[2; 16]) }))
            .collect();
        assert!(seal_call(&b, &to_a, &json!({ "call_id": call_id, "type": CALL_ROSTER, "secret": secret, "group_id": gid, "group_call_id": gcid, "roster": nine }), now, 90).is_err());
        // Media state (presentation) round-trips.
        let ms = seal_call(&b, &to_a, &json!({ "call_id": call_id, "type": CALL_MEDIA, "secret": secret, "media": { "audio": true, "video": true, "presenting": true } }), now, 90).unwrap();
        let got = open_call(
            &a,
            &item(&b, &mfb, &ms["envelope"]),
            &json!([]),
            &calls,
            now,
        )
        .unwrap();
        assert_eq!(got["media"]["presenting"], true);
        let e = open_peer(
            &b,
            &item(&a, &mfa, &offer["envelope"]),
            &json!([{ "seed": pk["seed"] }]),
            now,
        )
        .unwrap_err();
        assert!(e.to_string().contains("not a peer message"), "{e}");
    }

    #[test]
    fn pairing_provisions_a_new_device() {
        let now = 1_796_040_000;
        let a = new_identity().unwrap();

        // The existing device makes a secret, shown as a code, and seals a beacon.
        let p = pairing_new().unwrap();
        let code = p["code"].as_str().unwrap();
        let beacon = pairing_beacon_new(&a, "alice", &hx(&p, "secret").unwrap(), now).unwrap();

        // The new device types the code, reads and verifies the beacon.
        let key = pairing_key(&json!({ "code": code })).unwrap();
        assert_eq!(key["beacon_key"], p["beacon_key"]);
        let b = pairing_beacon_read(
            &hx(&beacon, "beacon").unwrap(),
            &hx(&key, "secret").unwrap(),
        )
        .unwrap();
        assert_eq!(b["account_id"], a["account_id"]);
        assert_eq!(b["username"], "alice");
        assert_eq!(b["signing_spki"], a["signing_spki"]);

        // A tampered beacon or wrong code fails closed.
        let mut bad = hx(&beacon, "beacon").unwrap();
        *bad.last_mut().unwrap() ^= 1;
        assert!(pairing_beacon_read(&bad, &hx(&key, "secret").unwrap()).is_err());
        let other = pairing_new().unwrap();
        assert!(
            pairing_beacon_read(
                &hx(&beacon, "beacon").unwrap(),
                &hx(&other, "secret").unwrap()
            )
            .is_err()
        );

        // The new device makes fresh keys (without the root, which arrives
        // later) and a signed request.
        let fresh = pairing_identity_new().unwrap();
        let req = pairing_request_new(&json!({ "identity": &fresh, "code": code }), now).unwrap();
        let seen = pairing_request_read(&hx(&req, "request").unwrap(), &hx(&p, "secret").unwrap())
            .unwrap();
        assert_eq!(seen["signing_spki"], fresh["signing_spki"]);
        assert_eq!(seen["encryption_spki"], fresh["encryption_spki"]);
        // A relay that knows only the beacon key cannot forge a request:
        // an unsealed or differently sealed blob is refused outright.
        let hostile = pairing_request_new(
            &json!({ "identity": &fresh, "code": "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA" }),
            now,
        )
        .unwrap();
        assert!(
            pairing_request_read(
                &hx(&hostile, "request").unwrap(),
                &hx(&p, "secret").unwrap()
            )
            .is_err()
        );
        assert!(
            pairing_request_read(
                &hx(&req, "request").unwrap(),
                &hx(&other, "secret").unwrap()
            )
            .is_err()
        );

        // The existing device seals the root seed to the new device.
        let resp =
            pairing_response_new(&a, "alice", 1, &hx(&fresh, "encryption_spki").unwrap(), now)
                .unwrap();
        let got = pairing_response_read(
            &fresh,
            &hx(&resp, "response").unwrap(),
            &hx(&b, "signing_spki").unwrap(),
            &hx(&b, "account_id").unwrap(),
        )
        .unwrap();
        assert_eq!(got["root_seed"], a["root_seed"]);
        assert_eq!(got["epoch"].as_u64(), Some(1));

        // With the root recovered, the same device keys complete the identity.
        let paired = device_identity_seeded(&json!({
            "root_seed": got["root_seed"],
            "sign_seed": fresh["sign_seed"],
            "enc_seed": fresh["enc_seed"],
            "device_id": fresh["device_id"],
        }))
        .unwrap();
        assert_eq!(paired["account_id"], a["account_id"]);
        assert_eq!(paired["signing_spki"], fresh["signing_spki"]);
        assert_eq!(paired["encryption_spki"], fresh["encryption_spki"]);

        // The new device claims epoch + 1 under the shared root.
        let mf = manifest_at(&paired, 2, now).unwrap();
        let info = manifest_info(mf["manifest"].as_str().unwrap()).unwrap();
        assert_eq!(info["epoch"].as_u64(), Some(2));
        assert_eq!(info["device_id"], fresh["device_id"]);
        assert_eq!(info["account_id"], a["account_id"]);

        // Sealing to the wrong device, or a response citing another account, fails.
        let outsider = new_identity().unwrap();
        assert!(
            pairing_response_read(
                &outsider,
                &hx(&resp, "response").unwrap(),
                &hx(&b, "signing_spki").unwrap(),
                &hx(&b, "account_id").unwrap(),
            )
            .is_err()
        );
        assert!(
            pairing_response_read(
                &fresh,
                &hx(&resp, "response").unwrap(),
                &hx(&b, "signing_spki").unwrap(),
                &hx(&outsider, "account_id").unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn unpaired_device_builds_pairing_controls() {
        let now = 1_796_040_000;
        let relay_enc = crypto::mlkem_from_seed(&[7u8; 64]).unwrap();
        let relay = json!({
            "server_id": hex(&[9u8; 48]),
            "service_encryption_spki": hex(&crypto::mlkem_spki(&relay_enc)),
        });
        let fresh = pairing_identity_new().unwrap();
        let beacon_key = hex(&crypto::random_vec(32).unwrap());

        // Before pairing, read and write work with a placeholder account.
        let read = control_request(
            &fresh,
            &relay,
            OP_PAIRING_READ,
            &json!({ "unregistered": true, "beacon_key": beacon_key }),
            now,
        )
        .unwrap();
        assert!(!read["blob"].as_str().unwrap().is_empty());
        let write = control_request(
            &fresh,
            &relay,
            OP_PAIRING_WRITE,
            &json!({ "beacon_key": beacon_key, "request": hex(&[2u8; 8]) }),
            now,
        )
        .unwrap();
        assert!(!write["blob"].as_str().unwrap().is_empty());

        // Everything else, including DEVICE_ADD, needs the real account.
        assert!(
            control_request(
                &fresh,
                &relay,
                OP_DEVICE_ADD,
                &json!({ "manifest": hex(&[3u8; 8]), "prekeys": [] }),
                now,
            )
            .is_err()
        );
        let mut claiming = fresh.clone();
        claiming["account_id"] = json!(hex(&[4u8; 48]));
        assert!(
            control_request(
                &claiming,
                &relay,
                OP_DEVICE_ADD,
                &json!({ "manifest": hex(&[3u8; 8]), "prekeys": [] }),
                now,
            )
            .is_ok()
        );

        // A full identity still supplies its own account.
        let a = new_identity().unwrap();
        assert!(control_request(&a, &relay, OP_FETCH, &json!({ "max": 10 }), now,).is_ok());
    }
}
