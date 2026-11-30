//! Client API: everything a Stillpost client needs, as JSON-in / JSON-out
//! functions with hex-encoded bytes. UI code (TypeScript via WASM today,
//! Flutter/native later) never touches CBOR, COSE, CMS, or keys directly —
//! every verification decision lives here, in the cross-tested core.
//!
//! Time is always passed in by the caller (seconds since the Unix epoch):
//! the core has no clock, which keeps it deterministic and WASM-safe.

use serde_json::{json, Value as Json};

use crate::cbor::{self, Value};
use crate::conformance::{hex, unhex};
use crate::crypto::{self, SignKey};
use crate::envelope::{self, Class, Envelope};
use crate::protocol::{self, Manifest, PeerMessage};
use crate::{attachment, bail, cms, cose, group, Error, Result};

// Control operations (Go `protocol` registry).
pub const OP_REGISTER: u64 = 1;
pub const OP_LOOKUP: u64 = 2;
pub const OP_PREKEY_UPLOAD: u64 = 3;
pub const OP_SEND: u64 = 4;
pub const OP_FETCH: u64 = 5;
pub const OP_ACK: u64 = 6;
pub const OP_AUTH_CHALLENGE: u64 = 7;
pub const OP_AUTH_ASSERT: u64 = 8;
pub const OP_PROFILE_PUBLISH: u64 = 9;
pub const OP_PROFILE_AVATAR: u64 = 10;
pub const OP_SUBSCRIBE: u64 = 11;
pub const OP_TRANSFER_PUT: u64 = 12;
pub const OP_TRANSFER_GET: u64 = 13;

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
        12 => "PASSKEY_INVALID",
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
        Some(v) => Ok(Some(unhex(v.as_str().ok_or_else(|| Error::new(format!("client: {k} not a string")))?)?)),
    }
}
fn u(j: &Json, k: &str) -> Result<u64> {
    j.get(k)
        .and_then(Json::as_u64)
        .ok_or_else(|| Error::new(format!("client: missing integer field {k}")))
}
fn hex_list(j: &Json, k: &str) -> Result<Vec<Vec<u8>>> {
    match j.get(k) {
        None | Some(Json::Null) => Ok(vec![]),
        Some(Json::Array(a)) => a
            .iter()
            .map(|v| unhex(v.as_str().ok_or_else(|| Error::new(format!("client: {k} item not a string")))?))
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
    Value::Map(pairs.into_iter().map(|(k, v)| (Value::Uint(k), v)).collect())
}
fn mget<'a>(m: &'a Value, k: u64) -> Result<&'a Value> {
    m.map_get_uint(k).ok_or_else(|| Error::new(format!("client: response missing label {k}")))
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
    let root = crypto::mldsa_from_seed(&hx(j, "root_seed")?)?;
    let sign = crypto::mldsa_from_seed(&hx(j, "sign_seed")?)?;
    let enc = crypto::mlkem_from_seed(&hx(j, "enc_seed")?)?;
    let device_id = hx(j, "device_id")?;
    if device_id.len() != 16 {
        bail!("client: device id must be 16 octets");
    }
    let root_spki = crypto::mldsa_spki(&root);
    Ok(Ident {
        account_id: crypto::account_id(&root_spki),
        signing_spki: crypto::mldsa_spki(&sign),
        encryption_spki: crypto::mlkem_spki(&enc),
        root,
        sign,
        enc,
        device_id,
        root_spki,
    })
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
    let id = ident(&json!({
        "root_seed": hex(&rs), "sign_seed": hex(&ss), "enc_seed": hex(&es), "device_id": hex(&dev)
    }))?;
    Ok(json!({
        "root_seed": hex(&rs), "sign_seed": hex(&ss), "enc_seed": hex(&es), "device_id": hex(&dev),
        "account_id": hex(&id.account_id),
        "root_spki": hex(&id.root_spki),
        "signing_spki": hex(&id.signing_spki),
        "encryption_spki": hex(&id.encryption_spki),
    }))
}

/// Root-signed device manifest for this device (§5.7).
pub fn manifest(id_j: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let payload = protocol::encode_manifest(&Manifest {
        account_id: id.account_id.clone(),
        device_id: id.device_id.clone(),
        signing_fingerprint: crypto::fingerprint(&id.signing_spki),
        encryption_fingerprint: crypto::fingerprint(&id.encryption_spki),
        created_at: now,
        epoch: 1,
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
pub fn new_prekey(id_j: &Json, now: u64, ttl: u64) -> Result<Json> {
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
        "service_signing_spki": hex(&d.service_signing_spki),
        "service_encryption_spki": hex(&d.service_encryption_spki),
        "base_url": d.base_url, "sequence": d.sequence,
        "issued_at": d.issued_at, "expires_at": d.expires_at, "extensions": d.extensions,
        "profile_policy": match &d.profile {
            Some((any, keys, max)) => json!({ "any_key": any, "keys": keys, "max_bytes": max }),
            None => json!({ "any_key": false, "keys": [], "max_bytes": 4096 }),
        },
        "descriptor": descriptor_hex,
    }))
}

/// Verifies a contact's account chain: root SPKI -> account ID, manifest
/// signed by that root, active, unexpired, binding the given device
/// signing key. Returns the verified device facts.
pub fn verify_contact(root_spki: &[u8], manifest_cose: &[u8], signing_spki: &[u8], now: u64) -> Result<Json> {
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
    let id = ident(id_j)?;
    let cbody = match op {
        OP_AUTH_CHALLENGE => {
            let mut p = vec![];
            if body.get("unregistered").and_then(Json::as_bool) == Some(true) {
                p.push((0, vbytes(id.encryption_spki.clone())));
            }
            // Optional handle availability check before any passkey exists.
            if let Some(h) = body.get("handle").and_then(Json::as_str).filter(|h| !h.is_empty()) {
                p.push((1, Value::Text(h.to_string())));
            }
            map(p)
        }
        OP_REGISTER => map(vec![
            (0, Value::Text(body.get("username").and_then(Json::as_str).unwrap_or("").into())),
            (1, vbytes(id.root_spki.clone())),
            (2, vbytes(id.device_id.clone())),
            (3, vbytes(id.signing_spki.clone())),
            (4, vbytes(id.encryption_spki.clone())),
            (5, vbytes(hx(body, "manifest")?)),
            (6, vbytes(hx(body, "attestation")?)),
            (7, vbytes(hx(body, "client_data")?)),
            (8, vbytes_list(hex_list(body, "prekeys")?)),
        ]),
        OP_LOOKUP => map(vec![(0, Value::Text(s(body, "address")?.into()))]),
        OP_PREKEY_UPLOAD => map(vec![(0, vbytes_list(hex_list(body, "records")?))]),
        OP_SEND => map(vec![(0, vbytes_list(hex_list(body, "envelopes")?))]),
        OP_FETCH => map(vec![(0, Value::Uint(body.get("max").and_then(Json::as_u64).unwrap_or(0)))]),
        OP_ACK => map(vec![(0, vbytes_list(hex_list(body, "message_ids")?))]),
        OP_AUTH_ASSERT => map(vec![
            (0, Value::Text(s(body, "username")?.into())),
            (1, vbytes(hx(body, "credential_id")?)),
            (2, vbytes(hx(body, "client_data")?)),
            (3, vbytes(hx(body, "authenticator_data")?)),
            (4, vbytes(hx(body, "signature")?)),
        ]),
        OP_PROFILE_PUBLISH => {
            let mut p = vec![(0, vbytes(hx(body, "record")?))];
            if let Some(a) = hx_opt(body, "avatar")? {
                p.push((1, vbytes(a)));
            }
            map(p)
        }
        OP_PROFILE_AVATAR => map(vec![(0, vbytes(hx(body, "account_id")?)), (1, vbytes(hx(body, "digest")?))]),
        OP_SUBSCRIBE => map(vec![]),
        OP_TRANSFER_GET => map(vec![(0, vbytes(hx(body, "transfer_id")?)), (1, Value::Uint(u(body, "index")?))]),
        _ => bail!("client: unknown operation {op}"),
    };
    let (blob, request_id) = build_control(&id, relay, op, cbody, now)?;
    Ok(json!({ "blob": hex(&blob), "request_id": hex(&request_id) }))
}

fn build_control(id: &Ident, relay: &Json, op: u64, cbody: Value, now: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let payload = protocol::encode_control(op, cbody)?;
    let enc_spki = hx(relay, "service_encryption_spki")?;
    let ek = crypto::parse_mlkem_spki(&enc_spki)?;
    let cms_der = cms::encrypt(&payload, &crypto::fingerprint(&enc_spki), &ek)?;
    let request_id = crypto::random_vec(16)?;
    let env = Envelope {
        class: Class::ControlRequest,
        message_id: crypto::random_vec(16)?,
        request_id: Some(request_id.clone()),
        sender_account_id: Some(id.account_id.clone()),
        sender_device_id: Some(id.device_id.clone()),
        sender_server_id: None,
        recipient_account_id: None,
        recipient_device_id: None,
        recipient_server_id: Some(hx(relay, "server_id")?),
        sequence: None,
        created_at: now,
        expires_at: now + CONTROL_TTL,
        cms: cms_der,
    };
    Ok((envelope::build(&env, &id.sign)?, request_id))
}

/// Verifies and decrypts a CONTROL_RESPONSE and decodes the op-specific
/// body. Fails closed on any check (§9.7): wrong relay, wrong addressee,
/// mismatched request ID, bad signature, or undecryptable content.
pub fn control_response(id_j: &Json, relay: &Json, op: u64, request_id: &str, blob_hex: &str) -> Result<Json> {
    let id = ident(id_j)?;
    let (status, body) = open_control(&id, relay, request_id, &unhex(blob_hex)?)?;
    decode_response(op, status, body)
}

/// Verifies a CONTROL_RESPONSE from the pinned relay to this device for the
/// given request, and returns (status, body).
fn open_control(id: &Ident, relay: &Json, request_id: &str, blob: &[u8]) -> Result<(u64, Value)> {
    let (env, s1) = envelope::open(blob)?;
    if env.class != Class::ControlResponse {
        bail!("client: not a control response");
    }
    if env.sender_server_id.as_deref() != Some(&hx(relay, "server_id")?[..]) {
        bail!("client: response is not from the pinned relay");
    }
    if env.recipient_account_id.as_deref() != Some(&id.account_id[..])
        || env.recipient_device_id.as_deref() != Some(&id.device_id[..])
    {
        bail!("client: response is not addressed to this device");
    }
    if env.request_id.as_deref() != Some(&unhex(request_id)?[..]) {
        bail!("client: response does not answer this request");
    }
    let signer = crypto::parse_mldsa_spki(&hx(relay, "service_signing_spki")?)?;
    envelope::verify(&s1, &signer)?;
    let payload = cms::decrypt(&env.cms, &crypto::fingerprint(&id.encryption_spki), &id.enc)?;
    protocol::parse_control(&payload)
}

fn decode_response(op: u64, status: u64, body: Value) -> Result<Json> {
    let out = if status == 22 {
        // PROFILE_REJECTED carries {0: reason, 1: [keys]} (§31.6).
        let keys = match body.map_get_uint(1) {
            Some(v) => cbor::as_array(v)?.iter().map(|k| cbor::as_text(k).map(String::from)).collect::<Result<Vec<_>>>()?,
            None => vec![],
        };
        json!({ "reason": body.map_get_uint(0).map(cbor::as_text).transpose()?.unwrap_or(""), "keys": keys })
    } else if status != 0 {
        Json::Null
    } else {
        match op {
            OP_AUTH_CHALLENGE => json!({
                "challenge": mbytes(&body, 0)?,
                "rp_id": cbor::as_text(mget(&body, 1)?)?,
                "user_verification": cbor::as_uint(mget(&body, 2)?)?,
                "timeout": cbor::as_uint(mget(&body, 3)?)?,
            }),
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
                json!({ "items": items })
            }
            OP_ACK | OP_PREKEY_UPLOAD => json!({ "count": cbor::as_uint(mget(&body, 0)?)? }),
            OP_PROFILE_PUBLISH => json!({ "sequence": cbor::as_uint(mget(&body, 0)?)? }),
            OP_PROFILE_AVATAR => json!({ "avatar": mbytes(&body, 0)? }),
            OP_TRANSFER_PUT => json!({ "received": cbor::as_uint(mget(&body, 0)?)?, "complete": cbor::as_uint(mget(&body, 1)?)? == 1 }),
            _ => json!({}),
        }
    };
    Ok(json!({ "status": status, "status_name": status_name(status), "body": out }))
}

// ---------------------------------------------------------------------------
// Peer messages
// ---------------------------------------------------------------------------

/// Encrypts a text message to one recipient device's one-time prekey and
/// signs the PEER_MESSAGE envelope (§12.2). `to` holds account_id,
/// device_id, prekey_spki, and the recipient relay's server_id.
pub fn seal_text(id_j: &Json, to: &Json, text: &str, reply_to: Option<Vec<u8>>, now: u64, ttl: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    let conv = crypto::conversation_id(&id.account_id, &recipient)?;
    seal_inner(id_j, to, &PeerMessage {
        conversation_id: conv,
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: now,
        text: Some(text.to_string()),
        reply_to,
        ..Default::default()
    }, now, ttl)
}

/// A 1:1 attachment letter (§14): manifest + locations, optional caption.
pub fn seal_attachment(id_j: &Json, to: &Json, manifest: &Json, locations: &Json, caption: &str, now: u64, ttl: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    seal_inner(id_j, to, &PeerMessage {
        conversation_id: crypto::conversation_id(&id.account_id, &recipient)?,
        content_type: protocol::PEER_CONTENT_ATTACHMENT,
        created_at: now,
        text: (!caption.is_empty()).then(|| caption.to_string()),
        attachment_manifest: Some(attachment::encode_payload(manifest, locations)?),
        ..Default::default()
    }, now, ttl)
}

/// Pairwise extension content (§32.1: group state 64, sender key 65),
/// conversation ID = group ID, payload in label 6.
pub fn seal_extension(id_j: &Json, to: &Json, content_type: u64, conversation_id: &[u8], body: Vec<u8>, now: u64, ttl: u64) -> Result<Json> {
    if !matches!(content_type, group::CT_GROUP_STATE | group::CT_SENDER_KEY) {
        bail!("client: only pairwise extension content types may be sealed this way");
    }
    seal_inner(id_j, to, &PeerMessage {
        conversation_id: conversation_id.to_vec(),
        content_type,
        created_at: now,
        body: Some(body),
        ..Default::default()
    }, now, ttl)
}

fn seal_inner(id_j: &Json, to: &Json, pm: &PeerMessage, now: u64, ttl: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let recipient = hx(to, "account_id")?;
    let conv = pm.conversation_id.clone();
    let payload = protocol::encode_peer_message(pm)?;
    let prekey = hx(to, "prekey_spki")?;
    let ek = crypto::parse_mlkem_spki(&prekey)?;
    let cms_der = cms::encrypt(&payload, &crypto::fingerprint(&prekey), &ek)?;
    let message_id = crypto::random_vec(16)?;
    let env = Envelope {
        class: Class::PeerMessage,
        message_id: message_id.clone(),
        request_id: None,
        sender_account_id: Some(id.account_id.clone()),
        sender_device_id: Some(id.device_id.clone()),
        sender_server_id: None,
        recipient_account_id: Some(recipient),
        recipient_device_id: Some(hx(to, "device_id")?),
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
/// list of private prekeys ({seed}). The sender chain is verified before
/// any decryption. Returns the message and the prekey SKI consumed, which
/// the caller must then delete (§13.2).
pub fn open_peer(id_j: &Json, item: &Json, prekeys: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, root_spki, sender_account) = verify_peer_outer(&id, item, now)?;
    if cms::recipient_kind(&env.cms)? != "kem" {
        bail!("client: not a prekey-encrypted message");
    }
    let ski = cms::recipient_ski(&env.cms)?;
    let mut opened = None;
    if let Json::Array(list) = prekeys {
        for p in list {
            let seed = hx(p, "seed")?;
            let dk = crypto::mlkem_from_seed(&seed)?;
            if crypto::fingerprint(&crypto::mlkem_spki(&dk)) == ski {
                opened = Some(cms::decrypt(&env.cms, &ski, &dk)?);
                break;
            }
        }
    }
    let Some(payload) = opened else {
        bail!("client: no local one-time prekey matches this message");
    };
    let pm = protocol::parse_peer_message(&payload)?;
    match pm.content_type {
        protocol::PEER_CONTENT_TEXT | protocol::PEER_CONTENT_ATTACHMENT => {
            if pm.conversation_id != crypto::conversation_id(&id.account_id, &sender_account)? {
                bail!("client: conversation ID does not match the participants");
            }
            if pm.content_type == protocol::PEER_CONTENT_ATTACHMENT && pm.attachment_manifest.is_none() {
                bail!("client: attachment letter without a manifest");
            }
        }
        group::CT_GROUP_STATE | group::CT_SENDER_KEY => {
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
    }))
}

/// Verifies a fetched peer envelope's sender chain and signature (§12.3):
/// root -> account ID -> manifest -> device signing key -> envelope.
fn verify_peer_outer(id: &Ident, item: &Json, now: u64) -> Result<(Envelope, Vec<u8>, Vec<u8>)> {
    let (env, s1) = envelope::open(&hx(item, "envelope")?)?;
    if env.class != Class::PeerMessage {
        bail!("client: not a peer message");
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
    let contact = verify_contact(&root_spki, &hx(item, "sender_manifest")?, &signing_spki, now)?;
    let sender_account = crypto::account_id(&root_spki);
    if env.sender_account_id.as_deref() != Some(&sender_account[..]) {
        bail!("client: sender bundle does not match the envelope sender");
    }
    if Some(s(&contact, "device_id")?.to_string()) != env.sender_device_id.as_ref().map(|d| hex(d)) {
        bail!("client: sender device is not the device bound by the manifest");
    }
    if s1.kid()? != crypto::fingerprint(&signing_spki) {
        bail!("client: envelope kid is not the sender device key");
    }
    envelope::verify(&s1, &crypto::parse_mldsa_spki(&signing_spki)?)?;
    Ok((env, root_spki, sender_account))
}

/// Opens a group text (§32.1.5) with the receiving chains held for the
/// group. The chain must belong to the device that signed the envelope and
/// the sender must be a member of `state`. Returns the message and the
/// advanced chain, which the caller must store before acknowledging.
pub fn open_group(id_j: &Json, item: &Json, chains: &Json, state: &Json, now: u64) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, _root, sender_account) = verify_peer_outer(&id, item, now)?;
    let sender_device = hex(env.sender_device_id.as_deref().unwrap_or(&[]));
    if cms::recipient_kind(&env.cms)? != "kek" {
        bail!("client: not a group-encrypted message");
    }
    let kid = cms::kek_key_id(&env.cms)?;
    if kid.len() != 20 {
        bail!("client: malformed group key identifier");
    }
    let (chain_id, iter) = (hex(&kid[..16]), u32::from_be_bytes([kid[16], kid[17], kid[18], kid[19]]) as u64);
    let sender_hex = hex(&sender_account);
    let chain = chains
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["chain_id"] == chain_id.as_str()))
        .ok_or_else(|| Error::new("client: WAITING_FOR_KEY"))?;
    if chain["owner_account"] != sender_hex.as_str() || chain["owner_device"] != sender_device.as_str() {
        bail!("client: chain does not belong to the signing device");
    }
    if chain["group_id"] != state["group_id"] || !group::is_member(state, &sender_hex) {
        bail!("client: sender is not a member of this group");
    }
    let (mk, advanced) = group::receive_key(chain, iter)?;
    let payload = cms::decrypt_kek(&env.cms, &mk)?;
    let pm = protocol::parse_peer_message(&payload)?;
    if pm.content_type != group::CT_GROUP_TEXT || hex(&pm.conversation_id) != chain["group_id"].as_str().unwrap_or("") {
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
pub fn seal_group(id_j: &Json, chain: &Json, text: &str, recipients: &Json, now: u64, ttl: u64) -> Result<Json> {
    seal_group_with(id_j, chain, text, None, recipients, now, ttl)
}

/// As [`seal_group`], optionally carrying an attachment (manifest, locations).
pub fn seal_group_with(id_j: &Json, chain: &Json, text: &str, att: Option<(&Json, &Json)>, recipients: &Json, now: u64, ttl: u64) -> Result<Json> {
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
        attachment_manifest: att.map(|(m, l)| attachment::encode_payload(m, l)).transpose()?,
        ..Default::default()
    })?;
    let cms_der = cms::encrypt_kek(&payload, &group::key_id(&hx(chain, "chain_id")?, iter)?, &mk)?;
    let mut envelopes = vec![];
    for r in recipients.as_array().ok_or_else(|| Error::new("client: recipients must be a list"))? {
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
        "seal_chunk" => Ok(frame(&json!({}), &attachment::seal_chunk(&args["manifest"], u(args, "index")?, data)?)),
        "open_chunk" => Ok(frame(&json!({}), &attachment::open_chunk(&args["manifest"], u(args, "index")?, data)?)),
        // Upload one sealed chunk: returns {request_id} and the envelope.
        "transfer_put" => {
            let id = ident(&args["identity"])?;
            if data.len() as u64 > attachment::CHUNK_SIZE + 16 {
                bail!("client: chunk too large");
            }
            let body = map(vec![
                (0, vbytes(hx(args, "transfer_id")?)),
                (1, Value::Uint(u(args, "index")?)),
                (2, Value::Uint(u(args, "count")?)),
                (3, vbytes(data.to_vec())),
            ]);
            let (blob, rid) = build_control(&id, &args["relay"], OP_TRANSFER_PUT, body, u(args, "now")?)?;
            Ok(frame(&json!({ "request_id": hex(&rid) }), &blob))
        }
        // Verify a TRANSFER_GET response and open its chunk in one step:
        // returns {status, status_name} and the plaintext chunk.
        "transfer_get_open" => {
            let id = ident(&args["identity"])?;
            let (status, body) = open_control(&id, &args["relay"], s(args, "request_id")?, data)?;
            if status != 0 {
                return Ok(frame(&json!({ "status": status, "status_name": status_name(status) }), &[]));
            }
            let sealed = cbor::as_bytes(mget(&body, 0)?)?;
            let plain = attachment::open_chunk(&args["manifest"], u(args, "index")?, sealed)?;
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
        "manifest" => manifest(&args["identity"], now()?),
        "new_prekey" => new_prekey(&args["identity"], now()?, u(args, "ttl")?),
        "verify_descriptor" => verify_descriptor(s(args, "descriptor")?, now()?),
        "verify_contact" => verify_contact(
            &hx(args, "root_spki")?,
            &hx(args, "manifest")?,
            &hx(args, "signing_spki")?,
            now()?,
        ),
        "account_id" => Ok(json!(hex(&crypto::account_id(&hx(args, "root_spki")?)))),
        "sign_profile" => {
            let id = ident(&args["identity"])?;
            crate::profile::sign(&id.root, &id.root_spki, &id.account_id, &args["records"], u(args, "sequence")?, now()?)
        }
        // Live form validation with the exact relay rules (NFC applied first,
        // as sign_profile does).
        "profile_value_ok" => {
            use unicode_normalization::UnicodeNormalization;
            let k = s(args, "key")?;
            let v: String = s(args, "value")?.trim().nfc().collect();
            Ok(json!(v.is_empty() || (crate::profile::valid_key(k) && crate::profile::valid_value(k, &v))))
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
            args["current"].as_str(), args["parent"].as_str(), s(args, "payload")?, s(args, "sender")?, s(args, "me")?,
        ),
        "group_new_chain" => group::new_chain(s(args, "group_id")?, u(args, "epoch")?),
        "group_sender_key" => group::encode_sender_key(&args["chain"]),
        "group_parse_sender_key" => group::parse_sender_key(s(args, "body")?, s(args, "owner_account")?, s(args, "owner_device")?),
        "seal_extension" => seal_extension(
            &args["identity"], &args["to"], u(args, "content_type")?, &hx(args, "conversation_id")?, hx(args, "body")?, now()?, u(args, "ttl")?,
        ),
        "open_group" => open_group(&args["identity"], &args["item"], &args["chains"], &args["state"], now()?),
        "seal_group" => {
            let att = args.get("manifest").filter(|m| !m.is_null()).map(|m| (m, &args["locations"]));
            seal_group_with(&args["identity"], &args["chain"], args["text"].as_str().unwrap_or(""), att, &args["recipients"], now()?, u(args, "ttl")?)
        }
        "attachment_new" => attachment::new_file(
            u(args, "size")?, s(args, "digest")?, args["name"].as_str().unwrap_or(""), args["media_type"].as_str().unwrap_or(""), u(args, "expires_at")?,
        ),
        "seal_attachment" => seal_attachment(
            &args["identity"], &args["to"], &args["manifest"], &args["locations"], args["caption"].as_str().unwrap_or(""), now()?, u(args, "ttl")?,
        ),
        "safety_code" => Ok(json!(safety_code(&hx(args, "a")?, &hx(args, "b")?)?)),
        "conversation_id" => Ok(json!(hex(&crypto::conversation_id(&hx(args, "a")?, &hx(args, "b")?)?))),
        "control_request" => control_request(&args["identity"], &args["relay"], u(args, "op")?, &args["body"], now()?),
        "control_response" => control_response(
            &args["identity"],
            &args["relay"],
            u(args, "op")?,
            s(args, "request_id")?,
            s(args, "blob")?,
        ),
        "seal_text" => seal_text(
            &args["identity"],
            &args["to"],
            s(args, "text")?,
            hx_opt(args, "reply_to")?,
            now()?,
            u(args, "ttl")?,
        ),
        // Parse-only: the message ID of an envelope, so a client can
        // acknowledge (discard) one that failed verification.
        "envelope_id" => Ok(json!(hex(&envelope::open(&hx(args, "envelope")?)?.0.message_id))),
        "open_peer" => open_peer(&args["identity"], &args["item"], &args["prekeys"], now()?),
        _ => bail!("client: unknown method {method}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_with_bundle() {
        let now = 1_796_040_000;
        let a = new_identity().unwrap();
        let b = new_identity().unwrap();
        let mfa = manifest(&a, now).unwrap();
        let pk = new_prekey(&b, now, 3600).unwrap();
        let to = json!({
            "account_id": b["account_id"], "device_id": b["device_id"],
            "prekey_spki": pk["spki"], "server_id": null,
        });
        let sealed = seal_text(&a, &to, "hello there", None, now, 600).unwrap();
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
        let mfc = manifest(&c, now).unwrap();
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

    /// Full groups extension flow through the client API (§32.1).
    #[test]
    fn group_end_to_end() {
        let now = 1_796_040_000;
        let (a, b, c) = (new_identity().unwrap(), new_identity().unwrap(), new_identity().unwrap());
        let mfa = manifest(&a, now).unwrap();
        let mfc = manifest(&c, now).unwrap();
        let gid = hex(&crypto::random_vec(48).unwrap());
        let mem = |x: &Json, role: u64| json!({ "account_id": x["account_id"], "server_id": hex(&[5; 48]), "host": "r.test", "username": "u", "role": role });
        let st = group::encode_state(&json!({ "group_id": gid, "epoch": 0, "name": "Engines", "created_at": now,
            "members": [mem(&a, 1), mem(&b, 0)] })).unwrap();
        let item_from = |x: &Json, mf: &Json, env: &Json| json!({
            "envelope": env, "sender_root_spki": x["root_spki"], "sender_manifest": mf["manifest"], "sender_signing_spki": x["signing_spki"],
        });

        // A distributes its chain to B pairwise; B binds it to A's device.
        let chain = group::new_chain(&gid, 0).unwrap();
        let pk = new_prekey(&b, now, 3600).unwrap();
        let to_b = json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk["spki"], "server_id": null });
        let skm = seal_extension(&a, &to_b, group::CT_SENDER_KEY, &unhex(&gid).unwrap(),
            unhex(group::encode_sender_key(&chain).unwrap().as_str().unwrap()).unwrap(), now, 600).unwrap();
        let got = open_peer(&b, &item_from(&a, &mfa, &skm["envelope"]), &json!([{"seed": pk["seed"]}]), now).unwrap();
        assert_eq!(got["content_type"], group::CT_SENDER_KEY);
        let held = group::parse_sender_key(got["body"].as_str().unwrap(),
            got["sender_account_id"].as_str().unwrap(), got["sender_device_id"].as_str().unwrap()).unwrap();

        // Two texts; B reads them out of order.
        let rb = json!([{ "account_id": b["account_id"], "device_id": b["device_id"], "server_id": null }]);
        let m1 = seal_group(&a, &chain, "first", &rb, now, 600).unwrap();
        let m2 = seal_group(&a, &m1["chain"], "second", &rb, now, 600).unwrap();
        let state = &st["state"];
        let o2 = open_group(&b, &item_from(&a, &mfa, &m2["envelopes"][0]["envelope"]), &json!([held]), state, now).unwrap();
        assert_eq!(o2["text"], "second");
        let o1 = open_group(&b, &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]), &json!([o2["chain"]]), state, now).unwrap();
        assert_eq!(o1["text"], "first");
        // Replay with the advanced chain fails.
        assert!(open_group(&b, &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]), &json!([o1["chain"]]), state, now).is_err());

        // Text before its key: reported as waiting.
        let e = open_group(&b, &item_from(&a, &mfa, &m1["envelopes"][0]["envelope"]), &json!([]), state, now).unwrap_err();
        assert!(e.to_string().contains("WAITING_FOR_KEY"));

        // C (not a member) holds a copy of A's chain and seals with it under
        // its own signature: refused, the chain belongs to A's device.
        let mc = seal_group(&c, &chain, "forged", &rb, now, 600).unwrap();
        assert!(open_group(&b, &item_from(&c, &mfc, &mc["envelopes"][0]["envelope"]), &json!([held]), state, now).is_err());

        // D is a member, so it legitimately holds A's chain, and seals with it
        // under its own signature. Only the chain-owner binding stops this.
        let d = new_identity().unwrap();
        let mfd = manifest(&d, now).unwrap();
        let st_d = group::encode_state(&json!({ "group_id": gid, "epoch": 0, "name": "Engines", "created_at": now,
            "members": [mem(&a, 1), mem(&b, 0), mem(&d, 0)] })).unwrap();
        let md = seal_group(&d, &chain, "pretending to be A", &rb, now, 600).unwrap();
        let err = open_group(&b, &item_from(&d, &mfd, &md["envelopes"][0]["envelope"]), &json!([held]), &st_d["state"], now).unwrap_err();
        assert!(err.to_string().contains("signing device"), "{err}");

        // A group text smuggled through the prekey path is refused on open.
        let pk3 = new_prekey(&b, now, 3600).unwrap();
        let smuggled = seal_inner(&a, &json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk3["spki"], "server_id": null }),
            &PeerMessage { conversation_id: unhex(&gid).unwrap(), content_type: group::CT_GROUP_TEXT, created_at: now, text: Some("x".into()), ..Default::default() }, now, 600).unwrap();
        assert!(open_peer(&b, &item_from(&a, &mfa, &smuggled["envelope"]), &json!([{"seed": pk3["seed"]}]), now).is_err());

        // A removed from the state: its texts are refused.
        let st_no_a = group::encode_state(&json!({ "group_id": gid, "epoch": 1, "prev_hash": st["hash"], "name": "Engines",
            "created_at": now, "members": [mem(&b, 1)] })).unwrap();
        assert!(open_group(&b, &item_from(&a, &mfa, &m2["envelopes"][0]["envelope"]), &json!([held]), &st_no_a["state"], now).is_err());

        // Group text is never accepted through the prekey path.
        let pk2 = new_prekey(&b, now, 3600).unwrap();
        assert!(seal_extension(&a, &json!({ "account_id": b["account_id"], "device_id": b["device_id"], "prekey_spki": pk2["spki"], "server_id": null }),
            group::CT_GROUP_TEXT, &unhex(&gid).unwrap(), vec![1], now, 600).is_err());
    }
}
