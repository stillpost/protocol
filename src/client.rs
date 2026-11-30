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
use crate::{bail, cms, cose, Error, Result};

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
        _ => bail!("client: unknown operation {op}"),
    };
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
    Ok(json!({ "blob": hex(&envelope::build(&env, &id.sign)?), "request_id": hex(&request_id) }))
}

/// Verifies and decrypts a CONTROL_RESPONSE and decodes the op-specific
/// body. Fails closed on any check (§9.7): wrong relay, wrong addressee,
/// mismatched request ID, bad signature, or undecryptable content.
pub fn control_response(id_j: &Json, relay: &Json, op: u64, request_id: &str, blob_hex: &str) -> Result<Json> {
    let id = ident(id_j)?;
    let (env, s1) = envelope::open(&unhex(blob_hex)?)?;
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
    let (status, body) = protocol::parse_control(&payload)?;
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
            OP_FETCH => {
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
    let payload = protocol::encode_peer_message(&PeerMessage {
        conversation_id: conv.clone(),
        content_type: protocol::PEER_CONTENT_TEXT,
        created_at: now,
        text: Some(text.to_string()),
        attachment_manifest: None,
        reply_to,
    })?;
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
    if pm.conversation_id != crypto::conversation_id(&id.account_id, &sender_account)? {
        bail!("client: conversation ID does not match the participants");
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
        "reply_to": pm.reply_to.map(|r| hex(&r)),
        "created_at": pm.created_at,
        "prekey_ski": hex(&ski),
    }))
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
}
