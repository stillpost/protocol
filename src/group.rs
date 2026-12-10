//! Extension 1: groups with sender keys (specification §32.1).
//!
//! Group state (content type 64) and sender keys (65) travel pairwise as
//! ordinary prekey-encrypted peer messages, their payload in peer-message
//! label 6. Group texts (66) are encrypted once under the sender's current
//! chain message key using CMS KEKRecipientInfo and carried in one signed
//! PEER_MESSAGE envelope per recipient device. Relays are unchanged.

use hkdf::Hkdf;
use serde_json::{Value as Json, json};
use sha2::Sha256;

use crate::cbor::{self, Value};
use crate::conformance::{hex, unhex};
use crate::crypto;
use crate::{Error, Result, bail};

pub const CT_GROUP_STATE: u64 = 64;
pub const CT_SENDER_KEY: u64 = 65;
pub const CT_GROUP_TEXT: u64 = 66;
pub const MAX_MEMBERS: usize = 256;
pub const MAX_SKIPPED: usize = 2000;
pub const ROLE_MEMBER: u64 = 0;
pub const ROLE_ADMIN: u64 = 1;
const INFO_MESSAGE: &[u8] = b"Stillpost SPT/1 ext-1 message key";
const INFO_CHAIN: &[u8] = b"Stillpost SPT/1 ext-1 chain key";

fn jhex(j: &Json, k: &str) -> Result<Vec<u8>> {
    unhex(
        j.get(k)
            .and_then(Json::as_str)
            .ok_or_else(|| Error::new(format!("group: missing {k}")))?,
    )
}
fn jstr<'a>(j: &'a Json, k: &str) -> Result<&'a str> {
    j.get(k)
        .and_then(Json::as_str)
        .ok_or_else(|| Error::new(format!("group: missing {k}")))
}
fn ju(j: &Json, k: &str) -> Result<u64> {
    j.get(k)
        .and_then(Json::as_u64)
        .ok_or_else(|| Error::new(format!("group: missing {k}")))
}
fn mget(m: &Value, l: u64) -> Result<&Value> {
    m.map_get_uint(l)
        .ok_or_else(|| Error::new(format!("group: missing label {l}")))
}

// ---------------------------------------------------------------------------
// Group state (§32.1.3)
// ---------------------------------------------------------------------------

/// Encodes and validates a state from JSON; returns {payload, hash, state}.
pub fn encode_state(st: &Json) -> Result<Json> {
    let gid = jhex(st, "group_id")?;
    let epoch = ju(st, "epoch")?;
    let mut members = vec![];
    for m in st
        .get("members")
        .and_then(Json::as_array)
        .ok_or_else(|| Error::new("group: missing members"))?
    {
        members.push(Value::Map(vec![
            (Value::Uint(0), Value::Bytes(jhex(m, "account_id")?)),
            (Value::Uint(1), Value::Bytes(jhex(m, "server_id")?)),
            (Value::Uint(2), Value::Text(jstr(m, "host")?.into())),
            (Value::Uint(3), Value::Text(jstr(m, "username")?.into())),
            (Value::Uint(4), Value::Uint(ju(m, "role")?)),
        ]));
    }
    let mut pairs = vec![
        (Value::Uint(0), Value::Bytes(gid)),
        (Value::Uint(1), Value::Uint(epoch)),
        (Value::Uint(3), Value::Text(jstr(st, "name")?.trim().into())),
        (Value::Uint(4), Value::Array(members)),
        (Value::Uint(5), Value::Uint(ju(st, "created_at")?)),
    ];
    if epoch > 0 {
        pairs.push((Value::Uint(2), Value::Bytes(jhex(st, "prev_hash")?)));
    }
    let payload = cbor::encode(&Value::Map(pairs))?;
    let parsed = parse_state(&payload)?; // validates
    Ok(
        json!({ "payload": hex(&payload), "hash": hex(&crypto::fingerprint(&payload)), "state": parsed }),
    )
}

/// Strictly parses and validates a state payload into JSON.
pub fn parse_state(payload: &[u8]) -> Result<Json> {
    let m = cbor::decode(payload)?;
    let gid = cbor::as_bytes(mget(&m, 0)?)?.to_vec();
    if gid.len() != 48 {
        bail!("group: group ID must be 48 octets");
    }
    let epoch = cbor::as_uint(mget(&m, 1)?)?;
    let prev = match m.map_get_uint(2) {
        Some(v) => Some(cbor::as_bytes(v)?.to_vec()),
        None => None,
    };
    if (epoch == 0) != prev.is_none() || prev.as_ref().is_some_and(|p| p.len() != 48) {
        bail!("group: previous hash must be present (48 octets) exactly when epoch > 0");
    }
    let name = cbor::as_text(mget(&m, 3)?)?;
    if !crate::profile::valid_value("name", name) {
        bail!("group: invalid group name");
    }
    let arr = cbor::as_array(mget(&m, 4)?)?;
    if arr.is_empty() || arr.len() > MAX_MEMBERS {
        bail!("group: 1 to {MAX_MEMBERS} members");
    }
    let mut members = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut admins = 0;
    for e in arr {
        let acct = cbor::as_bytes(mget(e, 0)?)?;
        let sid = cbor::as_bytes(mget(e, 1)?)?;
        let host = cbor::as_text(mget(e, 2)?)?;
        let user = cbor::as_text(mget(e, 3)?)?;
        let role = cbor::as_uint(mget(e, 4)?)?;
        if acct.len() != 48
            || sid.len() != 48
            || host.is_empty()
            || user.is_empty()
            || role > ROLE_ADMIN
        {
            bail!("group: malformed member");
        }
        // Member host/username are rendered to the user, so they must not
        // carry control characters or bidi-override directives (a spoofing
        // vector, not a display nicety). Mirrors profile::clean_text's rule.
        if !member_text(host, 253) || !member_text(user, 64) {
            bail!("group: malformed member");
        }
        if !seen.insert(acct.to_vec()) {
            bail!("group: duplicate member");
        }
        admins += (role == ROLE_ADMIN) as usize;
        members.push(json!({ "account_id": hex(acct), "server_id": hex(sid), "host": host, "username": user, "role": role }));
    }
    if admins == 0 {
        bail!("group: at least one admin");
    }
    Ok(json!({
        "group_id": hex(&gid), "epoch": epoch, "prev_hash": prev.map(|p| hex(&p)),
        "name": name, "members": members, "created_at": cbor::as_uint(mget(&m, 5)?)?,
    }))
}

/// True when a member-supplied text field is short enough and free of
/// control characters and bidi-override directives.
fn member_text(v: &str, max: usize) -> bool {
    !v.is_empty()
        && v.len() <= max
        && v.chars().all(|c| {
            !(c.is_control()
                || ('\u{202A}'..='\u{202E}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c))
        })
}

fn is_admin(state: &Json, account: &str) -> bool {
    state["members"].as_array().is_some_and(|ms| {
        ms.iter()
            .any(|m| m["account_id"] == account && m["role"] == ROLE_ADMIN)
    })
}

pub fn is_member(state: &Json, account: &str) -> bool {
    state["members"]
        .as_array()
        .is_some_and(|ms| ms.iter().any(|m| m["account_id"] == account))
}

/// Applies the acceptance rules of §32.1.3 to a received state.
///
/// `current`/`parent` are this device's current state and its predecessor
/// (payload hex, or null); `sender` is the verified sending account and
/// `me` this account. Returns {accepted, reason, state, hash, payload}.
pub fn accept_state(
    current: Option<&str>,
    parent: Option<&str>,
    new_hex: &str,
    sender: &str,
    me: &str,
) -> Result<Json> {
    let new_payload = unhex(new_hex)?;
    let new = parse_state(&new_payload)?;
    let new_hash = hex(&crypto::fingerprint(&new_payload));
    let ok = |reason: &str| json!({ "accepted": true, "reason": reason, "state": new, "hash": new_hash, "payload": new_hex });
    let no = |reason: &str| Ok(json!({ "accepted": false, "reason": reason }));

    let Some(cur_hex) = current else {
        // First sight of a group: trust the admin who added us (TOFU, §32.1.3).
        if !is_member(&new, me) {
            return no("not_a_member");
        }
        if !is_admin(&new, sender) {
            return no("sender_not_admin");
        }
        if new["epoch"] == 0
            && new["members"]
                .as_array()
                .map(|m| m.iter().filter(|x| x["role"] == ROLE_ADMIN).count())
                != Some(1)
        {
            return no("creation_must_have_one_admin");
        }
        return Ok(ok("joined"));
    };
    let cur_payload = unhex(cur_hex)?;
    let cur = parse_state(&cur_payload)?;
    if cur["group_id"] != new["group_id"] {
        return no("other_group");
    }
    let cur_hash = hex(&crypto::fingerprint(&cur_payload));
    let (ce, ne) = (
        cur["epoch"].as_u64().unwrap_or(0),
        new["epoch"].as_u64().unwrap_or(0),
    );
    if ne == ce + 1 {
        if new["prev_hash"] != cur_hash.as_str() {
            return no("prev_hash_mismatch");
        }
        if !is_admin(&cur, sender) {
            return no("sender_not_admin");
        }
        return Ok(ok("advanced"));
    }
    if ne == ce && new_hash != cur_hash {
        // Fork: lower hash wins among states valid against the same parent.
        let Some(par_hex) = parent else {
            return no("fork_without_parent");
        };
        let par_payload = unhex(par_hex)?;
        let par = parse_state(&par_payload)?;
        if new["prev_hash"] != hex(&crypto::fingerprint(&par_payload)).as_str()
            || !is_admin(&par, sender)
        {
            return no("fork_invalid");
        }
        return if new_hash < cur_hash {
            Ok(ok("fork_won"))
        } else {
            no("fork_lost")
        };
    }
    if ne <= ce {
        return no("stale");
    }
    no("epoch_gap")
}

// ---------------------------------------------------------------------------
// Sender chains (§32.1.4)
// ---------------------------------------------------------------------------

fn hkdf32(ikm: &[u8], info: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![0u8; 32];
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out)
        .map_err(|_| Error::new("group: hkdf"))?;
    Ok(out)
}

pub fn message_key(chain_key: &[u8]) -> Result<Vec<u8>> {
    hkdf32(chain_key, INFO_MESSAGE)
}

pub fn next_chain_key(chain_key: &[u8]) -> Result<Vec<u8>> {
    hkdf32(chain_key, INFO_CHAIN)
}

/// A fresh sending chain for this device.
pub fn new_chain(group_id: &str, epoch: u64) -> Result<Json> {
    Ok(json!({
        "group_id": group_id, "epoch": epoch,
        "chain_id": hex(&crypto::random_vec(16)?), "chain_key": hex(&crypto::random_vec(32)?), "iteration": 0,
    }))
}

/// Sender-key payload (content type 65) for distributing `chain`.
pub fn encode_sender_key(chain: &Json) -> Result<Json> {
    let p = cbor::encode(&Value::Map(vec![
        (Value::Uint(0), Value::Bytes(jhex(chain, "group_id")?)),
        (Value::Uint(1), Value::Uint(ju(chain, "epoch")?)),
        (Value::Uint(2), Value::Bytes(jhex(chain, "chain_id")?)),
        (Value::Uint(3), Value::Bytes(jhex(chain, "chain_key")?)),
        (Value::Uint(4), Value::Uint(ju(chain, "iteration")?)),
    ]))?;
    Ok(json!(hex(&p)))
}

/// Parses a received sender key and binds it to the verified sending device.
pub fn parse_sender_key(body_hex: &str, owner_account: &str, owner_device: &str) -> Result<Json> {
    let m = cbor::decode(&unhex(body_hex)?)?;
    let gid = cbor::as_bytes(mget(&m, 0)?)?;
    let cid = cbor::as_bytes(mget(&m, 2)?)?;
    let ck = cbor::as_bytes(mget(&m, 3)?)?;
    if gid.len() != 48 || cid.len() != 16 || ck.len() != 32 {
        bail!("group: malformed sender key");
    }
    Ok(json!({
        "group_id": hex(gid), "epoch": cbor::as_uint(mget(&m, 1)?)?, "chain_id": hex(cid),
        "chain_key": hex(ck), "iteration": cbor::as_uint(mget(&m, 4)?)?,
        "owner_account": owner_account, "owner_device": owner_device, "skipped": [],
    }))
}

/// Key identifier: chain ID ‖ uint32be(iteration) (§32.1.5).
pub fn key_id(chain_id: &[u8], iteration: u64) -> Result<Vec<u8>> {
    let i = u32::try_from(iteration).map_err(|_| Error::new("group: chain exhausted; rotate"))?;
    let mut id = chain_id.to_vec();
    id.extend_from_slice(&i.to_be_bytes());
    Ok(id)
}

/// Derives the message key for `iteration` from a receiving chain, advancing
/// it. Returns (message key, updated chain). Each key is usable once.
pub fn receive_key(chain: &Json, iteration: u64) -> Result<(Vec<u8>, Json)> {
    let mut out = chain.clone();
    let cur = ju(chain, "iteration")?;
    let mut skipped: Vec<Json> = chain["skipped"].as_array().cloned().unwrap_or_default();
    if iteration < cur {
        let Some(pos) = skipped.iter().position(|s| s["i"] == iteration) else {
            bail!("group: message key already used or expired (replay)");
        };
        let mk = unhex(skipped[pos]["key"].as_str().unwrap_or(""))?;
        skipped.remove(pos);
        out["skipped"] = json!(skipped);
        return Ok((mk, out));
    }
    if iteration - cur > MAX_SKIPPED as u64 {
        bail!("group: too far ahead in the chain");
    }
    let mut ck = jhex(chain, "chain_key")?;
    for i in cur..iteration {
        skipped.push(json!({ "i": i, "key": hex(&message_key(&ck)?) }));
        ck = next_chain_key(&ck)?;
    }
    if skipped.len() > MAX_SKIPPED {
        let drop = skipped.len() - MAX_SKIPPED;
        skipped.drain(..drop);
    }
    let mk = message_key(&ck)?;
    out["chain_key"] = json!(hex(&next_chain_key(&ck)?));
    out["iteration"] = json!(iteration + 1);
    out["skipped"] = json!(skipped);
    Ok((mk, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(acct: &[u8], role: u64) -> Json {
        json!({ "account_id": hex(acct), "server_id": hex(&[9; 48]), "host": "relay.test", "username": "u", "role": role })
    }

    #[test]
    fn state_rules() {
        let (a, b, c) = ([1u8; 48], [2u8; 48], [3u8; 48]);
        let g = hex(&[7u8; 48]);
        let s0 = encode_state(
            &json!({ "group_id": g, "epoch": 0, "name": "Engines", "created_at": 1,
            "members": [member(&a, 1), member(&b, 0)] }),
        )
        .unwrap();
        let p0 = s0["payload"].as_str().unwrap().to_string();
        // B joins from A's creation state.
        assert_eq!(
            accept_state(None, None, &p0, &hex(&a), &hex(&b)).unwrap()["accepted"],
            true
        );
        // A non-admin cannot introduce a group or advance it.
        assert_eq!(
            accept_state(None, None, &p0, &hex(&b), &hex(&b)).unwrap()["accepted"],
            false
        );
        let s1 = encode_state(&json!({ "group_id": g, "epoch": 1, "prev_hash": s0["hash"], "name": "Engines", "created_at": 1,
            "members": [member(&a, 1), member(&b, 0), member(&c, 0)] })).unwrap();
        let p1 = s1["payload"].as_str().unwrap();
        assert_eq!(
            accept_state(Some(&p0), None, p1, &hex(&b), &hex(&b)).unwrap()["reason"],
            "sender_not_admin"
        );
        assert_eq!(
            accept_state(Some(&p0), None, p1, &hex(&a), &hex(&b)).unwrap()["reason"],
            "advanced"
        );
        assert_eq!(
            accept_state(Some(p1), Some(&p0), &p0, &hex(&a), &hex(&b)).unwrap()["reason"],
            "stale"
        );
        // Fork: two epoch-1 states from the same parent; lower hash wins on both sides.
        let s1b = encode_state(&json!({ "group_id": g, "epoch": 1, "prev_hash": s0["hash"], "name": "Engines!", "created_at": 1,
            "members": [member(&a, 1), member(&b, 0)] })).unwrap();
        let p1b = s1b["payload"].as_str().unwrap();
        let x = accept_state(Some(p1), Some(&p0), p1b, &hex(&a), &hex(&b)).unwrap();
        let y = accept_state(Some(p1b), Some(&p0), p1, &hex(&a), &hex(&b)).unwrap();
        assert_ne!(x["accepted"], y["accepted"], "exactly one side switches");
        // Structural rules.
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "x", "created_at": 1, "members": [member(&a, 0)] })).is_err(), "needs an admin");
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "x", "created_at": 1, "members": [member(&a, 1), member(&a, 0)] })).is_err(), "duplicates");
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "evil\u{202E}", "created_at": 1, "members": [member(&a, 1)] })).is_err());
        // Member host/username must reject control chars and bidi overrides.
        let mut hostile = member(&a, 1);
        hostile["host"] = json!("relay\u{1F}.test");
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "x", "created_at": 1, "members": [hostile] })).is_err(), "control char in host");
        let mut bidi = member(&a, 1);
        bidi["username"] = json!("\u{202E}user");
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "x", "created_at": 1, "members": [bidi] })).is_err(), "bidi override in username");
        let mut long = member(&a, 1);
        long["host"] = json!("a".repeat(254));
        assert!(encode_state(&json!({ "group_id": g, "epoch": 0, "name": "x", "created_at": 1, "members": [long] })).is_err(), "overlong host");
    }

    #[test]
    fn ratchet_out_of_order_and_replay() {
        let ck0 = crypto::random_vec(32).unwrap();
        // Sender's keys for iterations 0..5.
        let mut ck = ck0.clone();
        let mut sent = vec![];
        for _ in 0..5 {
            sent.push(message_key(&ck).unwrap());
            ck = next_chain_key(&ck).unwrap();
        }
        let chain = json!({ "chain_key": hex(&ck0), "iteration": 0, "skipped": [] });
        let (k3, chain) = receive_key(&chain, 3).unwrap();
        assert_eq!(k3, sent[3]);
        let (k1, chain) = receive_key(&chain, 1).unwrap();
        assert_eq!(k1, sent[1]);
        assert!(receive_key(&chain, 1).is_err(), "replay of a used key");
        assert!(receive_key(&chain, 3).is_err(), "replay of the newest key");
        let (k4, _) = receive_key(&chain, 4).unwrap();
        assert_eq!(k4, sent[4]);
        // A receiver joining at iteration 3 cannot derive earlier keys.
        assert!(
            receive_key(
                &json!({ "chain_key": hex(&ck0), "iteration": 3, "skipped": [] }),
                1
            )
            .is_err()
        );
    }
}
