//! Account profile metadata (specification §31, SPT-018), matching the Go
//! relay's validator rule for rule so a client never signs a record the
//! relay must reject.

use serde_json::{Map as JMap, Value as Json, json};
use unicode_normalization::{UnicodeNormalization, is_nfc};

use crate::cbor::{self, Value};
use crate::conformance::{hex, unhex};
use crate::crypto::{self, SignKey};
use crate::{Result, bail, cose};

pub const PROFILE_AAD: &str = "Stillpost SPT/1 profile";
pub const AVATAR_MAX: u64 = 65536;
const AVATAR_TYPES: [&str; 3] = ["image/png", "image/jpeg", "image/webp"];

/// Registered keys (§31.4–§31.5), in the order a client should present them.
pub const KNOWN_KEYS: [&str; 11] = [
    "name",
    "description",
    "avatar",
    "pronouns",
    "location",
    "url",
    "com.x",
    "com.github",
    "social.bsky",
    "org.mastodon",
    "org.telegram",
];

pub fn valid_key(k: &str) -> bool {
    let b = k.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
}

fn clean_text(v: &str, allow_lf: bool) -> bool {
    is_nfc(v)
        && v.chars().all(|c| {
            (c == '\n' && allow_lf)
                || !(c.is_control()
                    || ('\u{202A}'..='\u{202E}').contains(&c)
                    || ('\u{2066}'..='\u{2069}').contains(&c))
        })
}

fn scalars(v: &str, min: usize, max: usize) -> bool {
    let n = v.chars().count();
    n >= min && n <= max
}

fn charset(v: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

fn dns_name(v: &str) -> bool {
    let v = v.to_ascii_lowercase();
    v.len() <= 253
        && v.contains('.')
        && v.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
        })
}

fn https_url(v: &str) -> bool {
    let Some(rest) = v.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    v.len() <= 512
        && !authority.is_empty()
        && !authority.contains('@')
        && !v.contains(char::is_whitespace)
}

/// Validates one text value for a key. Mirrors protocol.validValue (Go).
pub fn valid_value(k: &str, v: &str) -> bool {
    match k {
        "name" => clean_text(v, false) && scalars(v, 1, 64) && v.len() <= 256,
        "description" => clean_text(v, true) && scalars(v, 1, 280) && v.len() <= 1024,
        "avatar" => false,
        _ => {
            if !clean_text(v, false) || v.is_empty() || v.len() > 512 {
                return false;
            }
            match k {
                "url" => https_url(v),
                "pronouns" => scalars(v, 1, 32),
                "location" => scalars(v, 1, 64),
                "com.x" => charset(v, 1, 15, b"_"),
                "com.github" => charset(v, 1, 39, b"-"),
                "org.telegram" => charset(v, 5, 32, b"_"),
                "social.bsky" => dns_name(v),
                "org.mastodon" => match v.split_once('@') {
                    Some((u, h)) => charset(u, 1, 64, b"_.-") && dns_name(h),
                    None => false,
                },
                // The relay this account prefers (SPECIFICATION-1.1 §9): <96-hex server id>@<host>[:port].
                // Advisory only — a relay outage must never make an account unreachable.
                "relay.primary" => match v.split_once('@') {
                    Some((id, host)) => {
                        id.len() == 96
                            && id.bytes().all(|c| c.is_ascii_hexdigit())
                            && host_with_port(host)
                    }
                    None => false,
                },
                _ => k.contains('.'),
            }
        }
    }
}

/// A host name, optionally with a port: what an address suffix looks like.
/// DNS rules where the name is a DNS name; loopback and port-suffixed forms
/// are accepted because development relays address themselves that way.
fn host_with_port(v: &str) -> bool {
    match v.rsplit_once(':') {
        Some((h, p)) => {
            !p.is_empty()
                && p.len() <= 5
                && p.bytes().all(|c| c.is_ascii_digit())
                && (dns_name(h)
                    || h.split('.').all(|l| {
                        !l.is_empty()
                            && l.len() <= 63
                            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    }))
        }
        None => dns_name(v),
    }
}

/// Signs a profile record (§31.2) from JSON records. Text values are NFC
/// normalised and trimmed first; empty values are dropped. Any value that
/// still fails §31.4–§31.5 aborts with the offending keys.
pub fn sign(
    root: &SignKey,
    root_spki: &[u8],
    account_id: &[u8],
    records: &Json,
    sequence: u64,
    now: u64,
) -> Result<Json> {
    let Json::Object(obj) = records else {
        bail!("profile: records must be an object")
    };
    let mut pairs = Vec::new();
    let mut bad = Vec::new();
    let mut clean = JMap::new();
    for (k, v) in obj {
        if !valid_key(k) {
            bad.push(k.clone());
            continue;
        }
        if k == "avatar" {
            if v.is_null() {
                continue;
            }
            let mt = v.get("media_type").and_then(Json::as_str).unwrap_or("");
            let digest = unhex(v.get("digest").and_then(Json::as_str).unwrap_or(""))?;
            let len = v.get("length").and_then(Json::as_u64).unwrap_or(0);
            if !AVATAR_TYPES.contains(&mt) || digest.len() != 48 || len == 0 || len > AVATAR_MAX {
                bad.push(k.clone());
                continue;
            }
            pairs.push((
                Value::Text(k.clone()),
                Value::Map(vec![
                    (Value::Uint(0), Value::Text(mt.into())),
                    (Value::Uint(1), Value::Bytes(digest)),
                    (Value::Uint(2), Value::Uint(len)),
                ]),
            ));
            clean.insert(k.clone(), v.clone());
            continue;
        }
        let Some(raw) = v.as_str() else {
            bad.push(k.clone());
            continue;
        };
        let t: String = raw.trim().nfc().collect();
        let t = if k == "description" {
            t.replace("\r\n", "\n")
        } else {
            t
        };
        if t.is_empty() {
            continue;
        }
        if !valid_value(k, &t) {
            bad.push(k.clone());
            continue;
        }
        pairs.push((Value::Text(k.clone()), Value::Text(t.clone())));
        clean.insert(k.clone(), json!(t));
    }
    if !bad.is_empty() {
        bad.sort();
        bail!("profile: invalid keys: {}", bad.join(","));
    }
    let payload = cbor::encode(&Value::Map(vec![
        (Value::Uint(0), Value::Uint(1)),
        (Value::Uint(1), Value::Bytes(account_id.to_vec())),
        (Value::Uint(2), Value::Uint(sequence)),
        (Value::Uint(3), Value::Uint(now)),
        (Value::Uint(4), Value::Map(pairs)),
    ]))?;
    let record = cose::sign(
        root,
        &crypto::fingerprint(root_spki),
        &payload,
        PROFILE_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )?;
    Ok(
        json!({ "record": hex(&record), "sequence": sequence, "records": clean, "payload_size": payload.len() }),
    )
}

/// Verifies a profile record against an account root (§31.7) and returns
/// its contents. Keys outside the registered set, or whose value fails its
/// rule, are reported in `ignored` and not returned: a client renders only
/// values it can validate.
pub fn verify(root_spki: &[u8], record: &[u8]) -> Result<Json> {
    let root = crypto::parse_mldsa_spki(root_spki)?;
    let s1 = cose::parse(record)?;
    if s1.kid()? != crypto::fingerprint(root_spki) {
        bail!("profile: not signed by the account root");
    }
    s1.verify(&root, PROFILE_AAD.as_bytes(), crypto::CONTENT_TYPE)?;
    let m = cbor::decode(&s1.payload)?;
    for (k, _) in cbor::as_map(&m)? {
        match k {
            Value::Uint(l) if *l <= 4 => {}
            _ => bail!("profile: unknown top-level label"),
        }
    }
    let get = |l: u64| {
        m.map_get_uint(l)
            .ok_or_else(|| crate::Error::new(format!("profile: missing label {l}")))
    };
    if cbor::as_uint(get(0)?)? != 1 {
        bail!("profile: unsupported version");
    }
    let account = cbor::as_bytes(get(1)?)?.to_vec();
    if account != crypto::account_id(root_spki) {
        bail!("profile: account ID does not match the root key");
    }
    let sequence = cbor::as_uint(get(2)?)?;
    if sequence == 0 {
        bail!("profile: sequence must be at least 1");
    }
    let issued_at = cbor::as_uint(get(3)?)?;
    let mut records = JMap::new();
    let mut ignored = Vec::new();
    for (k, v) in cbor::as_map(get(4)?)? {
        let key = cbor::as_text(k)?.to_string();
        if key == "avatar" {
            let ok = (|| -> Result<Json> {
                let mt = cbor::as_text(
                    v.map_get_uint(0)
                        .ok_or_else(|| crate::Error::new("avatar"))?,
                )?;
                let d = cbor::as_bytes(
                    v.map_get_uint(1)
                        .ok_or_else(|| crate::Error::new("avatar"))?,
                )?;
                let n = cbor::as_uint(
                    v.map_get_uint(2)
                        .ok_or_else(|| crate::Error::new("avatar"))?,
                )?;
                if !AVATAR_TYPES.contains(&mt)
                    || d.len() != 48
                    || n == 0
                    || n > AVATAR_MAX
                    || cbor::as_map(v)?.len() != 3
                {
                    bail!("avatar");
                }
                Ok(json!({ "media_type": mt, "digest": hex(d), "length": n }))
            })();
            match ok {
                Ok(a) => drop(records.insert(key, a)),
                Err(_) => ignored.push(key),
            }
            continue;
        }
        match cbor::as_text(v) {
            Ok(t) if valid_key(&key) && valid_value(&key, t) => drop(records.insert(key, json!(t))),
            _ => ignored.push(key),
        }
    }
    Ok(json!({
        "account_id": hex(&account), "sequence": sequence, "issued_at": issued_at,
        "records": records, "ignored": ignored,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_match_the_relay() {
        assert!(valid_value("name", "Ada Lovelace"));
        assert!(!valid_value("name", "evil\u{202E}gnp.exe"));
        assert!(!valid_value("name", "Cafe\u{301}"), "non-NFC must fail");
        assert!(!valid_value("name", "two\nlines"));
        assert!(valid_value("description", "two\nlines"));
        assert!(valid_value("url", "https://example.org/a?b"));
        assert!(!valid_value("url", "http://example.org"));
        assert!(!valid_value("url", "https://user@example.org"));
        assert!(valid_value("com.x", "ada_l") && !valid_value("com.x", "@ada"));
        assert!(
            valid_value("org.mastodon", "ada@hachyderm.io") && !valid_value("org.mastodon", "ada")
        );
        assert!(
            valid_value("social.bsky", "ada.bsky.social") && !valid_value("social.bsky", "-x.com")
        );
        assert!(
            !valid_value("twitter", "ada"),
            "undotted unregistered keys are reserved"
        );
        assert!(valid_value("org.example.badge", "anything"));
        assert!(!valid_key("Name") && !valid_key("1abc") && valid_key("com.x"));
    }
}
