// SPT/1.1 §13 DNS relay discovery: the TXT record parser. Pure string
// work — the lookup itself rides the client's platform (native resolver
// or DoH). Every parsed fact is re-verified against the root-signed
// descriptor; the record is a locator with an identity hint, never a
// trust anchor.

/// One parsed discovery record.
pub struct Discovery {
    /// The root-key fingerprint the record claims (96 lowercase hex).
    pub root: String,
    /// Forward role: the HTTPS origin to connect at.
    pub endpoint: Option<String>,
    /// Reverse role: the identity host this endpoint serves.
    pub serves: Option<String>,
    /// Reverse role: optional display label, shown only after the
    /// descriptor's server id matches `root`.
    pub label: Option<String>,
}

/// Parses the TXT answer for `_spt1.<host>`: one string per full record
/// (the caller concatenates a record's 255-octet chunks). Returns the
/// first valid record, or None when nothing usable is present — the §13.2
/// fallback to 1.0 direct behaviour.
pub fn parse_discovery(records: &[String]) -> Option<Discovery> {
    for raw in records {
        if let Some(d) = parse_one(raw) {
            return Some(d);
        }
    }
    None
}

fn parse_one(raw: &str) -> Option<Discovery> {
    let mut root = None;
    let mut endpoint = None;
    let mut serves = None;
    let mut label = None;
    let mut first = true;
    for pair in raw.split_whitespace() {
        let (k, v) = pair.split_once('=')?;
        if first {
            // The protocol gate is the first pair.
            if k != "v" || v != "spt1" {
                return None;
            }
            first = false;
            continue;
        }
        match k {
            "root" => {
                let v = v.to_lowercase();
                if v.len() != 96 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                if root.is_some() {
                    return None;
                }
                root = Some(v);
            }
            "endpoint" => {
                if !valid_origin(v) || endpoint.is_some() {
                    return None;
                }
                endpoint = Some(v.to_string());
            }
            "serves" => {
                if !valid_host(v) || serves.is_some() {
                    return None;
                }
                serves = Some(v.to_string());
            }
            "label" => {
                if v.is_empty() || v.len() > 64 || !v.chars().all(|c| c.is_ascii_graphic()) || label.is_some() {
                    return None;
                }
                label = Some(v.to_string());
            }
            // Unknown keys are ignored (forward compatible).
            _ => {}
        }
    }
    // The version gate must have appeared, root is mandatory, and the two
    // roles are mutually exclusive (§13.1).
    let root = root?;
    if first || (endpoint.is_some() && serves.is_some()) {
        return None;
    }
    Some(Discovery { root, endpoint, serves, label })
}

/// `https://host[:port]` — exactly an origin, no path, no query.
fn valid_origin(v: &str) -> bool {
    let rest = match v.strip_prefix("https://") {
        Some(r) => r,
        None => return false,
    };
    valid_host_port(rest)
}

fn valid_host_port(v: &str) -> bool {
    match v.rsplit_once(':') {
        Some((h, p)) => {
            !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) && valid_host(h)
        }
        None => valid_host(v),
    }
}

/// Host name shape: letters, digits, hyphens, dots; labels 1..63 octets,
/// no leading/trailing hyphen or dot, total length at most 253.
fn valid_host(v: &str) -> bool {
    if v.is_empty() || v.len() > 253 {
        return false;
    }
    v.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_and_reverse() {
        let d = parse_discovery(&["v=spt1 root=402eb963 endpoint=https://relay.stillpost.dev".to_string()]).unwrap();
        assert_eq!(d.root, "402eb963");
        assert_eq!(d.endpoint.as_deref(), Some("https://relay.stillpost.dev"));
        assert!(d.serves.is_none());

        let d = parse_discovery(&["v=spt1 root=402eb963 serves=stillpost.dev label=Stillpost".to_string()]).unwrap();
        assert_eq!(d.serves.as_deref(), Some("stillpost.dev"));
        assert_eq!(d.label.as_deref(), Some("Stillpost"));
        assert!(d.endpoint.is_none());
    }

    #[test]
    fn malformed_forms_fall_through() {
        for bad in [
            "endpoint=https://x.example",                            // no version gate
            "v=spt1",                                                // no root
            "v=spt1 root=xyz endpoint=https://x.example",            // bad root
            "v=spt1 root=402eb963 endpoint=http://x.example",        // not https
            "v=spt1 root=402eb963 endpoint=https://x.example/p",     // path
            "v=spt1 root=402eb963 endpoint=https://x.example serves=y.example", // both roles
            "v=spt1 root=402eb963 serves=-bad.example",              // bad label host
            "v=spt1 root=402eb963 serves=x.example label=",          // empty label
        ] {
            assert!(parse_discovery(&[bad.to_string()]).is_none(), "accepted {bad}");
        }
        // Unknown keys are tolerated; the first valid record wins.
        let d = parse_discovery(&[
            "v=spt1 root=bad endpoint=https://x".to_string(),
            "v=spf1 -all".to_string(),
            "v=spt1 root=402eb963 endpoint=https://y.example ttl=300".to_string(),
        ])
        .unwrap();
        assert_eq!(d.endpoint.as_deref(), Some("https://y.example"));
        // Chunked root is normalised to lowercase.
        let d = parse_discovery(&["v=spt1 root=402EB963 endpoint=https://y.example".to_string()]).unwrap();
        assert_eq!(d.root, "402eb963");
    }
}
