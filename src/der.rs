//! Minimal DER subset for the SPT/1 CMS profile, mirroring the Go
//! implementation in `server/internal/der`.

use crate::{Result, bail};

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 8);
    out.push(tag);
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 256 {
        out.push(0x81);
        out.push(n as u8);
    } else if n < 65536 {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    } else if n < (1 << 24) {
        out.push(0x83);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    } else {
        out.push(0x84);
        out.push((n >> 24) as u8);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    out.extend_from_slice(content);
    out
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let content = raw(parts);
    tlv(0x30, &content)
}

pub fn set(parts: &[&[u8]]) -> Vec<u8> {
    let content = raw(parts);
    tlv(0x31, &content)
}

pub fn octet_string(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

pub fn bit_string(b: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(b.len() + 1);
    content.push(0x00);
    content.extend_from_slice(b);
    tlv(0x03, &content)
}

pub fn int(v: u64) -> Vec<u8> {
    if v == 0 {
        return tlv(0x02, &[0x00]);
    }
    let mut buf: Vec<u8> = Vec::with_capacity(8);
    for i in (0..8).rev() {
        let b = (v >> (8 * i)) as u8;
        if b != 0 || !buf.is_empty() {
            buf.push(b);
        }
    }
    if buf[0] & 0x80 != 0 {
        buf.insert(0, 0x00);
    }
    tlv(0x02, &buf)
}

pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|p| p.parse::<u64>().expect("der: bad OID component"))
        .collect();
    assert!(arcs.len() >= 2, "der: OID needs at least two arcs");
    let mut content = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    content.extend_from_slice(&encode_arc(first));
    for a in &arcs[2..] {
        content.extend_from_slice(&encode_arc(*a));
    }
    tlv(0x06, &content)
}

fn encode_arc(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0x00];
    }
    let mut rev = Vec::new();
    let mut v = v;
    while v > 0 {
        rev.push((v & 0x7f) as u8);
        v >>= 7;
    }
    let mut out = vec![0u8; rev.len()];
    for i in 0..rev.len() {
        let mut b = rev[rev.len() - 1 - i];
        if i != rev.len() - 1 {
            b |= 0x80;
        }
        out[i] = b;
    }
    out
}

pub fn ctx(tag: u8, constructed: bool, content: &[u8]) -> Vec<u8> {
    let t = if constructed { 0xA0 | tag } else { 0x80 | tag };
    tlv(t, content)
}

pub fn raw(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Node {
    pub class: u8,
    pub tag: u8,
    pub constructed: bool,
    pub content: Vec<u8>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerError {
    Trailing,
}

pub fn parse(data: &[u8]) -> Result<(Node, &[u8])> {
    if data.len() < 2 {
        bail!("der: truncated header");
    }
    let ib = data[0];
    let mut l = data[1] as usize;
    let mut body_start = 2usize;
    if l == 0x80 {
        bail!("der: indefinite length not permitted");
    }
    if ib & 0x1f == 0x1f {
        // Tag 31 signals the high-tag-number form, which DER forbids.
        bail!("der: high-tag-number form not permitted");
    }
    if l & 0x80 != 0 {
        let n = l & 0x7f;
        if n > 4 || data.len() < 2 + n {
            bail!("der: bad long-form length");
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | data[2 + i] as usize;
        }
        // A long form must use the minimal number of octets: 0..256 takes
        // one, 256..65536 two, and so on. This rejects both padded encodings
        // such as 82 00 80 and values under 128 that have no long form.
        let min_octets = if v < 256 {
            1
        } else if v < 65536 {
            2
        } else if v < (1 << 24) {
            3
        } else {
            4
        };
        if n != min_octets {
            bail!("der: non-minimal length");
        }
        l = v;
        body_start = 2 + n;
    }
    if data.len() < body_start + l {
        bail!("der: truncated content");
    }
    let node = Node {
        class: ib >> 6,
        tag: ib & 0x1f,
        constructed: ib & 0x20 != 0,
        content: data[body_start..body_start + l].to_vec(),
        raw: data[..body_start + l].to_vec(),
    };
    Ok((node, &data[body_start + l..]))
}

pub fn parse_all(content: &[u8]) -> Result<Vec<Node>> {
    let mut nodes = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (n, r) = parse(rest)?;
        nodes.push(n);
        rest = r;
    }
    Ok(nodes)
}

impl Node {
    pub fn children(&self) -> Result<Vec<Node>> {
        if !self.constructed {
            bail!("der: node (tag {}) is not constructed", self.tag);
        }
        parse_all(&self.content)
    }

    pub fn expect_seq(&self) -> Result<Vec<Node>> {
        if self.class != 0 || self.tag != 0x10 || !self.constructed {
            bail!("der: expected SEQUENCE");
        }
        self.children()
    }

    pub fn is_oid(&self, dotted: &str) -> bool {
        if self.class != 0 || self.tag != 0x06 {
            return false;
        }
        let want = oid(dotted);
        self.content == want[2..]
    }

    pub fn is_alg_id(&self, dotted: &str) -> bool {
        if self.class != 0 || self.tag != 0x10 || !self.constructed {
            return false;
        }
        match self.children() {
            Ok(kids) if kids.len() == 1 => kids[0].is_oid(dotted),
            _ => false,
        }
    }

    pub fn uint(&self) -> Result<u64> {
        if self.class != 0 || self.tag != 0x02 {
            bail!("der: expected INTEGER");
        }
        if self.content.is_empty() || self.content.len() > 8 {
            bail!("der: INTEGER length out of profile");
        }
        if self.content.len() > 1 && self.content[0] == 0x00 {
            bail!("der: non-minimal INTEGER");
        }
        let mut v = 0u64;
        for b in &self.content {
            v = (v << 8) | *b as u64;
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_encoding() {
        // 2.16.840.1.101.3.4.3.19 = 60 86 48 01 65 03 04 03 13
        assert_eq!(
            oid("2.16.840.1.101.3.4.3.19"),
            vec![
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13
            ]
        );
    }

    #[test]
    fn int_minimality() {
        assert_eq!(int(0), vec![0x02, 0x01, 0x00]);
        assert_eq!(int(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(int(127), vec![0x02, 0x01, 0x7f]);
    }

    #[test]
    fn parse_round_trip() {
        let blob = seq(&[&oid("2.16.840.1.101.3.4.3.19"), &int(32)]);
        let (n, rest) = parse(&blob).unwrap();
        assert!(rest.is_empty());
        let kids = n.expect_seq().unwrap();
        assert!(kids[0].is_oid("2.16.840.1.101.3.4.3.19"));
        assert!(!kids[0].is_alg_id("2.16.840.1.101.3.4.3.19")); // raw OID node, not AlgID
        assert_eq!(kids[1].uint().unwrap(), 32);
    }
}

#[cfg(test)]
mod minimal_length_tests {
    use super::*;

    #[test]
    fn non_minimal_long_forms_are_rejected() {
        // 82 00 80 encodes 128 in a two-octet length; the minimal form is 81 80.
        assert!(parse(&[0x02, 0x82, 0x00, 0x80, 0x01, 0x2A]).is_err());
        // Any value under 128 in a long form has no minimal justification.
        assert!(parse(&[0x02, 0x81, 0x05, 0x2A]).is_err());
        // The genuinely minimal forms still decode.
        let one = {
            let mut v = vec![0x02, 0x81, 0x80];
            v.extend(std::iter::repeat_n(0u8, 128));
            v
        };
        assert!(parse(&one).is_ok());
        let two = {
            let mut v = vec![0x02, 0x82, 0x01, 0x00];
            v.extend(std::iter::repeat_n(0u8, 256));
            v
        };
        assert!(parse(&two).is_ok());
        // Tag 31 (high-tag-number form) is never legal in DER.
        assert!(parse(&[0x1F, 0x02, 0x01, 0x2A]).is_err());
    }
}
