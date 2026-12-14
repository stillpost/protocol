//! Key transparency log (locator draft, "Key transparency").
//!
//! The exact VRF algorithm and tree encodings are deferred to -01 (the
//! locator document's own open items). This reference pins the
//! following, honestly:
//!
//! - the label is `SHA-512("pamp/kt-label/1" || account_id)[0:32]`, a
//!   plain derivation anyone can compute; the VRF's grind-resistance
//!   arrives with -01's algorithm choice, and the `vrf_output` and
//!   `vrf_proof` fields stay empty vectors until then;
//! - the tree is an append-only Merkle log in the style of RFC 6962:
//!   leaf hashes over the entries, the largest-power-of-two split for
//!   non-square sizes, audit paths for inclusion, and consistency
//!   proofs whose base case carries the leaf itself (as RFC 6962 does
//!   for m = 1). The reference's proof node ordering is pinned by its
//!   own generation and verified exhaustively in tests; -01 may align
//!   the ordering with RFC 6962 exactly;
//! - the head is `{1: "pamp/kt/head/1", 2: size, 3: root}`, signed by
//!   the home key, and travels in every locator response; witness
//!   signatures stay empty until a deployment has real witnesses
//!   (locator draft, "Witnesses").

use crate::cbor::{Value, decode, encode};
use crate::{Error, Result};
use sha2::{Digest, Sha512};

/// One leaf of the log: the `kt-log-entry` map of the locator CDDL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtEntry {
    pub label: [u8; 32],
    pub version: u64,
    pub commitment: [u8; 32],
    pub timestamp: u64,
}

impl KtEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.label.to_vec())),
            (Value::Uint(2), Value::Uint(self.version)),
            (Value::Uint(3), Value::Bytes(self.commitment.to_vec())),
            (Value::Uint(4), Value::Uint(self.timestamp)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(m) => m,
            _ => return Err(Error::new("kt: expected a map")),
        };
        let label = get_bytes(m, 1)?;
        let commitment = get_bytes(m, 3)?;
        Ok(KtEntry {
            label,
            version: get_uint(m, 2)?,
            commitment,
            timestamp: get_uint(m, 4)?,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }

    /// The leaf hash: `SHA-512("pamp/kt/leaf/1" || entry)[0:32]`.
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = Sha512::new();
        h.update(b"pamp/kt/leaf/1");
        h.update(self.encode().unwrap_or_default());
        let out = h.finalize();
        let mut leaf = [0u8; 32];
        leaf.copy_from_slice(&out[..32]);
        leaf
    }
}

/// The signed head: `{1: "pamp/kt/head/1", 2: size, 3: root}`. The
/// home signs the deterministic encoding of this map; clients pin the
/// key, compare heads out of band, and refuse a root that moves
/// backwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtHead {
    pub size: u64,
    pub root: [u8; 32],
}

impl KtHead {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text("pamp/kt/head/1".into())),
            (Value::Uint(2), Value::Uint(self.size)),
            (Value::Uint(3), Value::Bytes(self.root.to_vec())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = match v {
            Value::Map(m) => m,
            _ => return Err(Error::new("kt: expected a map")),
        };
        let root = get_bytes(m, 3)?;
        Ok(KtHead {
            size: get_uint(m, 2)?,
            root,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// The label for an account: pinned as a plain derivation until -01
/// selects the VRF algorithm (see the module docs).
pub fn kt_label(account_id: &[u8; 48]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(b"pamp/kt-label/1");
    h.update(account_id);
    let out = h.finalize();
    let mut label = [0u8; 32];
    label.copy_from_slice(&out[..32]);
    label
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(b"pamp/kt/node/1");
    h.update(left);
    h.update(right);
    let out = h.finalize();
    let mut node = [0u8; 32];
    node.copy_from_slice(&out[..32]);
    node
}

/// The largest power of two strictly less than `n` (the RFC 6962
/// split). Zero for `n <= 1`.
fn split(n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    let mut k = 1u64;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// An append-only Merkle log over leaf hashes, RFC 6962 style.
#[derive(Default)]
pub struct KtLog {
    leaves: Vec<[u8; 32]>,
}

impl KtLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Appends a leaf hash and returns the new head.
    pub fn append(&mut self, leaf: [u8; 32]) -> KtHead {
        self.leaves.push(leaf);
        self.head()
    }

    pub fn head(&self) -> KtHead {
        KtHead {
            size: self.len(),
            root: self.root_range(0, self.len()),
        }
    }

    /// The root of `leaves[lo..hi]`.
    fn root_range(&self, lo: u64, hi: u64) -> [u8; 32] {
        self.root_of(&self.leaves[lo as usize..hi as usize])
    }

    fn root_of(&self, leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.is_empty() {
            return [0u8; 32];
        }
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = split(leaves.len() as u64) as usize;
        let left = self.root_of(&leaves[..k]);
        let right = self.root_of(&leaves[k..]);
        node_hash(&left, &right)
    }

    /// The inclusion (audit) path for the leaf at `index`, against the
    /// tree of `size` leaves: the sibling subtree roots from the leaf
    /// to the root, in order.
    pub fn inclusion_path(&self, index: u64, size: u64) -> Result<Vec<[u8; 32]>> {
        if size == 0 || index >= size || size > self.len() {
            return Err(Error::new("kt: index out of range"));
        }
        let mut path = Vec::new();
        let mut lo = 0u64;
        let mut hi = size;
        let mut idx = index;
        while hi - lo > 1 {
            let k = split(hi - lo);
            if idx - lo < k {
                path.push(self.root_range(lo + k, hi));
                hi = lo + k;
            } else {
                path.push(self.root_range(lo, lo + k));
                lo += k;
            }
        }
        Ok(path)
    }

    /// The consistency proof that the first `m` leaves of the `n`-leaf
    /// tree are a prefix of it: the subtree roots needed to rebuild
    /// both the old (`m`) root and the new (`n`) root. The base case
    /// carries the leaf itself, as RFC 6962 does for `m = 1`.
    pub fn consistency_path(&self, m: u64, n: u64) -> Result<Vec<[u8; 32]>> {
        if m == 0 || n < m || n > self.len() {
            return Err(Error::new("kt: bad consistency range"));
        }
        let mut proof = Vec::new();
        self.consistency_inner(m, n, 0, &mut proof);
        Ok(proof)
    }

    fn consistency_inner(&self, m: u64, n: u64, lo: u64, proof: &mut Vec<[u8; 32]>) {
        if m == n {
            proof.push(self.root_range(lo, lo + m));
            return;
        }
        let k = split(n);
        if m <= k {
            self.consistency_inner(m, k, lo, proof);
            proof.push(self.root_range(lo + k, lo + n));
        } else {
            proof.push(self.root_range(lo, lo + k));
            self.consistency_inner(m - k, n - k, lo + k, proof);
        }
    }
}

/// Checks an inclusion path: the leaf at `index` in a tree of `size`
/// leaves hashes up to `root`. The generator records one sibling per
/// split, top-down; the verifier replays the splits to learn each
/// level's side, then composes bottom-up, from the leaf to the root.
/// A path that is too short, too long, or belongs to another root
/// fails.
pub fn verify_inclusion(
    leaf: &[u8; 32],
    index: u64,
    size: u64,
    path: &[[u8; 32]],
    root: &[u8; 32],
) -> bool {
    if size == 0 || index >= size {
        return false;
    }
    // Pass 1: replay the generator's top-down narrowing, recording the
    // leaf's side at every split.
    let mut sides = Vec::new(); // true: the leaf is on the left
    let mut lo = 0u64;
    let mut hi = size;
    let mut idx = index;
    while hi - lo > 1 {
        let k = split(hi - lo);
        if k == 0 {
            return false;
        }
        if idx - lo < k {
            sides.push(true);
            hi = lo + k;
        } else {
            sides.push(false);
            lo += k;
        }
    }
    if sides.len() != path.len() {
        return false;
    }
    // Pass 2: compose bottom-up, from the leaf to the root.
    let mut hash = *leaf;
    for (side, sibling) in sides.iter().rev().zip(path.iter().rev()) {
        hash = if *side {
            node_hash(&hash, sibling)
        } else {
            node_hash(sibling, &hash)
        };
    }
    hash == *root
}

/// Rebuilds `(old root, new root)` from a consistency proof between
/// sizes `m` and `n`, consuming proof nodes in generation order.
fn rebuild_consistency(
    m: u64,
    n: u64,
    proof: &[[u8; 32]],
    used: &mut usize,
) -> Option<([u8; 32], [u8; 32])> {
    if m == n {
        let node = *proof.get(*used)?;
        *used += 1;
        return Some((node, node));
    }
    if m == 0 || m > n {
        return None;
    }
    let k = split(n);
    if k == 0 {
        return None;
    }
    if m <= k {
        let (old, new_left) = rebuild_consistency(m, k, proof, used)?;
        let right = *proof.get(*used)?;
        *used += 1;
        Some((old, node_hash(&new_left, &right)))
    } else {
        let left = *proof.get(*used)?;
        *used += 1;
        let (old_right, new_right) = rebuild_consistency(m - k, n - k, proof, used)?;
        Some((node_hash(&left, &old_right), node_hash(&left, &new_right)))
    }
}

/// Checks a consistency proof: the client's remembered root at size
/// `m`, together with the proof, must rebuild to the new `root` at
/// size `n`.
pub fn verify_consistency(
    old_root: &[u8; 32],
    m: u64,
    n: u64,
    proof: &[[u8; 32]],
    new_root: &[u8; 32],
) -> bool {
    if m == 0 || n < m {
        return false;
    }
    let mut used = 0usize;
    match rebuild_consistency(m, n, proof, &mut used) {
        Some((old, new)) => used == proof.len() && old == *old_root && new == *new_root,
        None => false,
    }
}

// ---------------------------------------------------------------------
// Wire forms of the locator operations.
//
// The -00 CDDL pins the request maps (locator.cddl) and the kt-proof
// map, but not the proof byte strings or the response maps. The
// reference pins them as follows; the forms are recorded for -01:
//
// - kt-proof field 2 (inclusion) is the 8-byte big-endian leaf index
//   followed by the audit path, 32 bytes per node, leaf-to-root order
//   as `KtLog::inclusion_path` generates it;
// - kt-proof field 3 (consistency) is the 8-byte big-endian old tree
//   size followed by the proof nodes, empty when no old size was given;
// - kt-proof field 4 (VRF output) carries the label itself, and field 6
//   (VRF proof) is empty, until -01 selects the VRF;
// - kt-proof field 5 carries one signature, the log operator's own over
//   the head: a witness set with f = 0. Real deployments add witnesses
//   (locator draft, "Witnesses");
// - the leaf timestamp is the record's field 7 (issued at, already
//   bucketed), so a client can rebuild the leaf from the record alone;
// - locator-get-request gains an optional field 3, the tree size of
//   the newest head the client has seen, so the log can return a
//   consistency proof ("when it has seen an older head").
// ---------------------------------------------------------------------

/// Encodes an inclusion proof: index, then the path nodes.
pub fn encode_inclusion(index: u64, path: &[[u8; 32]]) -> Vec<u8> {
    let mut out = index.to_be_bytes().to_vec();
    for node in path {
        out.extend_from_slice(node);
    }
    out
}

/// Decodes an inclusion proof into `(index, path)`.
pub fn decode_inclusion(bytes: &[u8]) -> Result<(u64, Vec<[u8; 32]>)> {
    let (head, nodes) = split_prefixed(bytes)?;
    Ok((head, nodes))
}

/// Encodes a consistency proof: the old size, then the proof nodes.
pub fn encode_consistency(old_size: u64, proof: &[[u8; 32]]) -> Vec<u8> {
    encode_inclusion(old_size, proof)
}

/// Decodes a consistency proof into `(old size, nodes)`. Empty input
/// means no proof was requested.
pub fn decode_consistency(bytes: &[u8]) -> Result<Option<(u64, Vec<[u8; 32]>)>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    split_prefixed(bytes).map(Some)
}

fn split_prefixed(bytes: &[u8]) -> Result<(u64, Vec<[u8; 32]>)> {
    if bytes.len() < 8 || (bytes.len() - 8) % 32 != 0 {
        return Err(Error::new("kt: malformed proof bytes"));
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&bytes[..8]);
    let nodes = bytes[8..]
        .chunks(32)
        .map(|c| {
            let mut node = [0u8; 32];
            node.copy_from_slice(c);
            node
        })
        .collect();
    Ok((u64::from_be_bytes(n), nodes))
}

/// The log leaf a locator record commits to. Anyone holding the record
/// rebuilds it: the label from field 1, the version from field 2, the
/// commitment over the record without its proof, and field 7 as the
/// timestamp.
pub fn locator_entry(record: &crate::LocatorRecord) -> Result<KtEntry> {
    Ok(KtEntry {
        label: kt_label(&record.account_id),
        version: record.version,
        commitment: crate::locator_commitment(record)?,
        timestamp: record.issued_at,
    })
}

/// A head with the log operator's signature over its encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHead {
    pub head: KtHead,
    pub sig: Vec<u8>,
}

impl SignedHead {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.head.to_value()),
            (Value::Uint(2), Value::Bytes(self.sig.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(SignedHead {
            head: KtHead::from_value(field(m, 1)?)?,
            sig: as_bytes(field(m, 2)?)?.to_vec(),
        })
    }

    /// Checks the signature against the log key the client pinned.
    pub fn verify(&self, log_key: &crate::crypto::RootPublicKey) -> Result<()> {
        crate::crypto::root_verify(log_key, &self.head.encode()?, &self.sig)
            .map_err(|_| Error::new("kt: the head signature does not verify"))
    }
}

/// `locator-get-request` (locator.cddl), plus the reference's field 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorGetRequest {
    pub label: [u8; 32],
    pub include_proof: bool,
    pub known_size: Option<u64>,
}

impl LocatorGetRequest {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (Value::Uint(1), Value::Bytes(self.label.to_vec())),
            (Value::Uint(2), Value::Bool(self.include_proof)),
        ];
        if let Some(n) = self.known_size {
            fields.push((Value::Uint(3), Value::Uint(n)));
        }
        Value::Map(fields)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        let include_proof = match opt_field(m, 2) {
            Some(Value::Bool(b)) => *b,
            None => true,
            _ => return Err(Error::new("kt: field 2 must be a bool")),
        };
        let known_size = match opt_field(m, 3) {
            Some(Value::Uint(n)) => Some(*n),
            None => None,
            _ => return Err(Error::new("kt: field 3 must be a uint")),
        };
        Ok(LocatorGetRequest {
            label: get_bytes(m, 1)?,
            include_proof,
            known_size,
        })
    }
}

/// The locator-get response: `{1: record, 2: signed head, ? 3: staged
/// record}`. Field 1 is the record in effect, its field 9 filled in by
/// the log; field 3 is a merged update whose effective time has not
/// arrived, so clients can show "locator change pending" (locator
/// draft, "Staged updates and the veto window").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorGetResponse {
    pub record: crate::LocatorRecord,
    pub head: SignedHead,
    pub staged: Option<crate::LocatorRecord>,
}

impl LocatorGetResponse {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (Value::Uint(1), self.record.to_value()),
            (Value::Uint(2), self.head.to_value()),
        ];
        if let Some(r) = &self.staged {
            fields.push((Value::Uint(3), r.to_value()));
        }
        Value::Map(fields)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(LocatorGetResponse {
            record: crate::LocatorRecord::from_value(field(m, 1)?)?,
            head: SignedHead::from_value(field(m, 2)?)?,
            staged: match opt_field(m, 3) {
                Some(r) => Some(crate::LocatorRecord::from_value(r)?),
                None => None,
            },
        })
    }
}

/// The locator-resolve response: `{1: label, 2: signed head}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorResolveResponse {
    pub label: [u8; 32],
    pub head: SignedHead,
}

impl LocatorResolveResponse {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.label.to_vec())),
            (Value::Uint(2), self.head.to_value()),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(LocatorResolveResponse {
            label: get_bytes(m, 1)?,
            head: SignedHead::from_value(field(m, 2)?)?,
        })
    }
}

/// The locator-publish response: `{1: expected tree size, 2: merge
/// time}`, the size at which the record will appear and the Unix time
/// its merge delay ends (relay draft, "locator-publish").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorPublishResponse {
    pub expected_size: u64,
    pub merge_at: u64,
}

impl LocatorPublishResponse {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.expected_size)),
            (Value::Uint(2), Value::Uint(self.merge_at)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let m = as_map(v)?;
        Ok(LocatorPublishResponse {
            expected_size: get_uint(m, 1)?,
            merge_at: get_uint(m, 2)?,
        })
    }
}

/// Verifies a record's KT proof against a signed head the client has
/// already checked: the leaf rebuilt from the record is at the claimed
/// index under the head's root, the proof's tree size is the head's,
/// and the VRF output field carries the account's label. When the
/// client remembers an older head `(size, root)`, the consistency
/// proof must show the new head extends it. A record without a valid
/// proof is rejected even if its signature is valid (locator draft,
/// "Key transparency proof").
pub fn verify_locator_proof(
    record: &crate::LocatorRecord,
    head: &KtHead,
    remembered: Option<(u64, [u8; 32])>,
) -> Result<()> {
    let proof = &record.kt_proof;
    if proof.tree_size != head.size {
        return Err(Error::new("kt: the proof names another tree size"));
    }
    let entry = locator_entry(record)?;
    if proof.vrf_output != entry.label {
        return Err(Error::new("kt: the label does not belong to this account"));
    }
    let (index, path) = decode_inclusion(&proof.inclusion)?;
    if !verify_inclusion(&entry.leaf_hash(), index, head.size, &path, &head.root) {
        return Err(Error::new("kt: the record is not in the log"));
    }
    if let Some((old_size, old_root)) = remembered {
        if old_size > head.size {
            return Err(Error::new("kt: the log moved backwards"));
        }
        if old_size == head.size {
            if old_root != head.root {
                return Err(Error::new("kt: two heads of one size disagree"));
            }
        } else {
            let (m, nodes) = decode_consistency(&proof.consistency)?
                .ok_or_else(|| Error::new("kt: a consistency proof is missing"))?;
            if m != old_size || !verify_consistency(&old_root, m, head.size, &nodes, &head.root) {
                return Err(Error::new(
                    "kt: the log is not consistent with the remembered head",
                ));
            }
        }
    }
    Ok(())
}

fn as_map(v: &Value) -> Result<&[(Value, Value)]> {
    match v {
        Value::Map(m) => Ok(m),
        _ => Err(Error::new("kt: expected a map")),
    }
}

fn field(m: &[(Value, Value)], k: u64) -> Result<&Value> {
    opt_field(m, k).ok_or_else(|| Error::new("kt: missing field"))
}

fn opt_field(m: &[(Value, Value)], k: u64) -> Option<&Value> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .map(|(_, v)| v)
}

fn as_bytes(v: &Value) -> Result<&[u8]> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Error::new("kt: expected bytes")),
    }
}

fn get_uint(m: &[(Value, Value)], k: u64) -> Result<u64> {
    m.iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .and_then(|(_, v)| match v {
            Value::Uint(n) => Some(*n),
            _ => None,
        })
        .ok_or_else(|| Error::new("kt: missing uint field"))
}

fn get_bytes(m: &[(Value, Value)], k: u64) -> Result<[u8; 32]> {
    let b = m
        .iter()
        .find(|(kk, _)| *kk == Value::Uint(k))
        .and_then(|(_, v)| match v {
            Value::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| Error::new("kt: missing bytes field"))?;
    b.try_into().map_err(|_| Error::new("kt: size"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(i: u8) -> [u8; 32] {
        let mut l = [0u8; 32];
        l[0] = i;
        l
    }

    #[test]
    fn inclusion_proofs_verify_and_tampering_fails() {
        for size in 1..17u64 {
            let mut log = KtLog::new();
            for i in 0..size {
                log.append(leaf(i as u8));
            }
            let head = log.head();
            for i in 0..size {
                let path = log.inclusion_path(i, size).unwrap();
                assert!(
                    verify_inclusion(&leaf(i as u8), i, size, &path, &head.root),
                    "size {size}, index {i}"
                );
                assert!(
                    !verify_inclusion(&leaf(0xff), i, size, &path, &head.root),
                    "wrong leaf verified: size {size}, index {i}"
                );
                assert!(!verify_inclusion(
                    &leaf(i as u8),
                    i,
                    size,
                    &path,
                    &[9u8; 32]
                ));
                if !path.is_empty() {
                    let mut short = path.clone();
                    short.pop();
                    assert!(!verify_inclusion(
                        &leaf(i as u8),
                        i,
                        size,
                        &short,
                        &head.root
                    ));
                    let mut long = path.clone();
                    long.push([1u8; 32]);
                    assert!(!verify_inclusion(
                        &leaf(i as u8),
                        i,
                        size,
                        &long,
                        &head.root
                    ));
                }
            }
        }
    }

    #[test]
    fn consistency_proofs_verify_and_tampering_fails() {
        for n in 1..17u64 {
            let mut log = KtLog::new();
            let mut heads = Vec::new();
            for i in 0..n {
                log.append(leaf(i as u8));
                heads.push(log.head());
            }
            for m in 1..=n {
                let old = heads[(m - 1) as usize].clone();
                let new = heads[(n - 1) as usize].clone();
                let proof = log.consistency_path(m, n).unwrap();
                assert!(
                    verify_consistency(&old.root, m, n, &proof, &new.root),
                    "m {m}, n {n}"
                );
                // Tampering: a wrong old root must not verify.
                assert!(!verify_consistency(&[7u8; 32], m, n, &proof, &new.root));
                // Tampering: a wrong new root must not verify.
                assert!(!verify_consistency(&old.root, m, n, &proof, &[7u8; 32]));
                // Tampering: a truncated proof must not verify.
                if !proof.is_empty() {
                    let mut short = proof.clone();
                    short.pop();
                    assert!(!verify_consistency(&old.root, m, n, &short, &new.root));
                }
            }
        }
    }

    #[test]
    fn heads_are_append_only() {
        let mut log = KtLog::new();
        let mut last_size = 0u64;
        for i in 0..12u8 {
            log.append(leaf(i));
            let head = log.head();
            assert_eq!(head.size, last_size + 1);
            last_size = head.size;
        }
    }

    #[test]
    fn entry_and_head_roundtrip() {
        let entry = KtEntry {
            label: [7u8; 32],
            version: 3,
            commitment: [9u8; 32],
            timestamp: 1700000000,
        };
        let b = entry.encode().unwrap();
        assert_eq!(entry, KtEntry::decode(&b).unwrap());
        let head = KtHead {
            size: 5,
            root: [1u8; 32],
        };
        let b = head.encode().unwrap();
        assert_eq!(head, KtHead::decode(&b).unwrap());
    }

    #[test]
    fn labels_bind_the_account() {
        let mut a = [2u8; 48];
        let l1 = kt_label(&a);
        assert_eq!(l1, kt_label(&a));
        a[0] ^= 1;
        assert_ne!(l1, kt_label(&a));
    }
}
