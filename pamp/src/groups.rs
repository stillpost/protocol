//! The epoch tree (groups draft; cddl/groups.cddl): node key pairs
//! derived from path secrets, the tree hash and root binding, commits
//! with path wraps to copath resolutions, the epoch key schedule, the two
//! authentication profiles, and the epoch rules.
//!
//! The draft fixes the derivations. It leaves these encodings open; this
//! crate pins them, and they are recorded for -01:
//!
//! - **Node numbering** is the left-balanced array layout of RFC 9420:
//!   leaf `i` is node `2i`, the tree has `2w - 1` nodes for a width `w`
//!   padded to a power of two, and the root is node `w - 1`.
//! - **`node-index(v)`** and **`epoch`**, wherever they enter a hash or
//!   an HKDF input, are 8-byte big-endian integers.
//! - **`node-public[v]`** is the hybrid KEM public key as the core draft
//!   lays out an intro key: X448 (56) || ML-KEM-1024 (1568). A blank
//!   node contributes an empty string, and a leaf's absent children
//!   contribute empty strings, to the tree hash.
//! - **The commit's `epoch`** (field 1) is the epoch the commit creates,
//!   and the path secrets of the commit derive under it.
//! - **A `tree-wrap`'s AEAD** is AES-256-GCM keyed by the first 32 bytes
//!   of the per-wrap hybrid KEM secret, with a zero nonce (each KEM secret
//!   is fresh, so a key is never reused) and the wrapped node's index as
//!   associated data; the plaintext is the 64-byte path secret.
//! - **Commit authentication** covers the deterministic CBOR of the
//!   commit without field 6. The signed profile signs it with the
//!   committer's device key; the MAC-only profile uses HMAC-SHA-512 under
//!   the CURRENT epoch's `K_room_mac` (receivers do not yet know the new
//!   one), cut to 16 bytes (the size of a `ratchet-mac`).
//! - **The updated path's public keys** are not carried in `tree-commit`
//!   (the draft names no field for them; the rooms draft stores tree
//!   nodes at the delivery service). Processing a commit therefore takes
//!   them as an input ([`PathPublics`]); defining their wire form is an
//!   item for -01.
//!
//! The draft does not specify how a new member receives the tree and the
//! current epoch secret (its own words: "not specified in this
//! revision"), so nothing here implements a welcome.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

use crate::cbor::{MapReader, Value, encode};
use crate::crypto::{DEVICE_KEM_PK_SIZE, KemPublicKey, KemSecretKey};
use crate::session::HybridKemCt;
use crate::{Error, Result};

/// A node's public key bytes (X448 || ML-KEM-1024).
pub type NodePublic = Vec<u8>;
/// A path secret.
pub type PathSecret = [u8; 64];

// --- the array layout (RFC 9420, Appendix C) ---

fn level(x: u64) -> u32 {
    (!x).trailing_zeros()
}

fn left(x: u64) -> u64 {
    x ^ (1 << (level(x) - 1))
}

fn right(x: u64) -> u64 {
    x ^ (3 << (level(x) - 1))
}

fn parent(x: u64) -> u64 {
    let k = level(x);
    if (x >> (k + 1)) & 1 == 0 {
        x + (1 << k)
    } else {
        x - (1 << k)
    }
}

fn sibling(x: u64) -> u64 {
    let p = parent(x);
    if x < p { right(p) } else { left(p) }
}

/// The smallest power of two at least `n` (and at least 1).
pub fn padded_width(n: u64) -> u64 {
    n.max(1).next_power_of_two()
}

fn be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

// --- derivations (groups draft, "Node key pairs", "Tree hash") ---

/// `path-secret[v] = HKDF-Expand(HKDF-Extract(room-id || epoch,
/// path-secret[child(v)]), "pamp/tree/1" || node-index(v), 64)`.
pub fn parent_path_secret(
    room_id: &[u8; 32],
    epoch: u64,
    child_secret: &PathSecret,
    node: u64,
) -> PathSecret {
    let mut salt = room_id.to_vec();
    salt.extend_from_slice(&be(epoch));
    let prk = crate::hkdf_extract(&salt, child_secret);
    let mut info = b"pamp/tree/1".to_vec();
    info.extend_from_slice(&be(node));
    let mut out = [0u8; 64];
    crate::hkdf_expand(&prk, &info, &mut out);
    out
}

/// `DeriveKeypair(s)`: the ML-KEM-1024 key pair from the 64-byte seed
/// `HKDF-Expand(s, "pamp/tree/kem/1", 64)` and the X448 private key
/// `HKDF-Expand(s, "pamp/tree/x448/1", 56)`.
pub fn derive_keypair(secret: &PathSecret) -> Result<(KemSecretKey, KemPublicKey)> {
    let mut seed_ml = [0u8; 64];
    crate::hkdf_expand(secret, b"pamp/tree/kem/1", &mut seed_ml);
    let mut seed_x = [0u8; 56];
    crate::hkdf_expand(secret, b"pamp/tree/x448/1", &mut seed_x);
    let mut seed = seed_x.to_vec();
    seed.extend_from_slice(&seed_ml);
    let sk = KemSecretKey::from_seed(&seed)?;
    let pk = sk.public();
    Ok((sk, pk))
}

/// `root-binding = SHA-512("pamp/tree/root/1" || room-id || epoch ||
/// roster-version || node-hash[root])`.
pub fn root_binding(
    room_id: &[u8; 32],
    epoch: u64,
    roster_version: u64,
    root_hash: &[u8; 64],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"pamp/tree/root/1");
    h.update(room_id);
    h.update(be(epoch));
    h.update(be(roster_version));
    h.update(root_hash);
    h.finalize().into()
}

// --- the epoch key schedule (groups draft, "The epoch key schedule") ---

/// The named children of an epoch secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochKeys {
    pub epoch_secret: [u8; 64],
    /// `K_aead`: seeds the room's application AEAD.
    pub aead: [u8; 32],
    /// `K_room_mac`: the group MAC key of the MAC-only profile.
    pub room_mac: [u8; 32],
    /// `K_member`: keys the encrypted member list the DS stores.
    pub member: [u8; 32],
    /// `K_exporter`: the only surface a room exports.
    pub exporter: [u8; 64],
}

impl EpochKeys {
    /// `epoch-secret = HKDF-Expand(HKDF-Extract(room-id || epoch,
    /// path-secret[root]), "pamp/epoch/1", 64)` and its children.
    pub fn derive(room_id: &[u8; 32], epoch: u64, root_secret: &PathSecret) -> Self {
        let mut salt = room_id.to_vec();
        salt.extend_from_slice(&be(epoch));
        let prk = crate::hkdf_extract(&salt, root_secret);
        let mut epoch_secret = [0u8; 64];
        crate::hkdf_expand(&prk, b"pamp/epoch/1", &mut epoch_secret);
        let mut aead = [0u8; 32];
        crate::hkdf_expand(&epoch_secret, b"pamp/epoch/aead/1", &mut aead);
        let mut room_mac = [0u8; 32];
        crate::hkdf_expand(&epoch_secret, b"pamp/epoch/mac/1", &mut room_mac);
        let mut member = [0u8; 32];
        crate::hkdf_expand(&epoch_secret, b"pamp/epoch/member/1", &mut member);
        let mut exporter = [0u8; 64];
        crate::hkdf_expand(&epoch_secret, b"pamp/epoch/exporter/1", &mut exporter);
        EpochKeys {
            epoch_secret,
            aead,
            room_mac,
            member,
            exporter,
        }
    }

    /// `K_export = HKDF-Expand(K_exporter, label || context, L)`. The
    /// generic label is [`ROOM_EXPORT_LABEL`]; call keys use
    /// `pamp/call/1` with the room id as context and L = 64 (calls
    /// module).
    pub fn export(&self, label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let mut info = label.to_vec();
        info.extend_from_slice(context);
        let mut out = vec![0u8; len];
        crate::hkdf_expand(&self.exporter, &info, &mut out);
        out
    }
}

/// The label of a generic room export.
pub const ROOM_EXPORT_LABEL: &[u8] = b"pamp/room/1";

// --- wire types (cddl/groups.cddl) ---

/// groups.cddl `tree-wrap`: a path secret wrapped to one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeWrap {
    /// 1: the copath node (or resolution node) the secret is wrapped to.
    pub node: u64,
    /// 2: the hybrid KEM ciphertext to that node's public key.
    pub kem_ct: HybridKemCt,
    /// 3: the AEAD of the path secret under the KEM secret.
    pub sealed: Vec<u8>,
}

impl TreeWrap {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.node)),
            (Value::Uint(2), self.kem_ct.to_value()),
            (Value::Uint(3), Value::Bytes(self.sealed.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "tree-wrap")?;
        let out = TreeWrap {
            node: r.uint(1)?,
            kem_ct: HybridKemCt::from_value(r.req(2)?)?,
            sealed: r.bytes(3)?.to_vec(),
        };
        r.finish()?;
        Ok(out)
    }
}

/// groups.cddl `tree-commit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeCommit {
    /// 1: the epoch this commit creates.
    pub epoch: u64,
    /// 2: the committer's leaf index.
    pub committer: u64,
    /// 3: the roster version the commit is made against.
    pub roster_version: u64,
    /// 4: the root binding after the update.
    pub root_binding: [u8; 64],
    /// 5: `[+ tree-wrap]`.
    pub wraps: Vec<TreeWrap>,
    /// 6: auth: a composite signature (signed profile) or an epoch MAC
    /// (MAC-only profile).
    pub auth: Vec<u8>,
    /// 7: the split-brain tie-break.
    pub sequence: u64,
    /// 8: DS takeover: the index of the new DS in the room's signed
    /// candidate list (rooms draft).
    pub ds_takeover: Option<u64>,
}

impl TreeCommit {
    fn fields(&self, with_auth: bool) -> Vec<(Value, Value)> {
        let mut m = vec![
            (Value::Uint(1), Value::Uint(self.epoch)),
            (Value::Uint(2), Value::Uint(self.committer)),
            (Value::Uint(3), Value::Uint(self.roster_version)),
            (Value::Uint(4), Value::Bytes(self.root_binding.to_vec())),
            (
                Value::Uint(5),
                Value::Array(self.wraps.iter().map(|w| w.to_value()).collect()),
            ),
        ];
        if with_auth {
            m.push((Value::Uint(6), Value::Bytes(self.auth.clone())));
        }
        m.push((Value::Uint(7), Value::Uint(self.sequence)));
        if let Some(d) = self.ds_takeover {
            m.push((Value::Uint(8), Value::Uint(d)));
        }
        m
    }

    /// The bytes the auth field covers: the commit without field 6.
    pub fn auth_input(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.fields(false)))
    }

    pub fn to_value(&self) -> Value {
        Value::Map(self.fields(true))
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "tree-commit")?;
        let out = TreeCommit {
            epoch: r.uint(1)?,
            committer: r.uint(2)?,
            roster_version: r.uint(3)?,
            root_binding: r.fixed(4)?,
            wraps: r
                .array(5)?
                .iter()
                .map(TreeWrap::from_value)
                .collect::<Result<Vec<_>>>()?,
            auth: r.bytes(6)?.to_vec(),
            sequence: r.uint(7)?,
            ds_takeover: r.opt_uint(8)?,
        };
        r.finish()?;
        if out.wraps.is_empty() {
            return Err(Error::new("tree-commit: at least one wrap"));
        }
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&crate::cbor::decode(data)?)
    }

    /// Signs the commit with the committer's device key (signed profile).
    pub fn sign(&mut self, key: &crate::crypto::DeviceSigSecretKey) -> Result<()> {
        self.auth = crate::crypto::device_sign(key, &self.auth_input()?);
        Ok(())
    }

    pub fn verify_signature(&self, key: &crate::crypto::DeviceSigPublicKey) -> Result<()> {
        crate::crypto::device_verify(key, &self.auth_input()?, &self.auth)
            .map_err(|_| Error::new("tree-commit: the signature does not verify"))
    }

    fn mac(&self, room_mac: &[u8; 32]) -> Result<[u8; 16]> {
        let mut m = Hmac::<Sha512>::new_from_slice(room_mac).expect("any key");
        m.update(&self.auth_input()?);
        let full = m.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        Ok(out)
    }

    /// Authenticates the commit under the current epoch's `K_room_mac`
    /// (MAC-only profile).
    pub fn mac_with(&mut self, room_mac: &[u8; 32]) -> Result<()> {
        self.auth = self.mac(room_mac)?.to_vec();
        Ok(())
    }

    pub fn verify_mac(&self, room_mac: &[u8; 32]) -> Result<()> {
        let expected = self.mac(room_mac)?;
        // Constant-time over the full 16 bytes, then a single branch.
        let mut diff = (self.auth.len() != 16) as u16;
        for (i, x) in expected.iter().enumerate() {
            diff |= match self.auth.get(i) {
                Some(y) => (x ^ y) as u16,
                None => 1,
            };
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(Error::new("tree-commit: the epoch MAC does not verify"))
        }
    }
}

// --- the tree ---

/// The public state of an epoch tree: one optional public key per node
/// (None = blank).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochTree {
    pub room_id: [u8; 32],
    /// Leaves, padded to a power of two.
    pub width: u64,
    pub nodes: Vec<Option<NodePublic>>,
}

/// The new public keys of a committer's direct path, node index to key.
pub type PathPublics = BTreeMap<u64, NodePublic>;

impl EpochTree {
    /// A blank tree for `members` leaves, padded to a power of two.
    pub fn new(room_id: [u8; 32], members: u64) -> Self {
        let width = padded_width(members);
        EpochTree {
            room_id,
            width,
            nodes: vec![None; (2 * width - 1) as usize],
        }
    }

    pub fn root(&self) -> u64 {
        self.width - 1
    }

    /// The direct path of a leaf, excluding the leaf, up to the root.
    pub fn direct_path(&self, leaf: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut x = 2 * leaf;
        while x != self.root() {
            x = parent(x);
            out.push(x);
        }
        out
    }

    /// Sets a leaf's public key (a member publishes its own leaf key).
    pub fn set_leaf(&mut self, leaf: u64, public: NodePublic) -> Result<()> {
        if leaf >= self.width {
            return Err(Error::new("epoch tree: no such leaf"));
        }
        if public.len() != DEVICE_KEM_PK_SIZE {
            return Err(Error::new("epoch tree: a node key is 1624 bytes"));
        }
        self.nodes[(2 * leaf) as usize] = Some(public);
        Ok(())
    }

    /// Blanks a leaf and its direct path (a removal).
    pub fn blank_leaf(&mut self, leaf: u64) {
        self.nodes[(2 * leaf) as usize] = None;
        for n in self.direct_path(leaf) {
            self.nodes[n as usize] = None;
        }
    }

    /// The resolution of a node: itself if non-blank, otherwise the
    /// resolutions of its children (its nearest non-blank descendants).
    pub fn resolution(&self, x: u64) -> Vec<u64> {
        if self.nodes[x as usize].is_some() {
            return vec![x];
        }
        if level(x) == 0 {
            return Vec::new();
        }
        let mut out = self.resolution(left(x));
        out.extend(self.resolution(right(x)));
        out
    }

    /// `node-hash[v] = SHA-512("pamp/treehash/1" || node-index(v) ||
    /// node-public[v] || node-hash[l] || node-hash[r])`.
    pub fn node_hash(&self, x: u64) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(b"pamp/treehash/1");
        h.update(be(x));
        h.update(self.nodes[x as usize].as_deref().unwrap_or(&[]));
        if level(x) > 0 {
            h.update(self.node_hash(left(x)));
            h.update(self.node_hash(right(x)));
        }
        h.finalize().into()
    }

    pub fn root_hash(&self) -> [u8; 64] {
        self.node_hash(self.root())
    }

    pub fn root_binding(&self, epoch: u64, roster_version: u64) -> [u8; 64] {
        root_binding(&self.room_id, epoch, roster_version, &self.root_hash())
    }
}

/// One member's private view: its leaf and the path secrets it holds on
/// its own direct path for the current epoch.
#[derive(Clone, Debug)]
pub struct MemberState {
    pub leaf: u64,
    pub epoch: u64,
    /// Node index to path secret, for the leaf and its direct path.
    pub secrets: BTreeMap<u64, PathSecret>,
}

impl MemberState {
    pub fn new(leaf: u64, epoch: u64, leaf_secret: PathSecret) -> Self {
        let mut secrets = BTreeMap::new();
        secrets.insert(2 * leaf, leaf_secret);
        MemberState {
            leaf,
            epoch,
            secrets,
        }
    }

    /// The leaf's public key, to publish.
    pub fn leaf_public(&self) -> Result<NodePublic> {
        let s = self.secrets[&(2 * self.leaf)];
        Ok(derive_keypair(&s)?.1.to_bytes())
    }

    /// The epoch keys, once the root secret is known.
    pub fn epoch_keys(&self, tree: &EpochTree) -> Result<EpochKeys> {
        let root = self
            .secrets
            .get(&tree.root())
            .ok_or_else(|| Error::new("epoch tree: the root secret is not known"))?;
        Ok(EpochKeys::derive(&tree.room_id, self.epoch, root))
    }
}

fn seal_secret(ss: &[u8; 64], node: u64, secret: &PathSecret) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(&ss[..32]).map_err(|e| Error::new(e.to_string()))?;
    cipher
        .encrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: secret,
                aad: &be(node),
            },
        )
        .map_err(|_| Error::new("tree-wrap: encryption failed"))
}

fn open_secret(ss: &[u8; 64], node: u64, sealed: &[u8]) -> Result<PathSecret> {
    let cipher = Aes256Gcm::new_from_slice(&ss[..32]).map_err(|e| Error::new(e.to_string()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&[0u8; 12]),
            Payload {
                msg: sealed,
                aad: &be(node),
            },
        )
        .map_err(|_| Error::new("tree-wrap: the wrap does not open"))?;
    plain
        .try_into()
        .map_err(|_| Error::new("tree-wrap: a path secret is 64 bytes"))
}

fn ct_from_bytes(ct: &[u8]) -> HybridKemCt {
    HybridKemCt {
        ct_x: ct[..56].try_into().expect("56 bytes"),
        ct_ml: ct[56..].to_vec(),
    }
}

/// A commit and the updated path's public keys.
pub struct CommitOutput {
    pub commit: TreeCommit,
    pub path_publics: PathPublics,
}

/// Builds a commit (groups draft, "The update"): a fresh leaf secret for
/// the committer, new secrets and key pairs up its direct path under the
/// new epoch, and for each path node the new secret wrapped to every
/// node in the resolution of the copath node below it. Updates `tree`
/// and `me` to the new epoch. Auth (field 6) is left empty for the
/// caller to sign or MAC.
pub fn commit(
    tree: &mut EpochTree,
    me: &mut MemberState,
    new_leaf_secret: PathSecret,
    roster_version: u64,
    sequence: u64,
) -> Result<CommitOutput> {
    let epoch = me.epoch + 1;
    let leaf_node = 2 * me.leaf;
    let mut secrets = BTreeMap::new();
    secrets.insert(leaf_node, new_leaf_secret);
    let mut publics = PathPublics::new();
    publics.insert(leaf_node, derive_keypair(&new_leaf_secret)?.1.to_bytes());
    let mut child = leaf_node;
    let mut wraps = Vec::new();
    for node in tree.direct_path(me.leaf) {
        let secret = parent_path_secret(&tree.room_id, epoch, &secrets[&child], node);
        secrets.insert(node, secret);
        publics.insert(node, derive_keypair(&secret)?.1.to_bytes());
        // Wrap this node's secret to the resolution of the copath node
        // below it, using the keys of the tree BEFORE this commit.
        for target in tree.resolution(sibling(child)) {
            let pk = KemPublicKey::from_bytes(
                tree.nodes[target as usize]
                    .as_ref()
                    .ok_or_else(|| Error::new("epoch tree: blank resolution node"))?,
            )?;
            let (ss, ct) = crate::crypto::kem_encapsulate(&pk)?;
            wraps.push(TreeWrap {
                node: target,
                kem_ct: ct_from_bytes(&ct),
                sealed: seal_secret(&ss, target, &secret)?,
            });
        }
        child = node;
    }
    if wraps.is_empty() {
        return Err(Error::new(
            "epoch tree: a commit wraps to at least one node",
        ));
    }
    for (node, public) in &publics {
        tree.nodes[*node as usize] = Some(public.clone());
    }
    me.epoch = epoch;
    me.secrets = secrets;
    Ok(CommitOutput {
        commit: TreeCommit {
            epoch,
            committer: me.leaf,
            roster_version,
            root_binding: tree.root_binding(epoch, roster_version),
            wraps,
            auth: Vec::new(),
            sequence,
            ds_takeover: None,
        },
        path_publics: publics,
    })
}

/// Processes a commit (groups draft, "The update"): checks the epoch
/// rule, finds the one wrap addressed to a node this member holds a
/// secret for, opens it, climbs to the root, installs the committer's
/// new path, and checks the root binding before accepting. Auth (field
/// 6) is the caller's to check first, under the room's profile.
pub fn process_commit(
    tree: &mut EpochTree,
    me: &mut MemberState,
    commit: &TreeCommit,
    path_publics: &PathPublics,
) -> Result<()> {
    if commit.epoch <= me.epoch {
        return Err(Error::new(
            "epoch tree: a commit below or at the current epoch",
        ));
    }
    if commit.committer == me.leaf {
        return Err(Error::new(
            "epoch tree: a member does not process its own commit",
        ));
    }
    // The lowest node shared by the committer's path and mine.
    let theirs = tree.direct_path(commit.committer);
    let mine = tree.direct_path(me.leaf);
    let common = *theirs
        .iter()
        .find(|n| mine.contains(n))
        .ok_or_else(|| Error::new("epoch tree: no common ancestor"))?;
    // The wrap addressed to a node whose secret I hold (my leaf or a
    // node of my direct path below the common ancestor).
    let (wrap, secret_holder) = commit
        .wraps
        .iter()
        .find_map(|w| me.secrets.get(&w.node).map(|s| (w, *s)))
        .ok_or_else(|| Error::new("epoch tree: no wrap is addressed to this member"))?;
    let (sk, _) = derive_keypair(&secret_holder)?;
    let mut ct = wrap.kem_ct.ct_x.to_vec();
    ct.extend_from_slice(&wrap.kem_ct.ct_ml);
    let ss = crate::crypto::kem_decapsulate(&sk, &ct)?;
    let common_secret = open_secret(&ss, wrap.node, &wrap.sealed)?;
    // Climb from the common ancestor to the root under the new epoch.
    let mut secrets: BTreeMap<u64, PathSecret> = me
        .secrets
        .iter()
        .filter(|(n, _)| {
            **n == 2 * me.leaf
                || !mine.contains(n)
                || mine.iter().position(|m| m == *n) < mine.iter().position(|m| *m == common)
        })
        .map(|(n, s)| (*n, *s))
        .collect();
    secrets.insert(common, common_secret);
    let mut child = common;
    let mut node = common;
    while node != tree.root() {
        node = parent(child);
        let s = parent_path_secret(&tree.room_id, commit.epoch, &secrets[&child], node);
        secrets.insert(node, s);
        child = node;
    }
    // Every secret I derived must match the public key the committer
    // published for that node.
    for (n, s) in secrets.range(common..) {
        if theirs.contains(n) {
            let expected = path_publics
                .get(n)
                .ok_or_else(|| Error::new("epoch tree: a path public key is missing"))?;
            if derive_keypair(s)?.1.to_bytes() != *expected {
                return Err(Error::new(
                    "epoch tree: a path key does not match its secret",
                ));
            }
        }
    }
    let mut next = tree.clone();
    let leaf_node = 2 * commit.committer;
    for n in std::iter::once(leaf_node).chain(theirs.iter().copied()) {
        let public = path_publics
            .get(&n)
            .ok_or_else(|| Error::new("epoch tree: a path public key is missing"))?;
        next.nodes[n as usize] = Some(public.clone());
    }
    if next.root_binding(commit.epoch, commit.roster_version) != commit.root_binding {
        return Err(Error::new(
            "epoch tree: the root binding does not bind (forged tree)",
        ));
    }
    *tree = next;
    me.epoch = commit.epoch;
    me.secrets = secrets;
    Ok(())
}

/// Two commits for the same epoch with different root bindings are
/// equivocation evidence (groups draft, "Epoch rules").
pub fn is_equivocation(a: &TreeCommit, b: &TreeCommit) -> bool {
    a.epoch == b.epoch && a.root_binding != b.root_binding
}

/// The split-brain order: lowest sequence first, then candidate order
/// (the takeover index; a commit without one ranks as the incumbent,
/// index 0).
pub fn split_brain_order(a: &TreeCommit, b: &TreeCommit) -> std::cmp::Ordering {
    (a.sequence, a.ds_takeover.unwrap_or(0)).cmp(&(b.sequence, b.ds_takeover.unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(i: u8) -> PathSecret {
        [i; 64]
    }

    /// The member as it was at epoch 0, for re-running a processing.
    trait Epoch0Clone {
        fn epoch0_clone(&self) -> Self;
    }
    impl Epoch0Clone for MemberState {
        fn epoch0_clone(&self) -> Self {
            let mut m = self.clone();
            m.epoch = 0;
            m.secrets.retain(|n, _| *n == 2 * m.leaf);
            m
        }
    }

    /// A room of `n` members: each publishes its own leaf key.
    fn room(n: u64) -> (EpochTree, Vec<MemberState>) {
        let mut tree = EpochTree::new([7u8; 32], n);
        let mut members = Vec::new();
        for i in 0..n {
            let m = MemberState::new(i, 0, secret(i as u8 + 1));
            tree.set_leaf(i, m.leaf_public().unwrap()).unwrap();
            members.push(m);
        }
        (tree, members)
    }

    #[test]
    fn array_layout() {
        // Width 4: leaves 0, 2, 4, 6; parents 1, 5; root 3.
        assert_eq!(parent(0), 1);
        assert_eq!(parent(2), 1);
        assert_eq!(parent(1), 3);
        assert_eq!(parent(5), 3);
        assert_eq!(sibling(0), 2);
        assert_eq!(sibling(1), 5);
        let t = EpochTree::new([0; 32], 3);
        assert_eq!(t.width, 4);
        assert_eq!(t.root(), 3);
        assert_eq!(t.direct_path(2), vec![5, 3]);
    }

    #[test]
    fn every_member_reaches_the_same_epoch() {
        let (mut tree, mut members) = room(4);
        // Stage 1: member 0 commits. All parent nodes are blank, so the
        // copath resolutions are whole-leaf lists: one wrap per other
        // member.
        let mut me0 = members[0].clone();
        let out1 = commit(&mut tree, &mut me0, secret(0x50), 1, 1).unwrap();
        assert_eq!(
            out1.commit.wraps.iter().map(|w| w.node).collect::<Vec<_>>(),
            vec![2, 4, 6]
        );
        let keys1 = me0.epoch_keys(&tree).unwrap();
        // Every other member processes it and lands on the same keys.
        for i in 1..4 {
            let m = members[i].epoch0_clone();
            let mut t = tree.clone();
            let mut m = m;
            process_commit(&mut t, &mut m, &out1.commit, &out1.path_publics).unwrap();
            assert_eq!(m.epoch, 1);
            assert_eq!(m.epoch_keys(&t).unwrap(), keys1);
        }

        // Keep the epoch-1 tree: a member processes a commit against the
        // state it is in, not the latest one.
        let tree1 = tree.clone();
        // Stage 2: member 2 (a disjoint path) commits. The tree is now
        // full: every node holds a key.
        let mut me2 = members[2].epoch0_clone();
        me2.epoch = 1;
        let out2 = commit(&mut tree, &mut me2, secret(0x60), 1, 2).unwrap();
        let keys2 = me2.epoch_keys(&tree).unwrap();
        assert_ne!(keys1.aead, keys2.aead);
        // Member 0 follows it through the same wrap it can open.
        let mut t = tree1.clone();
        let mut m0 = me0;
        process_commit(&mut t, &mut m0, &out2.commit, &out2.path_publics).unwrap();
        assert_eq!(m0.epoch, 2);
        assert_eq!(m0.epoch_keys(&t).unwrap(), keys2);

        // Stage 3: member 1 catches up through both commits and then
        // commits itself. The tree is full now, so its commit is one
        // wrap per level.
        let mut me1 = members[1].epoch0_clone();
        let mut t = tree1.clone();
        process_commit(&mut t, &mut me1, &out1.commit, &out1.path_publics).unwrap();
        process_commit(&mut t, &mut me1, &out2.commit, &out2.path_publics).unwrap();
        assert_eq!(me1.epoch, 2);
        assert_eq!(
            me1.epoch_keys(&t).unwrap(),
            keys2,
            "member 1 agrees with epoch 2"
        );
        let out3 = commit(&mut t, &mut me1, secret(0x70), 1, 3).unwrap();
        assert_eq!(
            out3.commit.wraps.iter().map(|w| w.node).collect::<Vec<_>>(),
            vec![0, 5],
            "one wrap per level: member 1's copath is nodes 0 and 5"
        );
        // Member 0 follows the third commit and reaches member 1's keys.
        let mut m0b = m0;
        let mut t3 = t.clone();
        process_commit(&mut t3, &mut m0b, &out3.commit, &out3.path_publics).unwrap();
        assert_eq!(m0b.epoch, 3);
        assert_eq!(m0b.epoch_keys(&t3).unwrap(), me1.epoch_keys(&t).unwrap());
    }

    #[test]
    fn forged_trees_and_stale_epochs_are_refused() {
        let (tree, members) = room(4);
        let mut me = members[0].clone();
        let out = commit(&mut tree.clone(), &mut me, secret(0x50), 1, 1).unwrap();
        // A tampered root binding.
        let mut bad = out.commit.clone();
        bad.root_binding[0] ^= 1;
        let mut m = members[1].clone();
        assert!(process_commit(&mut tree.clone(), &mut m, &bad, &out.path_publics).is_err());
        // A substituted path public key.
        let mut publics = out.path_publics.clone();
        let k = *publics.keys().last().unwrap();
        publics.insert(k, derive_keypair(&secret(9)).unwrap().1.to_bytes());
        let mut m = members[2].clone();
        assert!(process_commit(&mut tree.clone(), &mut m, &out.commit, &publics).is_err());
        // An epoch at or below the member's own.
        let mut ahead = members[3].clone();
        ahead.epoch = 1;
        assert!(
            process_commit(
                &mut tree.clone(),
                &mut ahead,
                &out.commit,
                &out.path_publics
            )
            .is_err()
        );
    }

    #[test]
    fn blank_nodes_widen_the_wraps() {
        let (mut tree, members) = room(4);
        // Fill the parents with a first commit, then blank leaf 3's path.
        let mut m0 = members[0].clone();
        let out = commit(&mut tree, &mut m0, secret(0x50), 1, 1).unwrap();
        let _ = out;
        tree.blank_leaf(1);
        // Member 0's next commit wraps to the resolution of node 2's
        // sibling subtree (leaf 1 is blank) and to node 5.
        let out2 = commit(&mut tree.clone(), &mut m0, secret(0x51), 2, 2).unwrap();
        let targets: Vec<u64> = out2.commit.wraps.iter().map(|w| w.node).collect();
        assert!(!targets.contains(&2), "a blank leaf receives no wrap");
    }

    #[test]
    fn auth_profiles() {
        let (tree, members) = room(2);
        let mut me = members[0].clone();
        let mut out = commit(&mut tree.clone(), &mut me, secret(0x50), 1, 1).unwrap();
        let keys = EpochKeys::derive(&tree.room_id, 0, &secret(1));
        out.commit.mac_with(&keys.room_mac).unwrap();
        out.commit.verify_mac(&keys.room_mac).unwrap();
        assert_eq!(out.commit.auth.len(), 16);
        let mut tampered = out.commit.clone();
        tampered.sequence = 9;
        assert!(tampered.verify_mac(&keys.room_mac).is_err());
        let (sk, pk) = crate::crypto::device_sig_keygen().unwrap();
        out.commit.sign(&sk).unwrap();
        out.commit.verify_signature(&pk).unwrap();
        let back = TreeCommit::decode(&out.commit.encode().unwrap()).unwrap();
        assert_eq!(back, out.commit);
    }

    #[test]
    fn schedule_children_are_separated() {
        let k = EpochKeys::derive(&[1; 32], 3, &secret(5));
        assert_ne!(k.aead, k.room_mac);
        assert_ne!(k.room_mac, k.member);
        assert_ne!(k, EpochKeys::derive(&[1; 32], 4, &secret(5)));
        assert_ne!(
            k.export(ROOM_EXPORT_LABEL, b"x", 32),
            k.export(b"pamp/call/1", b"x", 32)
        );
    }

    #[test]
    fn equivocation_and_split_brain() {
        let (tree, members) = room(2);
        let mut a = members[0].clone();
        let ca = commit(&mut tree.clone(), &mut a, secret(0x50), 1, 2)
            .unwrap()
            .commit;
        let mut b = members[1].clone();
        let cb = commit(&mut tree.clone(), &mut b, secret(0x51), 1, 1)
            .unwrap()
            .commit;
        assert!(is_equivocation(&ca, &cb));
        assert_eq!(split_brain_order(&cb, &ca), std::cmp::Ordering::Less);
    }
}
