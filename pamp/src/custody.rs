//! Threshold custody (threshold draft; cddl/custody.cddl): the root and
//! home custody declarations, their commitments, and Shamir secret
//! sharing over GF(256).
//!
//! - **Splitting.** A secret is split byte by byte with Shamir secret
//!   sharing over GF(256) into n shards, `2 <= t <= n <= 255`. A shard
//!   is a share index (1 to n) and share bytes as long as the secret.
//!   Root custody splits the 256-bit phrase entropy, so a root shard has
//!   32 share bytes and is shown to its custodian as a 24-word phrase
//!   plus its index (threshold draft, "Splitting").
//! - **The field.** The draft names GF(256) but not its reduction
//!   polynomial. This crate uses the AES polynomial x^8 + x^4 + x^3 + x
//!   + 1 (0x11b), the usual choice for byte-wise Shamir; naming it is an
//!   item for -01, since two implementations must agree on it to
//!   exchange shards.
//! - **Commitments.**
//!   `shard-set  = SHA-512("pamp/custody/shards/1" || encode([* [index, SHA-512(shard)]]))`,
//!   `root-commit = SHA-512("pamp/custody/root/1" || encode(bstr(root-pk)))`,
//!   `custodians = SHA-512("pamp/custody/custodians/1" || encode([* [index, SHA-512(shard)]]))`,
//!   `home-commit = SHA-512("pamp/custody/home/1" || encode(bstr(home-pk)))`,
//!   with the arrays in index order and `SHA-512(shard)` over the share
//!   bytes only.

use sha2::{Digest, Sha512};

use crate::cbor::{MapReader, Value, decode, encode};
use crate::crypto::HYBRID_SIG_SIZE;
use crate::{Error, Result};

/// The smallest threshold.
pub const MIN_T: u64 = 2;
/// The largest number of shards.
pub const MAX_N: u64 = 255;

/// One shard: its index (1 to n) and its share bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shard {
    pub index: u8,
    pub bytes: Vec<u8>,
}

/// Checks `2 <= t <= n <= 255`.
pub fn check_threshold(t: u64, n: u64) -> Result<()> {
    if t < MIN_T || t > n || n > MAX_N {
        return Err(Error::new(format!(
            "custody: (t, n) = ({t}, {n}) is outside 2 <= t <= n <= 255"
        )));
    }
    Ok(())
}

// --- GF(256) with the AES polynomial 0x11b ---

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    // a^254 = a^-1 in GF(256); a is never zero here.
    let mut result = 1u8;
    let mut base = a;
    let mut e = 254u32;
    while e > 0 {
        if e & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    result
}

/// Splits `secret` into `n` shards, any `t` of which reconstruct it.
/// `coeffs` supplies the random polynomial coefficients: `(t - 1) *
/// secret.len()` bytes, consumed per secret byte in order. Use
/// [`split`] for fresh randomness.
pub fn split_with(secret: &[u8], t: u8, n: u8, coeffs: &[u8]) -> Result<Vec<Shard>> {
    check_threshold(t as u64, n as u64)?;
    let degree = (t - 1) as usize;
    if coeffs.len() != degree * secret.len() {
        return Err(Error::new(
            "custody: wrong amount of coefficient randomness",
        ));
    }
    let mut shards: Vec<Shard> = (1..=n)
        .map(|index| Shard {
            index,
            bytes: Vec::with_capacity(secret.len()),
        })
        .collect();
    for (j, &s) in secret.iter().enumerate() {
        let poly = &coeffs[j * degree..(j + 1) * degree];
        for shard in shards.iter_mut() {
            // Horner: s + c1 x + c2 x^2 + ... at x = index.
            let x = shard.index;
            let mut y = 0u8;
            for &c in poly.iter().rev() {
                y = gf_mul(y, x) ^ c;
            }
            y = gf_mul(y, x) ^ s;
            shard.bytes.push(y);
        }
    }
    Ok(shards)
}

/// Splits `secret` into `n` shards with fresh randomness.
pub fn split(secret: &[u8], t: u8, n: u8) -> Result<Vec<Shard>> {
    let mut coeffs = vec![0u8; (t.saturating_sub(1)) as usize * secret.len()];
    getrandom::fill(&mut coeffs).map_err(|e| Error::new(format!("custody: randomness: {e}")))?;
    split_with(secret, t, n, &coeffs)
}

/// Reconstructs the secret from shards (Lagrange interpolation at 0).
/// The caller supplies at least t shards; with fewer, the result is an
/// unrelated value, which is the threshold failing correctly.
pub fn combine(shards: &[Shard]) -> Result<Vec<u8>> {
    let first = shards
        .first()
        .ok_or_else(|| Error::new("custody: no shards"))?;
    let len = first.bytes.len();
    for (i, s) in shards.iter().enumerate() {
        if s.index == 0 {
            return Err(Error::new("custody: shard index 0 is not valid"));
        }
        if s.bytes.len() != len {
            return Err(Error::new("custody: shards differ in length"));
        }
        if shards[..i].iter().any(|o| o.index == s.index) {
            return Err(Error::new("custody: duplicate shard index"));
        }
    }
    let mut out = vec![0u8; len];
    for (i, si) in shards.iter().enumerate() {
        // Lagrange basis at 0: prod_{j != i} x_j / (x_j - x_i); in
        // GF(2^8) subtraction is XOR.
        let mut basis = 1u8;
        for (j, sj) in shards.iter().enumerate() {
            if i != j {
                basis = gf_mul(basis, gf_mul(sj.index, gf_inv(sj.index ^ si.index)));
            }
        }
        for (k, b) in si.bytes.iter().enumerate() {
            out[k] ^= gf_mul(*b, basis);
        }
    }
    Ok(out)
}

/// A root shard as the custodian sees it: a 24-word phrase of its 32
/// share bytes (its index is written beside it as a decimal number).
pub fn shard_phrase(shard: &Shard) -> Result<String> {
    let bytes: [u8; 32] = shard
        .bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::new("custody: a root shard has 32 share bytes"))?;
    crate::phrase::encode_phrase(&bytes)
}

/// Parses a custodian's phrase and index back into a root shard.
pub fn shard_from_phrase(index: u8, phrase: &str) -> Result<Shard> {
    if index == 0 {
        return Err(Error::new("custody: shard index 0 is not valid"));
    }
    Ok(Shard {
        index,
        bytes: crate::phrase::phrase_entropy(phrase)?.to_vec(),
    })
}

fn shard_list_commitment(label: &[u8], shards: &[Shard]) -> Result<[u8; 64]> {
    let mut sorted: Vec<&Shard> = shards.iter().collect();
    sorted.sort_by_key(|s| s.index);
    let list = Value::Array(
        sorted
            .iter()
            .map(|s| {
                Value::Array(vec![
                    Value::Uint(s.index as u64),
                    Value::Bytes(Sha512::digest(&s.bytes).to_vec()),
                ])
            })
            .collect(),
    );
    let mut h = Sha512::new();
    h.update(label);
    h.update(encode(&list)?);
    Ok(h.finalize().into())
}

fn key_commitment(label: &[u8], pk: &[u8]) -> Result<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(label);
    h.update(encode(&Value::Bytes(pk.to_vec()))?);
    Ok(h.finalize().into())
}

/// `shard-set = SHA-512("pamp/custody/shards/1" || encode([* [index,
/// SHA-512(shard)]]))`, in index order.
pub fn shard_set_commitment(shards: &[Shard]) -> Result<[u8; 64]> {
    shard_list_commitment(b"pamp/custody/shards/1", shards)
}

/// `custodians = SHA-512("pamp/custody/custodians/1" || encode([*
/// [index, SHA-512(shard)]]))`, over the home key's shards in index
/// order.
pub fn custodians_commitment(shards: &[Shard]) -> Result<[u8; 64]> {
    shard_list_commitment(b"pamp/custody/custodians/1", shards)
}

/// `root-commit = SHA-512("pamp/custody/root/1" || encode(bstr(root-pk)))`.
pub fn root_commitment(root_pk: &[u8]) -> Result<[u8; 64]> {
    key_commitment(b"pamp/custody/root/1", root_pk)
}

/// `home-commit = SHA-512("pamp/custody/home/1" || encode(bstr(home-pk)))`.
pub fn home_commitment(home_pk: &[u8]) -> Result<[u8; 64]> {
    key_commitment(b"pamp/custody/home/1", home_pk)
}

/// custody.cddl `root-custody`: carried in the roster as its optional
/// field 7. Field 5 is the root key's signature over the deterministic
/// encoding of fields 1 to 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCustody {
    pub t: u64,
    pub n: u64,
    pub shard_set: [u8; 64],
    pub root_commit: [u8; 64],
    pub sig: Vec<u8>,
}

impl RootCustody {
    fn fields(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Uint(1), Value::Uint(self.t)),
            (Value::Uint(2), Value::Uint(self.n)),
            (Value::Uint(3), Value::Bytes(self.shard_set.to_vec())),
            (Value::Uint(4), Value::Bytes(self.root_commit.to_vec())),
        ]
    }

    /// The bytes field 5 signs: fields 1 to 4.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.fields()))
    }

    pub fn to_value(&self) -> Value {
        let mut f = self.fields();
        f.push((Value::Uint(5), Value::Bytes(self.sig.clone())));
        Value::Map(f)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "root-custody")?;
        let out = RootCustody {
            t: r.uint(1)?,
            n: r.uint(2)?,
            shard_set: r.fixed(3)?,
            root_commit: r.fixed(4)?,
            sig: r.sized(5, HYBRID_SIG_SIZE)?,
        };
        r.finish()?;
        check_threshold(out.t, out.n)?;
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }

    /// Checks the root signature and that the declaration commits to
    /// this root key.
    pub fn verify(&self, root_pk: &crate::crypto::RootPublicKey) -> Result<()> {
        check_threshold(self.t, self.n)?;
        if self.root_commit != root_commitment(&root_pk.to_bytes())? {
            return Err(Error::new(
                "custody: the declaration commits to another root key",
            ));
        }
        crate::crypto::root_verify(root_pk, &self.signed_bytes()?, &self.sig)
    }
}

/// custody.cddl `home-custody`: served at `GET /pamp/v1/home-custody`.
/// Field 6 is the home key's signature over fields 1 to 5. Every field
/// is the home's own statement: a client can check the signature, not
/// that the home follows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeCustody {
    pub t: u64,
    pub n: u64,
    pub custodians: [u8; 64],
    pub home_commit: [u8; 64],
    /// 5: the key is kept assembled continuously (self-declared).
    pub assembled: bool,
    pub sig: Vec<u8>,
}

impl HomeCustody {
    fn fields(&self) -> Vec<(Value, Value)> {
        vec![
            (Value::Uint(1), Value::Uint(self.t)),
            (Value::Uint(2), Value::Uint(self.n)),
            (Value::Uint(3), Value::Bytes(self.custodians.to_vec())),
            (Value::Uint(4), Value::Bytes(self.home_commit.to_vec())),
            (Value::Uint(5), Value::Bool(self.assembled)),
        ]
    }

    /// The bytes field 6 signs: fields 1 to 5.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.fields()))
    }

    pub fn to_value(&self) -> Value {
        let mut f = self.fields();
        f.push((Value::Uint(6), Value::Bytes(self.sig.clone())));
        Value::Map(f)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "home-custody")?;
        let out = HomeCustody {
            t: r.uint(1)?,
            n: r.uint(2)?,
            custodians: r.fixed(3)?,
            home_commit: r.fixed(4)?,
            assembled: r.bool(5)?,
            sig: r.sized(6, HYBRID_SIG_SIZE)?,
        };
        r.finish()?;
        check_threshold(out.t, out.n)?;
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }

    /// Checks the home's signature and that the declaration commits to
    /// this home key.
    pub fn verify(&self, home_pk: &crate::crypto::RootPublicKey) -> Result<()> {
        check_threshold(self.t, self.n)?;
        if self.home_commit != home_commitment(&home_pk.to_bytes())? {
            return Err(Error::new(
                "custody: the declaration commits to another home key",
            ));
        }
        crate::crypto::root_verify(home_pk, &self.signed_bytes()?, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_inverse_is_an_inverse() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "a = {a}");
        }
    }

    #[test]
    fn any_t_shards_reconstruct_and_fewer_do_not() {
        let secret: Vec<u8> = (0..32u8).collect();
        let shards = split(&secret, 3, 5).unwrap();
        assert_eq!(shards.len(), 5);
        for a in 0..5 {
            for b in (a + 1)..5 {
                for c in (b + 1)..5 {
                    let subset = vec![shards[a].clone(), shards[b].clone(), shards[c].clone()];
                    assert_eq!(combine(&subset).unwrap(), secret);
                }
            }
        }
        // Two of three: not the secret.
        assert_ne!(combine(&shards[..2]).unwrap(), secret);
    }

    #[test]
    fn deterministic_split_known_answer() {
        // t = 2: f(x) = s + c x. With s = 0x42 and c = 0x01,
        // f(1) = 0x43 and f(2) = 0x42 ^ 0x02 = 0x40.
        let shards = split_with(&[0x42], 2, 2, &[0x01]).unwrap();
        assert_eq!(shards[0].bytes, vec![0x43]);
        assert_eq!(shards[1].bytes, vec![0x40]);
        assert_eq!(combine(&shards).unwrap(), vec![0x42]);
    }

    #[test]
    fn thresholds_are_checked() {
        assert!(check_threshold(1, 3).is_err());
        assert!(check_threshold(4, 3).is_err());
        assert!(check_threshold(2, 256).is_err());
        assert!(check_threshold(2, 2).is_ok());
        assert!(split(&[1, 2, 3], 1, 3).is_err());
    }

    #[test]
    fn shards_round_trip_through_phrases() {
        let secret = [7u8; 32];
        let shards = split(&secret, 2, 3).unwrap();
        let back: Vec<Shard> = shards
            .iter()
            .map(|s| shard_from_phrase(s.index, &shard_phrase(s).unwrap()).unwrap())
            .collect();
        assert_eq!(combine(&back[1..]).unwrap(), secret.to_vec());
    }

    #[test]
    fn declarations_sign_verify_and_round_trip() {
        let (sk, pk) = crate::crypto::root_keygen().unwrap();
        let shards = split(&[9u8; 32], 2, 3).unwrap();
        let mut rc = RootCustody {
            t: 2,
            n: 3,
            shard_set: shard_set_commitment(&shards).unwrap(),
            root_commit: root_commitment(&pk.to_bytes()).unwrap(),
            sig: Vec::new(),
        };
        rc.sig = crate::crypto::root_sign(&sk, &rc.signed_bytes().unwrap());
        rc.verify(&pk).unwrap();
        assert_eq!(rc, RootCustody::decode(&rc.encode().unwrap()).unwrap());
        let mut tampered = rc.clone();
        tampered.t = 3;
        assert!(tampered.verify(&pk).is_err());

        let mut hc = HomeCustody {
            t: 2,
            n: 3,
            custodians: custodians_commitment(&shards).unwrap(),
            home_commit: home_commitment(&pk.to_bytes()).unwrap(),
            assembled: false,
            sig: Vec::new(),
        };
        hc.sig = crate::crypto::root_sign(&sk, &hc.signed_bytes().unwrap());
        hc.verify(&pk).unwrap();
        assert_eq!(hc, HomeCustody::decode(&hc.encode().unwrap()).unwrap());
        let mut flipped = hc.clone();
        flipped.assembled = true;
        assert!(flipped.verify(&pk).is_err());
    }

    #[test]
    fn commitments_ignore_input_order_and_bind_shards() {
        let shards = split(&[3u8; 32], 2, 3).unwrap();
        let mut reversed = shards.clone();
        reversed.reverse();
        assert_eq!(
            shard_set_commitment(&shards).unwrap(),
            shard_set_commitment(&reversed).unwrap()
        );
        assert_ne!(
            shard_set_commitment(&shards).unwrap(),
            custodians_commitment(&shards).unwrap(),
            "the two labels separate the commitments"
        );
        let mut other = shards.clone();
        other[0].bytes[0] ^= 1;
        assert_ne!(
            shard_set_commitment(&shards).unwrap(),
            shard_set_commitment(&other).unwrap()
        );
    }

    #[test]
    fn closed_maps_reject_unknown_fields() {
        let mut v = HomeCustody {
            t: 2,
            n: 3,
            custodians: [0; 64],
            home_commit: [0; 64],
            assembled: true,
            sig: vec![0; HYBRID_SIG_SIZE],
        }
        .to_value();
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(9), Value::Uint(0)));
        }
        assert!(HomeCustody::from_value(&v).is_err());
    }
}
