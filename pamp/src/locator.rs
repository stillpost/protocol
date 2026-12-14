//! Locator record CBOR types (cddl/locator.cddl).

use crate::IntroKey;
use crate::Roster;
use crate::cbor::{MapReader, Value, decode, encode};
use crate::crypto::{HYBRID_SIG_SIZE, ROOT_PK_SIZE};
use crate::{Error, Result};

/// locator.cddl `bearer-profile-id`: `uint .le 15`.
pub const MAX_BEARER_PROFILE: u64 = 15;

/// One of the account's two homes. (locator draft, "Homes, exactly
/// two"; locator.cddl `home-entry`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeEntry {
    /// 1: home URL or hint.
    pub url: String,
    /// 2: home-id, SHA-512 of the home public key, cut to 32.
    pub home_id: [u8; 32],
    /// 3: preferred bearer profile.
    pub bearer_profile: u64,
    /// 4: optional TURN URL; the empty string when absent.
    pub turn_url: String,
    /// 5: the intro mailbox token at this home, random and published;
    /// a first-contact deposit goes there under the intro capability.
    /// (relay draft, "Intro mailbox")
    pub intro_mailbox_token: [u8; 32],
}

impl HomeEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Text(self.url.clone())),
            (Value::Uint(2), Value::Bytes(self.home_id.to_vec())),
            (Value::Uint(3), Value::Uint(self.bearer_profile)),
            (Value::Uint(4), Value::Text(self.turn_url.clone())),
            (
                Value::Uint(5),
                Value::Bytes(self.intro_mailbox_token.to_vec()),
            ),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "home-entry")?;
        let out = HomeEntry {
            url: r.text(1)?.to_string(),
            home_id: r.fixed(2)?,
            bearer_profile: r.uint(3)?,
            turn_url: r.text(4)?.to_string(),
            intro_mailbox_token: r.fixed(5)?,
        };
        r.finish()?;
        if out.bearer_profile > MAX_BEARER_PROFILE {
            return Err(Error::new("home-entry: bearer-profile-id is at most 15"));
        }
        Ok(out)
    }
}

/// locator.cddl `kt-proof`. Field 5 is `[1* bytes]`: at least one
/// witness signature. A record not yet logged carries
/// [`KtProof::placeholder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtProof {
    pub tree_size: u64,
    pub inclusion: Vec<u8>,
    pub consistency: Vec<u8>,
    pub vrf_output: Vec<u8>,
    pub witness_sigs: Vec<Vec<u8>>,
    /// 6: the VRF proof for the label. (locator.cddl `kt-proof`)
    pub vrf_proof: Vec<u8>,
}

impl KtProof {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.tree_size)),
            (Value::Uint(2), Value::Bytes(self.inclusion.clone())),
            (Value::Uint(3), Value::Bytes(self.consistency.clone())),
            (Value::Uint(4), Value::Bytes(self.vrf_output.clone())),
            (
                Value::Uint(5),
                Value::Array(
                    self.witness_sigs
                        .iter()
                        .map(|b| Value::Bytes(b.clone()))
                        .collect(),
                ),
            ),
            (Value::Uint(6), Value::Bytes(self.vrf_proof.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "kt-proof")?;
        let out = KtProof {
            tree_size: r.uint(1)?,
            inclusion: r.bytes(2)?.to_vec(),
            consistency: r.bytes(3)?.to_vec(),
            vrf_output: r.bytes(4)?.to_vec(),
            witness_sigs: r
                .array(5)?
                .iter()
                .map(|x| crate::cbor::as_bytes(x).map(<[u8]>::to_vec))
                .collect::<Result<Vec<_>>>()?,
            vrf_proof: r.bytes(6)?.to_vec(),
        };
        r.finish()?;
        if out.witness_sigs.is_empty() {
            return Err(Error::new("kt-proof: at least one witness signature"));
        }
        Ok(out)
    }

    /// The proof a record carries before the log has proved it: the
    /// relay draft calls it "the KT proof placeholder" without fixing
    /// its form. This crate pins it as tree size 0, empty byte strings,
    /// and a single empty witness entry, which satisfies `[1* bytes]`;
    /// the form is recorded for -01. The log replaces it.
    pub fn placeholder() -> Self {
        KtProof {
            tree_size: 0,
            inclusion: Vec::new(),
            consistency: Vec::new(),
            vrf_output: Vec::new(),
            witness_sigs: vec![Vec::new()],
            vrf_proof: Vec::new(),
        }
    }
}

/// locator.cddl `locator-record`. Field 11 is locator.cddl
/// `locator-signer` (`signer`, `signer_device`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorRecord {
    pub account_id: [u8; 48],
    pub version: u64,
    pub devices: Vec<[u8; 16]>,
    pub homes: Vec<HomeEntry>,
    pub intro_key: IntroKey,
    pub contact_token: [u8; 32],
    pub issued_at: u64,
    pub root_sig: Vec<u8>,
    pub kt_proof: KtProof,
    pub roster: Roster,
    /// 0 = the root key signed, 1 = a roster device signed.
    pub signer: u64,
    pub signer_device: Option<[u8; 16]>,
    /// Optional staged update: effective at this Unix time. Absent means
    /// effective immediately.
    pub effective_time: Option<u64>,
    /// 13: the root public key (4217 bytes, the composite encoding of
    /// the core document), so a sender with no prior contact can verify
    /// the record: SHA-512 under `pamp/account-id/1` of this field
    /// must equal field 1. (locator draft, "Schema")
    pub root_pk: Vec<u8>,
    /// 14: the salt of the contact token in field 6 (16 bytes), so a
    /// sender can check that the token belongs to the account it
    /// resolves to. (locator draft, "Contact token")
    pub token_salt: [u8; 16],
    /// 15: the roster chain (pinned for -01): the rosters from the last
    /// root-signed one up to, not including, field 10, oldest first.
    /// Empty when field 10 is root-signed. It lets a first lookup judge a
    /// device-signed roster, which the devices draft accepts only if its
    /// signer is current in the roster before it.
    pub roster_chain: Vec<Roster>,
}

/// The longest roster chain a record may carry.
pub const MAX_ROSTER_CHAIN: usize = 32;

impl LocatorRecord {
    pub fn to_value(&self) -> Value {
        let devices = Value::Array(
            self.devices
                .iter()
                .map(|d| Value::Bytes(d.to_vec()))
                .collect(),
        );
        let homes = Value::Array(self.homes.iter().map(|h| h.to_value()).collect());
        let mut fields = vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.version)),
            (Value::Uint(3), devices),
            (Value::Uint(4), homes),
            (Value::Uint(5), self.intro_key.to_value()),
            (Value::Uint(6), Value::Bytes(self.contact_token.to_vec())),
            (Value::Uint(7), Value::Uint(self.issued_at)),
            (Value::Uint(8), Value::Bytes(self.root_sig.clone())),
            (Value::Uint(9), self.kt_proof.to_value()),
            (Value::Uint(10), self.roster.to_value()),
            (Value::Uint(11), self.signer_value()),
        ];
        if let Some(t) = self.effective_time {
            fields.push((Value::Uint(12), Value::Uint(t)));
        }
        fields.push((Value::Uint(13), Value::Bytes(self.root_pk.clone())));
        fields.push((Value::Uint(14), Value::Bytes(self.token_salt.to_vec())));
        if !self.roster_chain.is_empty() {
            fields.push((
                Value::Uint(15),
                Value::Array(self.roster_chain.iter().map(|r| r.to_value()).collect()),
            ));
        }
        Value::Map(fields)
    }

    /// The bytes field 8 signs: the deterministic encoding of the map
    /// holding fields 1 through 7, 10, 11, 13, 14 and, when present, 12
    /// (locator draft, "Signing"). Field 8 (the signature) and field 9
    /// (the KT proof, added by the log operator) are not covered, so
    /// the log can fill in the proof without breaking the signature.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        let mut value = self.to_value();
        if let Value::Map(m) = &mut value {
            m.retain(|(k, _)| *k != Value::Uint(8) && *k != Value::Uint(9));
        }
        encode(&value)
    }

    /// Verifies the record under the signer rules (locator draft,
    /// "Signing" and "Device list"): field 1 is the account identifier
    /// of field 13; the roster carries a valid root signature, names
    /// this account, and lists every device of field 3 as active; and
    /// field 8 verifies under the root key (signer 0) or under the
    /// signing key of an active roster device whose lease covers `now`
    /// (signer 1). A record that fails any step is rejected before any
    /// field is used.
    pub fn verify_signature(&self, now: u64) -> Result<()> {
        use crate::crypto::{DeviceSigPublicKey, RootPublicKey, device_verify, root_verify};
        if !self.check_account_id()? {
            return Err(Error::new(
                "locator: account id does not match the root key",
            ));
        }
        let root = RootPublicKey::from_bytes(&self.root_pk)?;
        if self.roster.account_id != self.account_id {
            return Err(Error::new("locator: the roster names another account"));
        }
        // The roster: root-signed, or reached from a root-signed roster
        // through the chain in field 15, each step judged against the
        // one before it (devices draft, "Renewal": a device-signed
        // update is accepted only if its signer is current).
        crate::identity::verify_roster_chain(&root, &self.roster_chain, &self.roster, now)
            .map_err(|e| Error::new(format!("locator: {e}")))?;
        for d in &self.devices {
            let listed = self
                .roster
                .devices
                .iter()
                .any(|e| e.device_id == *d && e.status == 1);
            if !listed {
                return Err(Error::new("locator: a device is not active in the roster"));
            }
        }
        let msg = self.signed_bytes()?;
        match (self.signer, self.signer_device) {
            (0, None) => root_verify(&root, &msg, &self.root_sig)
                .map_err(|_| Error::new("locator: the root signature does not verify")),
            (1, Some(dev)) => {
                let entry = self
                    .roster
                    .devices
                    .iter()
                    .find(|e| e.device_id == dev && e.status == 1)
                    .ok_or_else(|| Error::new("locator: the signing device is not active"))?;
                if now < entry.lease_start || (entry.lease_end != 0 && now > entry.lease_end) {
                    return Err(Error::new("locator: the signing device's lease has lapsed"));
                }
                let pk = DeviceSigPublicKey::from_bytes(&entry.sig_pk)?;
                device_verify(&pk, &msg, &self.root_sig)
                    .map_err(|_| Error::new("locator: the device signature does not verify"))
            }
            _ => Err(Error::new("locator: malformed signer field")),
        }
    }

    fn signer_value(&self) -> Value {
        let mut fields = vec![(Value::Uint(1), Value::Uint(self.signer))];
        if let Some(d) = self.signer_device {
            fields.push((Value::Uint(2), Value::Bytes(d.to_vec())));
        }
        Value::Map(fields)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "locator-record")?;
        let account_id = r.fixed(1)?;
        let version = r.uint(2)?;
        let devices = r
            .array(3)?
            .iter()
            .map(|d| crate::cbor::fixed_bytes::<16>(d, "locator-record device"))
            .collect::<Result<Vec<_>>>()?;
        let homes = r
            .array(4)?
            .iter()
            .map(HomeEntry::from_value)
            .collect::<Result<Vec<_>>>()?;
        let intro_key = IntroKey::from_value(r.req(5)?)?;
        let contact_token = r.fixed(6)?;
        let issued_at = r.uint(7)?;
        let root_sig = r.sized(8, HYBRID_SIG_SIZE)?;
        let kt_proof = KtProof::from_value(r.req(9)?)?;
        let roster = Roster::from_value(r.req(10)?)?;
        let (signer, signer_device) = decode_signer(r.req(11)?)?;
        let effective_time = r.opt_uint(12)?;
        let root_pk = r.sized(13, ROOT_PK_SIZE)?;
        let token_salt = r.fixed(14)?;
        let roster_chain = match r.opt(15) {
            Some(Value::Array(items)) => {
                if items.is_empty() {
                    return Err(Error::new(
                        "locator-record: an empty roster chain is omitted, not sent",
                    ));
                }
                items.iter().map(Roster::from_value).collect::<Result<Vec<_>>>()?
            }
            Some(_) => return Err(Error::new("locator-record: field 15 is an array")),
            None => Vec::new(),
        };
        r.finish()?;
        if devices.is_empty() {
            return Err(Error::new("locator-record: at least one device"));
        }
        if homes.is_empty() {
            return Err(Error::new("locator-record: at least one home"));
        }
        Ok(LocatorRecord {
            account_id,
            version,
            devices,
            homes,
            intro_key,
            contact_token,
            issued_at,
            root_sig,
            kt_proof,
            roster,
            signer,
            signer_device,
            effective_time,
            root_pk,
            token_salt,
            roster_chain,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        let v = decode(data)?;
        Self::from_value(&v)
    }

    /// The account identifier must be the account-id derivation of
    /// the root public key in field 13 (locator draft, "Schema"; core
    /// draft, "Account identifiers"). A record whose identifier does
    /// not check is refused by a first-contact sender.
    pub fn check_account_id(&self) -> Result<bool> {
        let derived = crate::crypto::account_id_from_pk_bytes(&self.root_pk)?;
        Ok(derived == self.account_id)
    }
}

// ---------------------------------------------------------------------------
// Contact tokens and contact codes (locator draft, "Contact token";
// relay draft, "Intro mailbox")
// ---------------------------------------------------------------------------

/// A contact token: SHA-512("pamp/contact-token/1" || account_id ||
/// salt), cut to 32, where `account_id` is the 48-byte canonical form
/// and `salt` is 16 random bytes chosen per token by the account.
/// The token is public: it may be printed, scanned, sent in a message
/// or posted. (locator draft, "Contact token")
pub fn contact_token(account_id: &[u8; 48], salt: &[u8; 16]) -> [u8; 32] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(b"pamp/contact-token/1");
    h.update(account_id);
    h.update(salt);
    let out = h.finalize();
    let mut t = [0u8; 32];
    t.copy_from_slice(&out[..32]);
    t
}

/// Check that a token belongs to the account it resolved to, using the
/// token's salt: the salt of the token published in the record is in
/// field 14, and the salt of any other token travels in the contact
/// code that carried it, so privately handed-out tokens are checkable
/// without being published. A token that does not check is a forged
/// index entry and the client refuses it. (locator draft, "Contact
/// token", "Resolution")
pub fn check_contact_token(token: &[u8; 32], account_id: &[u8; 48], salt: &[u8; 16]) -> bool {
    *token == contact_token(account_id, salt)
}

/// What a person hands to a new contact: the token, its 16-byte salt
/// and a 16-byte intro secret, 64 bytes in all, in a fixed layout (not
/// CBOR). The intro secret is chosen per token and never published; it
/// lets its holder deposit a first message (relay draft, "Intro
/// mailbox"), which the token alone does not. A code lives as long as
/// its token: revoking or rotating the token withdraws its intro
/// capability at every home. (locator draft, "Contact token")
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactCode {
    pub token: [u8; 32],
    pub salt: [u8; 16],
    pub intro_secret: [u8; 16],
}

impl ContactCode {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.token);
        b[32..48].copy_from_slice(&self.salt);
        b[48..64].copy_from_slice(&self.intro_secret);
        b
    }
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        let mut c = ContactCode {
            token: [0; 32],
            salt: [0; 16],
            intro_secret: [0; 16],
        };
        c.token.copy_from_slice(&b[..32]);
        c.salt.copy_from_slice(&b[32..48]);
        c.intro_secret.copy_from_slice(&b[48..64]);
        c
    }
}

/// The intro capability of a contact code's intro secret:
/// SHA-512("pamp/intro-cap/1" || intro-secret), cut to 32. Only a
/// holder of the code can compute it; the account registers its hash
/// at its homes and removes it when it revokes or rotates the token.
/// (relay draft, "Intro mailbox")
pub fn intro_cap(intro_secret: &[u8; 16]) -> [u8; 32] {
    use sha2::{Digest, Sha512};
    let mut h = Sha512::new();
    h.update(b"pamp/intro-cap/1");
    h.update(intro_secret);
    let out = h.finalize();
    let mut t = [0u8; 32];
    t.copy_from_slice(&out[..32]);
    t
}

/// The commitment a log leaf carries for a locator record:
/// `SHA-512("pamp/locator-commit/1" || canonical record without the
/// KT proof)[0:32]` (locator draft, "kt-log-entry"). A client that
/// receives a record recomputes this and checks it against the leaf.
pub fn locator_commitment(record: &LocatorRecord) -> Result<[u8; 32]> {
    use sha2::{Digest, Sha512};
    let mut value = record.to_value();
    if let Value::Map(m) = &mut value {
        m.retain(|(k, _)| *k != Value::Uint(9));
    }
    let bytes = encode(&value)?;
    let mut h = Sha512::new();
    h.update(b"pamp/locator-commit/1");
    h.update(&bytes);
    let out = h.finalize();
    let mut c = [0u8; 32];
    c.copy_from_slice(&out[..32]);
    Ok(c)
}

/// Decodes locator.cddl `locator-signer`: `{1: 0}` for the root,
/// `{1: 1, 2: device-id}` for a device.
fn decode_signer(v: &Value) -> Result<(u64, Option<[u8; 16]>)> {
    let mut r = MapReader::new(v, "locator-signer")?;
    let signer = r.choice(1, crate::identity::roster_signer::ALL)?;
    let device = r.opt_fixed(2)?;
    r.finish()?;
    match (signer, device) {
        (0, None) | (1, Some(_)) => Ok((signer, device)),
        _ => Err(Error::new(
            "locator-signer: field 2 is present exactly when field 1 is 1",
        )),
    }
}

/// locator.cddl `locator-resolve-request`: `{1: contact token}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorResolveRequest {
    pub contact_token: [u8; 32],
}

impl LocatorResolveRequest {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![(
            Value::Uint(1),
            Value::Bytes(self.contact_token.to_vec()),
        )])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "locator-resolve-request")?;
        let out = LocatorResolveRequest {
            contact_token: r.fixed(1)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// locator.cddl `locator-publish-request`: `{1: signed record}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatorPublishRequest {
    pub record: LocatorRecord,
}

impl LocatorPublishRequest {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![(Value::Uint(1), self.record.to_value())])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "locator-publish-request")?;
        let out = LocatorPublishRequest {
            record: LocatorRecord::from_value(r.req(1)?)?,
        };
        r.finish()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HybridKemPk, OneTimeKem};

    fn sample_record() -> LocatorRecord {
        LocatorRecord {
            effective_time: None,
            account_id: [0x11; 48],
            version: 7,
            devices: vec![[0x22; 16]],
            homes: vec![HomeEntry {
                url: "https://home.example".into(),
                home_id: [0x33; 32],
                bearer_profile: 1,
                turn_url: String::new(),
                intro_mailbox_token: [0x3a; 32],
            }],
            intro_key: IntroKey {
                intro_kem_pk: HybridKemPk {
                    pk_x: [0x44; 56],
                    pk_ml: vec![0x44; 1568],
                },
                one_time: vec![OneTimeKem {
                    key_id: 7,
                    kem_pk: HybridKemPk {
                        pk_x: [0x55; 56],
                        pk_ml: vec![0x55; 1568],
                    },
                }],
            },
            contact_token: [0x55; 32],
            issued_at: 1700000000,
            root_sig: vec![0x66; HYBRID_SIG_SIZE],
            kt_proof: KtProof {
                tree_size: 42,
                inclusion: vec![0x77; 16],
                consistency: vec![0x88; 16],
                vrf_output: vec![0x99; 32],
                witness_sigs: vec![vec![0xaa; 64], vec![0xbb; 64], vec![0xcc; 64]],
                vrf_proof: vec![0x9a; 80],
            },
            roster: Roster {
                account_id: [0x11; 48],
                version: 7,
                devices: vec![crate::DeviceEntry {
                    device_id: [0x22; 16],
                    sig_pk: vec![0x33; crate::crypto::DEVICE_SIG_PK_SIZE],
                    kem_pk: HybridKemPk {
                        pk_x: [0x44; 56],
                        pk_ml: vec![0x44; 1568],
                    },
                    lease_start: 0,
                    lease_end: 0,
                    role: 1,
                    status: 1,
                }],
                root_sig: vec![0xcc; HYBRID_SIG_SIZE],
                signer: 0,
                signer_device: None,
                custody: None,
            },
            signer: 0,
            signer_device: None,
            root_pk: vec![0xdd; 4217],
            token_salt: [0xee; 16],
            roster_chain: Vec::new(),
        }
    }

    /// A real record: a fresh root key, a root-signed roster with one
    /// active device, the record signed under the field-8 rules.
    fn signed_record(
        device_signed: bool,
    ) -> (
        LocatorRecord,
        crate::crypto::RootSecretKey,
        crate::crypto::DeviceSigSecretKey,
    ) {
        let (root_sk, root_pk) = crate::crypto::root_keygen().unwrap();
        let (dev_sk, dev_pk) = crate::crypto::device_sig_keygen().unwrap();
        let account_id = crate::crypto::account_id(&root_pk).unwrap();
        let device_id = [0x22; 16];
        let mut roster = Roster {
            account_id,
            version: 1,
            devices: vec![crate::DeviceEntry {
                device_id,
                sig_pk: dev_pk.to_bytes(),
                kem_pk: HybridKemPk {
                    pk_x: [0x44; 56],
                    pk_ml: vec![0x44; 1568],
                },
                lease_start: 0,
                lease_end: 0,
                role: 1,
                status: 1,
            }],
            root_sig: Vec::new(),
            signer: 0,
            signer_device: None,
            custody: None,
        };
        roster.root_sig = crate::crypto::root_sign(&root_sk, &roster.encode().unwrap());
        let mut record = sample_record();
        record.account_id = account_id;
        record.devices = vec![device_id];
        record.roster = roster;
        record.root_pk = root_pk.to_bytes();
        if device_signed {
            record.signer = 1;
            record.signer_device = Some(device_id);
            record.root_sig = crate::crypto::device_sign(&dev_sk, &record.signed_bytes().unwrap());
        } else {
            record.root_sig = crate::crypto::root_sign(&root_sk, &record.signed_bytes().unwrap());
        }
        (record, root_sk, dev_sk)
    }

    /// A second device added by the first, its roster device-signed, the
    /// record carrying the root-signed roster before it as the chain.
    #[test]
    fn a_device_signed_roster_verifies_through_its_chain() {
        let (mut record, _root_sk, dev_sk) = signed_record(true);
        let first = record.roster.clone();
        let (new_sk, new_pk) = crate::crypto::device_sig_keygen().unwrap();
        let mut next = first.clone();
        next.version = 2;
        let mut entry = next.devices[0].clone();
        entry.device_id = [0x23; 16];
        entry.sig_pk = new_pk.to_bytes();
        next.devices.push(entry);
        next.sign_by_device([0x22; 16], &dev_sk).unwrap();
        let resign = |r: &mut LocatorRecord, sk: &crate::crypto::DeviceSigSecretKey, d: [u8; 16]| {
            r.signer_device = Some(d);
            r.root_sig = crate::crypto::device_sign(sk, &r.signed_bytes().unwrap());
        };
        record.roster = next.clone();
        record.roster_chain = vec![first.clone()];
        resign(&mut record, &dev_sk, [0x22; 16]);
        record.verify_signature(1_700_000_000).unwrap();
        // It survives the wire, chain included.
        let back = LocatorRecord::decode(&record.encode().unwrap()).unwrap();
        assert_eq!(back, record);
        back.verify_signature(1_700_000_000).unwrap();

        // The new device may sign the record too: it is in the roster.
        let mut by_new = record.clone();
        by_new.devices.push([0x23; 16]);
        resign(&mut by_new, &new_sk, [0x23; 16]);
        by_new.verify_signature(1_700_000_000).unwrap();

        // Without the chain, a device-signed roster has nothing to be
        // judged against.
        let mut bare = record.clone();
        bare.roster_chain.clear();
        resign(&mut bare, &dev_sk, [0x22; 16]);
        assert!(bare.verify_signature(1_700_000_000).is_err());

        // A roster signed by a device the previous roster does not list.
        let mut rogue = next.clone();
        rogue.sign_by_device([0x23; 16], &new_sk).unwrap();
        let mut forged = record.clone();
        forged.roster = rogue;
        resign(&mut forged, &dev_sk, [0x22; 16]);
        assert!(forged.verify_signature(1_700_000_000).is_err());

        // A chain that does not advance.
        let mut stale = record.clone();
        stale.roster.version = 1;
        stale.roster.sign_by_device([0x22; 16], &dev_sk).unwrap();
        resign(&mut stale, &dev_sk, [0x22; 16]);
        assert!(stale.verify_signature(1_700_000_000).is_err());

        // A chain step altered after signing.
        let mut altered = record.clone();
        altered.roster_chain[0].devices[0].role = 2;
        resign(&mut altered, &dev_sk, [0x22; 16]);
        assert!(altered.verify_signature(1_700_000_000).is_err());

        // An empty field 15 is malformed on the wire.
        let mut v = record.to_value();
        if let Value::Map(m) = &mut v {
            for (k, val) in m.iter_mut() {
                if *k == Value::Uint(15) {
                    *val = Value::Array(Vec::new());
                }
            }
        }
        assert!(LocatorRecord::from_value(&v).is_err());
    }

    #[test]
    fn signatures_cover_the_draft_fields_and_not_the_proof() {
        for device_signed in [false, true] {
            let (record, _, _) = signed_record(device_signed);
            record.verify_signature(1_700_000_000).unwrap();
            // Field 9 is outside the signature: the log fills it in.
            let mut proved = record.clone();
            proved.kt_proof.tree_size = 99;
            proved.kt_proof.inclusion = vec![1, 2, 3];
            proved.verify_signature(1_700_000_000).unwrap();
            // Every signed field is inside it.
            let mut bumped = record.clone();
            bumped.version += 1;
            assert!(bumped.verify_signature(1_700_000_000).is_err());
            let mut staged = record.clone();
            staged.effective_time = Some(1_800_000_000);
            assert!(staged.verify_signature(1_700_000_000).is_err());
            let mut moved = record.clone();
            moved.homes[0].url = "https://elsewhere.example".into();
            assert!(moved.verify_signature(1_700_000_000).is_err());
        }
        // A device outside the roster cannot sign.
        let (mut record, _, _) = signed_record(true);
        record.roster.devices[0].status = 3;
        assert!(record.verify_signature(1_700_000_000).is_err());
    }

    #[test]
    fn a_logged_record_verifies_and_a_forked_log_does_not() {
        use crate::kt::*;
        let (mut record, _, _) = signed_record(false);
        let mut log = KtLog::new();
        log.append([0x01; 32]);
        let old = log.head();
        let entry = locator_entry(&record).unwrap();
        let index = log.len();
        log.append(entry.leaf_hash());
        log.append([0x02; 32]);
        let head = log.head();
        record.kt_proof = KtProof {
            tree_size: head.size,
            inclusion: encode_inclusion(index, &log.inclusion_path(index, head.size).unwrap()),
            consistency: encode_consistency(
                old.size,
                &log.consistency_path(old.size, head.size).unwrap(),
            ),
            vrf_output: entry.label.to_vec(),
            witness_sigs: vec![vec![0u8; 4]],
            vrf_proof: Vec::new(),
        };
        verify_locator_proof(&record, &head, Some((old.size, old.root))).unwrap();
        // The signature still verifies with the proof in place.
        record.verify_signature(1_700_000_000).unwrap();
        // A record the log never committed does not verify.
        let mut other = record.clone();
        other.issued_at += 60;
        assert!(verify_locator_proof(&other, &head, None).is_err());
        // A head that forks from the remembered one does not verify.
        assert!(verify_locator_proof(&record, &head, Some((old.size, [9u8; 32]))).is_err());
        // A head older than the remembered one does not verify.
        assert!(verify_locator_proof(&record, &head, Some((head.size + 1, head.root))).is_err());
        // Another account's label does not verify.
        let mut relabelled = record.clone();
        relabelled.kt_proof.vrf_output = vec![0u8; 32];
        assert!(verify_locator_proof(&relabelled, &head, None).is_err());
    }

    #[test]
    fn locator_roundtrip() {
        let lr = sample_record();
        let b = lr.encode().unwrap();
        let d = LocatorRecord::decode(&b).unwrap();
        assert_eq!(lr, d);
        std::fs::write("/tmp/locator_hex.txt", hex_full(&b)).unwrap();
    }

    #[test]
    fn locator_field_sizes_enforced() {
        let mut bad = sample_record().to_value();
        if let Value::Map(m) = &mut bad {
            m.retain(|(k, _)| *k != Value::Uint(13));
        }
        assert!(LocatorRecord::from_value(&bad).is_err());
        let mut short = sample_record();
        short.root_pk = vec![0xdd; 2048];
        assert!(LocatorRecord::from_value(&short.to_value()).is_err());
    }

    #[test]
    fn account_id_checks_against_root_pk() {
        let mut lr = sample_record();
        let good = crate::crypto::account_id_from_pk_bytes(&lr.root_pk).unwrap();
        lr.account_id = good;
        assert!(lr.check_account_id().unwrap());
        lr.account_id[0] ^= 1;
        assert!(!lr.check_account_id().unwrap());
    }

    #[test]
    fn contact_token_binds_account_and_salt() {
        let a = [0x11u8; 48];
        let s1 = [0x22u8; 16];
        let s2 = [0x33u8; 16];
        let t = contact_token(&a, &s1);
        assert_eq!(t, contact_token(&a, &s1));
        assert_ne!(t, contact_token(&a, &s2));
        let mut b = a;
        b[0] ^= 1;
        assert_ne!(t, contact_token(&b, &s1));
        assert!(check_contact_token(&t, &a, &s1));
        assert!(!check_contact_token(&t, &a, &s2));
    }

    #[test]
    fn contact_code_is_64_fixed_bytes() {
        let c = ContactCode {
            token: [0x11; 32],
            salt: [0x22; 16],
            intro_secret: [0x33; 16],
        };
        let b = c.to_bytes();
        assert_eq!(b.len(), 64);
        assert_eq!(ContactCode::from_bytes(&b), c);
        assert_eq!(&b[..32], &[0x11; 32][..]);
        assert_eq!(&b[32..48], &[0x22; 16][..]);
        assert_eq!(&b[48..64], &[0x33; 16][..]);
    }

    #[test]
    fn intro_cap_is_deterministic_and_binds_the_secret() {
        let s = [0x42u8; 16];
        let c = intro_cap(&s);
        assert_eq!(c, intro_cap(&s));
        assert_ne!(c, intro_cap(&[0x43u8; 16]));
    }
}

fn hex_full(b: &[u8]) -> String {
    const LUT: &[u8] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(LUT[(x >> 4) as usize] as char);
        s.push(LUT[(x & 0x0f) as usize] as char);
    }
    s
}
