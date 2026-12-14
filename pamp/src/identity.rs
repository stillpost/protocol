//! Identity, roster, revocation and succession (cddl/identity.cddl; core
//! and devices drafts). Every decoder is strict: closed maps, exact
//! sizes, CDDL choices checked.

use crate::HybridKemPk;
use crate::cbor::{MapReader, Value, decode, encode};
use crate::crypto::{DEVICE_SIG_PK_SIZE, HYBRID_SIG_SIZE};
use crate::custody::RootCustody;
use crate::{Error, Result};

/// identity.cddl `device-role`: `primary: 1, secondary: 2`.
pub mod device_role {
    pub const PRIMARY: u64 = 1;
    pub const SECONDARY: u64 = 2;
    pub const ALL: &[u64] = &[PRIMARY, SECONDARY];
}

/// identity.cddl `device-status`: `active: 1, retired: 2, revoked: 3`.
pub mod device_status {
    pub const ACTIVE: u64 = 1;
    pub const RETIRED: u64 = 2;
    pub const REVOKED: u64 = 3;
    pub const ALL: &[u64] = &[ACTIVE, RETIRED, REVOKED];
}

/// identity.cddl `revocation-flavour`: `retired: 1, compromised: 2`.
pub mod revocation_flavour {
    pub const RETIRED: u64 = 1;
    pub const COMPROMISED: u64 = 2;
    pub const ALL: &[u64] = &[RETIRED, COMPROMISED];
}

/// The roster signer field: 0 = the root key, 1 = a roster device.
pub mod roster_signer {
    pub const ROOT: u64 = 0;
    pub const DEVICE: u64 = 1;
    pub const ALL: &[u64] = &[ROOT, DEVICE];
}

/// identity.cddl `device-entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub device_id: [u8; 16],
    /// 2: the device's hybrid signature key (`hybrid-sig-pk`, 2649
    /// bytes).
    pub sig_pk: Vec<u8>,
    pub kem_pk: HybridKemPk,
    pub lease_start: u64,
    pub lease_end: u64,
    /// 6: [`device_role`].
    pub role: u64,
    /// 7: [`device_status`].
    pub status: u64,
}

impl DeviceEntry {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.sig_pk.clone())),
            (Value::Uint(3), self.kem_pk.to_value()),
            (Value::Uint(4), Value::Uint(self.lease_start)),
            (Value::Uint(5), Value::Uint(self.lease_end)),
            (Value::Uint(6), Value::Uint(self.role)),
            (Value::Uint(7), Value::Uint(self.status)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "device-entry")?;
        let out = DeviceEntry {
            device_id: r.fixed(1)?,
            sig_pk: r.sized(2, DEVICE_SIG_PK_SIZE)?,
            kem_pk: HybridKemPk::from_value(r.req(3)?)?,
            lease_start: r.uint(4)?,
            lease_end: r.uint(5)?,
            role: r.choice(6, device_role::ALL)?,
            status: r.choice(7, device_status::ALL)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// identity.cddl `roster`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub account_id: [u8; 48],
    pub version: u64,
    /// 3: `[1* device-entry]`, never empty.
    pub devices: Vec<DeviceEntry>,
    /// 4: the signature by the signer named in field 5 (4741 bytes).
    pub root_sig: Vec<u8>,
    /// 5: [`roster_signer`].
    pub signer: u64,
    /// 6: the signing device, present exactly when `signer` is 1.
    pub signer_device: Option<[u8; 16]>,
    /// 7: the threshold custody declaration, when the account is under
    /// custody (threshold draft).
    pub custody: Option<RootCustody>,
}

impl Roster {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Uint(self.version)),
            (
                Value::Uint(3),
                Value::Array(self.devices.iter().map(|d| d.to_value()).collect()),
            ),
            (Value::Uint(4), Value::Bytes(self.root_sig.clone())),
            (Value::Uint(5), Value::Uint(self.signer)),
        ];
        if let Some(d) = self.signer_device {
            fields.push((Value::Uint(6), Value::Bytes(d.to_vec())));
        }
        if let Some(c) = &self.custody {
            fields.push((Value::Uint(7), c.to_value()));
        }
        Value::Map(fields)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "roster")?;
        let account_id = r.fixed(1)?;
        let version = r.uint(2)?;
        let devices = r
            .array(3)?
            .iter()
            .map(DeviceEntry::from_value)
            .collect::<Result<Vec<_>>>()?;
        // The signature is checked for size only when present in full:
        // an unsigned roster (empty field 4) is what the signer signs.
        let root_sig = r.bytes(4)?.to_vec();
        let signer = r.choice(5, roster_signer::ALL)?;
        let signer_device = r.opt_fixed(6)?;
        let custody = r.opt(7).map(RootCustody::from_value).transpose()?;
        r.finish()?;
        let out = Roster {
            account_id,
            version,
            devices,
            root_sig,
            signer,
            signer_device,
            custody,
        };
        out.check_shape()?;
        Ok(out)
    }

    /// The structural rules of the CDDL and the core draft: at least one
    /// device, field 6 exactly when the signer is a device, and a
    /// signature that is either absent (the signing input) or exactly
    /// 4741 bytes.
    pub fn check_shape(&self) -> Result<()> {
        if self.devices.is_empty() {
            return Err(Error::new("roster: a roster lists at least one device"));
        }
        match (self.signer, self.signer_device) {
            (roster_signer::ROOT, None) | (roster_signer::DEVICE, Some(_)) => {}
            _ => {
                return Err(Error::new(
                    "roster: field 6 is present exactly when the signer is a device",
                ));
            }
        }
        if !self.root_sig.is_empty() && self.root_sig.len() != HYBRID_SIG_SIZE {
            return Err(Error::new("roster: a signature is 4741 bytes"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

impl Roster {
    /// The bytes a roster signature covers: the roster with field 4
    /// empty.
    pub fn signing_input(&self) -> Result<Vec<u8>> {
        let mut unsigned = self.clone();
        unsigned.root_sig.clear();
        unsigned.encode()
    }

    /// Signs as a device of the account (signer 1, field 6 the device),
    /// under the signer rules of the devices draft.
    pub fn sign_by_device(
        &mut self,
        device_id: [u8; 16],
        sk: &crate::crypto::DeviceSigSecretKey,
    ) -> Result<()> {
        self.signer = roster_signer::DEVICE;
        self.signer_device = Some(device_id);
        self.root_sig = Vec::new();
        self.root_sig = crate::crypto::device_sign(sk, &self.signing_input()?);
        Ok(())
    }
}

/// Verifies a roster through its chain (pinned for -01): the first
/// roster (the chain's first, or `current` when the chain is empty) is
/// root-signed; every later one names the same account, has a higher
/// version, and is signed by the root or by a device active in the
/// roster before it. The device that signed `current` must also hold a
/// lease covering `now`: intermediate signers only had to be current
/// when they signed, which the next roster's acceptance already shows.
pub fn verify_roster_chain(
    root: &crate::crypto::RootPublicKey,
    chain: &[Roster],
    current: &Roster,
    now: u64,
) -> Result<()> {
    if chain.len() > crate::locator::MAX_ROSTER_CHAIN {
        return Err(Error::new("the roster chain is too long"));
    }
    let all: Vec<&Roster> = chain.iter().chain(std::iter::once(current)).collect();
    let first = all[0];
    if first.signer != roster_signer::ROOT {
        return Err(Error::new("the roster chain does not start at a root-signed roster"));
    }
    crate::crypto::root_verify(root, &first.signing_input()?, &first.root_sig)
        .map_err(|_| Error::new("the roster signature does not verify"))?;
    for pair in all.windows(2) {
        let (prev, next) = (pair[0], pair[1]);
        if next.account_id != prev.account_id {
            return Err(Error::new("the roster chain changes account"));
        }
        if next.version <= prev.version {
            return Err(Error::new("the roster chain does not advance"));
        }
        match (next.signer, next.signer_device) {
            (roster_signer::ROOT, None) => {
                crate::crypto::root_verify(root, &next.signing_input()?, &next.root_sig)
                    .map_err(|_| Error::new("a roster signature does not verify"))?;
            }
            (roster_signer::DEVICE, Some(dev)) => {
                let entry = prev
                    .devices
                    .iter()
                    .find(|e| e.device_id == dev && e.status == device_status::ACTIVE)
                    .ok_or_else(|| {
                        Error::new("a roster's signing device is not active in the roster before it")
                    })?;
                if std::ptr::eq(next, current)
                    && (now < entry.lease_start || (entry.lease_end != 0 && now > entry.lease_end))
                {
                    return Err(Error::new("the roster's signing device's lease has lapsed"));
                }
                let pk = crate::crypto::DeviceSigPublicKey::from_bytes(&entry.sig_pk)?;
                crate::crypto::device_verify(&pk, &next.signing_input()?, &next.root_sig)
                    .map_err(|_| Error::new("a device roster signature does not verify"))?;
            }
            _ => return Err(Error::new("a malformed roster signer")),
        }
    }
    Ok(())
}

/// identity.cddl `one-time-kem`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeKem {
    pub key_id: u64,
    pub kem_pk: HybridKemPk,
}

impl OneTimeKem {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.key_id)),
            (Value::Uint(2), self.kem_pk.to_value()),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "one-time-kem")?;
        let out = OneTimeKem {
            key_id: r.uint(1)?,
            kem_pk: HybridKemPk::from_value(r.req(2)?)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// identity.cddl `intro-key`: the intro KEM key and the one-time
/// prekey spool, which may be empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroKey {
    pub intro_kem_pk: HybridKemPk,
    pub one_time: Vec<OneTimeKem>,
}

impl IntroKey {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.intro_kem_pk.to_value()),
            (
                Value::Uint(2),
                Value::Array(self.one_time.iter().map(|o| o.to_value()).collect()),
            ),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "intro-key")?;
        let out = IntroKey {
            intro_kem_pk: HybridKemPk::from_value(r.req(1)?)?,
            one_time: r
                .array(2)?
                .iter()
                .map(OneTimeKem::from_value)
                .collect::<Result<Vec<_>>>()?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// identity.cddl `revocation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub account_id: [u8; 48],
    pub device_id: [u8; 16],
    /// 3: [`revocation_flavour`].
    pub flavour: u64,
    pub roster_version: u64,
    /// 5: the signature by a current device or the root (4741 bytes;
    /// empty while it is being signed).
    pub sig: Vec<u8>,
    /// 6: remote wipe requested, for a compromised device only.
    pub remote_wipe: bool,
}

impl Revocation {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.account_id.to_vec())),
            (Value::Uint(2), Value::Bytes(self.device_id.to_vec())),
            (Value::Uint(3), Value::Uint(self.flavour)),
            (Value::Uint(4), Value::Uint(self.roster_version)),
            (Value::Uint(5), Value::Bytes(self.sig.clone())),
            (Value::Uint(6), Value::Bool(self.remote_wipe)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "revocation")?;
        let out = Revocation {
            account_id: r.fixed(1)?,
            device_id: r.fixed(2)?,
            flavour: r.choice(3, revocation_flavour::ALL)?,
            roster_version: r.uint(4)?,
            sig: r.bytes(5)?.to_vec(),
            remote_wipe: r.bool(6)?,
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }

    /// A remote wipe is requested only for a compromised device, and a
    /// signature is empty (the signing input) or 4741 bytes.
    pub fn check_shape(&self) -> Result<()> {
        if self.remote_wipe && self.flavour != revocation_flavour::COMPROMISED {
            return Err(Error::new(
                "revocation: remote wipe is for a compromised device only",
            ));
        }
        if !self.sig.is_empty() && self.sig.len() != HYBRID_SIG_SIZE {
            return Err(Error::new("revocation: a signature is 4741 bytes"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check_shape()?;
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

/// identity.cddl `succession-statement`: the signature in field 3 is by
/// the old 1.x root key, so its length is that key type's, not the
/// hybrid suite's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessionStatement {
    pub old_account: [u8; 48],
    pub new_account: [u8; 48],
    pub sig: Vec<u8>,
    pub issued_at: u64,
}

impl SuccessionStatement {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.old_account.to_vec())),
            (Value::Uint(2), Value::Bytes(self.new_account.to_vec())),
            (Value::Uint(3), Value::Bytes(self.sig.clone())),
            (Value::Uint(4), Value::Uint(self.issued_at)),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "succession-statement")?;
        let out = SuccessionStatement {
            old_account: r.fixed(1)?,
            new_account: r.fixed(2)?,
            sig: r.bytes(3)?.to_vec(),
            issued_at: r.uint(4)?,
        };
        r.finish()?;
        Ok(out)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(&self.to_value())
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        Self::from_value(&decode(data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kem() -> HybridKemPk {
        HybridKemPk {
            pk_x: [0x44; 56],
            pk_ml: vec![0x44; 1568],
        }
    }

    fn entry() -> DeviceEntry {
        DeviceEntry {
            device_id: [0x22; 16],
            sig_pk: vec![0x33; DEVICE_SIG_PK_SIZE],
            kem_pk: kem(),
            lease_start: 100,
            lease_end: 200,
            role: device_role::PRIMARY,
            status: device_status::ACTIVE,
        }
    }

    fn roster() -> Roster {
        Roster {
            account_id: [0x11; 48],
            version: 3,
            devices: vec![entry()],
            root_sig: vec![0x55; HYBRID_SIG_SIZE],
            signer: roster_signer::ROOT,
            signer_device: None,
            custody: None,
        }
    }

    fn add_field(v: &mut Value, k: u64) {
        if let Value::Map(m) = v {
            m.push((Value::Uint(k), Value::Uint(0)));
        }
    }

    #[test]
    fn roster_roundtrip() {
        let r = roster();
        assert_eq!(r, Roster::decode(&r.encode().unwrap()).unwrap());
        let mut dev = roster();
        dev.signer = roster_signer::DEVICE;
        dev.signer_device = Some([0x22; 16]);
        assert_eq!(dev, Roster::decode(&dev.encode().unwrap()).unwrap());
    }

    #[test]
    fn roster_rules_are_enforced() {
        let mut empty = roster();
        empty.devices.clear();
        assert!(Roster::from_value(&empty.to_value()).is_err());
        let mut no_device = roster();
        no_device.signer = roster_signer::DEVICE;
        assert!(Roster::from_value(&no_device.to_value()).is_err());
        let mut stray = roster();
        stray.signer_device = Some([1; 16]);
        assert!(Roster::from_value(&stray.to_value()).is_err());
        let mut bad_signer = roster().to_value();
        if let Value::Map(m) = &mut bad_signer {
            for (k, v) in m.iter_mut() {
                if *k == Value::Uint(5) {
                    *v = Value::Uint(2);
                }
            }
        }
        assert!(Roster::from_value(&bad_signer).is_err());
        let mut short_sig = roster();
        short_sig.root_sig = vec![0; 64];
        assert!(Roster::from_value(&short_sig.to_value()).is_err());
        let mut extra = roster().to_value();
        add_field(&mut extra, 8);
        assert!(Roster::from_value(&extra).is_err());
    }

    #[test]
    fn device_entry_choices_and_sizes() {
        let mut e = entry();
        e.role = 3;
        assert!(DeviceEntry::from_value(&e.to_value()).is_err());
        let mut e = entry();
        e.status = 4;
        assert!(DeviceEntry::from_value(&e.to_value()).is_err());
        let mut e = entry();
        e.sig_pk = vec![0; 64];
        assert!(DeviceEntry::from_value(&e.to_value()).is_err());
        let mut e = entry();
        e.kem_pk.pk_ml = vec![0; 100];
        assert!(DeviceEntry::from_value(&e.to_value()).is_err());
    }

    #[test]
    fn revocation_roundtrip_and_rules() {
        let r = Revocation {
            account_id: [0x11; 48],
            device_id: [0x22; 16],
            flavour: revocation_flavour::COMPROMISED,
            roster_version: 4,
            sig: vec![0x33; HYBRID_SIG_SIZE],
            remote_wipe: true,
        };
        let b = r.encode().unwrap();
        assert_eq!(r, Revocation::decode(&b).unwrap());
        // Field 6 is a CBOR bool on the wire (0xf5), not an integer.
        assert!(b.windows(2).any(|w| w == [0x06, 0xf5]));
        let mut retired = r.clone();
        retired.flavour = revocation_flavour::RETIRED;
        assert!(
            retired.encode().is_err(),
            "no remote wipe for a retired device"
        );
        retired.remote_wipe = false;
        assert!(Revocation::decode(&retired.encode().unwrap()).is_ok());
        let mut as_int = r.to_value();
        if let Value::Map(m) = &mut as_int {
            for (k, v) in m.iter_mut() {
                if *k == Value::Uint(6) {
                    *v = Value::Uint(1);
                }
            }
        }
        assert!(
            Revocation::from_value(&as_int).is_err(),
            "an integer is not a bool"
        );
    }

    #[test]
    fn succession_roundtrip() {
        let s = SuccessionStatement {
            old_account: [0x11; 48],
            new_account: [0x22; 48],
            sig: vec![0x33; 64],
            issued_at: 1700000000,
        };
        assert_eq!(
            s,
            SuccessionStatement::decode(&s.encode().unwrap()).unwrap()
        );
    }

    #[test]
    fn intro_key_roundtrip() {
        let ik = IntroKey {
            intro_kem_pk: kem(),
            one_time: vec![OneTimeKem {
                key_id: 7,
                kem_pk: kem(),
            }],
        };
        let b = encode(&ik.to_value()).unwrap();
        assert_eq!(ik, IntroKey::from_value(&decode(&b).unwrap()).unwrap());
        let mut extra = ik.to_value();
        add_field(&mut extra, 3);
        assert!(IntroKey::from_value(&extra).is_err());
    }
}
