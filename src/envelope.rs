//! The universal SPT envelope (specification §9), mirroring the Go
//! `envelope` package: a COSE_Sign1 over a deterministic-CBOR outer map
//! with fixed integer labels 0..13. Strict decode: unknown labels, wrong
//! types, and presence-rule violations are rejected.

use crate::cbor::{self, Value};
use crate::cose::{self, Sign1};
use crate::crypto::{self, SignKey, VerifyKey};
use crate::{Result, bail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Class {
    ControlRequest = 1,
    ControlResponse = 2,
    PeerMessage = 3,
    DeliveryAcknowledgement = 4,
    AttachmentControl = 5,
    CallSignal = 6,
    FederationControl = 7,
    PresenceControl = 8,
}

impl Class {
    pub fn from_u64(v: u64) -> Result<Self> {
        Ok(match v {
            1 => Class::ControlRequest,
            2 => Class::ControlResponse,
            3 => Class::PeerMessage,
            4 => Class::DeliveryAcknowledgement,
            5 => Class::AttachmentControl,
            6 => Class::CallSignal,
            7 => Class::FederationControl,
            8 => Class::PresenceControl,
            _ => bail!("envelope: invalid class {v}"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub class: Class,
    pub message_id: Vec<u8>,
    pub request_id: Option<Vec<u8>>,
    pub sender_account_id: Option<Vec<u8>>,
    pub sender_device_id: Option<Vec<u8>>,
    pub sender_server_id: Option<Vec<u8>>,
    pub recipient_account_id: Option<Vec<u8>>,
    pub recipient_device_id: Option<Vec<u8>>,
    pub recipient_server_id: Option<Vec<u8>>,
    pub sequence: Option<u64>,
    pub created_at: u64,
    pub expires_at: u64,
    pub cms: Vec<u8>,
}

fn len_is(v: &Option<Vec<u8>>, n: usize) -> bool {
    v.as_ref().is_none_or(|b| b.len() == n)
}

impl Envelope {
    pub fn validate(&self) -> Result<()> {
        if self.message_id.len() != 16 {
            bail!("envelope: message_id must be 16 octets");
        }
        if !len_is(&self.request_id, 16) {
            bail!("envelope: request_id must be 16 octets");
        }
        if self.expires_at <= self.created_at {
            bail!("envelope: expires_at must be after created_at");
        }
        let device = self.sender_account_id.is_some() || self.sender_device_id.is_some();
        let server = self.sender_server_id.is_some();
        if device == server {
            bail!("envelope: exactly one sender principal form must be present");
        }
        // A partial device sender (account without device or the reverse),
        // or a server sender carrying stray device labels, must not pass.
        if device && !(self.sender_account_id.is_some() && self.sender_device_id.is_some()) {
            bail!("envelope: a device sender requires both account and device IDs");
        }
        if device && (!len_is(&self.sender_account_id, 48) || !len_is(&self.sender_device_id, 16)) {
            bail!("envelope: device sender fields have wrong length");
        }
        if server && !len_is(&self.sender_server_id, 48) {
            bail!("envelope: sender_server_id must be 48 octets");
        }
        if self.recipient_account_id.is_none()
            && self.recipient_device_id.is_none()
            && self.recipient_server_id.is_none()
        {
            bail!("envelope: a recipient tuple must be present");
        }
        if !len_is(&self.recipient_account_id, 48)
            || !len_is(&self.recipient_device_id, 16)
            || !len_is(&self.recipient_server_id, 48)
        {
            bail!("envelope: recipient fields have wrong length");
        }
        if self.recipient_device_id.is_some() && self.recipient_account_id.is_none() {
            bail!("envelope: recipient device requires the recipient account");
        }
        if self.cms.is_empty() {
            bail!("envelope: cms_der must be present");
        }
        Ok(())
    }

    fn to_value(&self) -> Result<Value> {
        self.validate()?;
        let mut p = vec![
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(1), Value::Uint(self.class as u64)),
            (Value::Uint(2), Value::Bytes(self.message_id.clone())),
            (Value::Uint(11), Value::Uint(self.created_at)),
            (Value::Uint(12), Value::Uint(self.expires_at)),
            (Value::Uint(13), Value::Bytes(self.cms.clone())),
        ];
        let opt = [
            (3u64, &self.request_id),
            (4, &self.sender_account_id),
            (5, &self.sender_device_id),
            (6, &self.sender_server_id),
            (7, &self.recipient_account_id),
            (8, &self.recipient_device_id),
            (9, &self.recipient_server_id),
        ];
        for (label, v) in opt {
            if let Some(b) = v {
                p.push((Value::Uint(label), Value::Bytes(b.clone())));
            }
        }
        if let Some(s) = self.sequence {
            p.push((Value::Uint(10), Value::Uint(s)));
        }
        Ok(Value::Map(p))
    }
}

/// Signs the envelope (whose `cms` is already encrypted to the intended
/// recipient) with the sender key. kid = SHA-384 of the signer SPKI.
pub fn build(env: &Envelope, sk: &SignKey) -> Result<Vec<u8>> {
    let payload = cbor::encode(&env.to_value()?)?;
    let kid = crypto::fingerprint(&crypto::mldsa_spki(sk));
    cose::sign(
        sk,
        &kid,
        &payload,
        crypto::EXTERNAL_AAD.as_bytes(),
        crypto::CONTENT_TYPE,
    )
}

/// Parses without verifying; call [`verify`] once the sender key is known.
pub fn open(blob: &[u8]) -> Result<(Envelope, Sign1)> {
    let s1 = cose::parse(blob)?;
    let v = cbor::decode(&s1.payload)?;
    let mut env = Envelope {
        class: Class::ControlRequest,
        message_id: vec![],
        request_id: None,
        sender_account_id: None,
        sender_device_id: None,
        sender_server_id: None,
        recipient_account_id: None,
        recipient_device_id: None,
        recipient_server_id: None,
        sequence: None,
        created_at: 0,
        expires_at: 0,
        cms: vec![],
    };
    let mut have_class = false;
    let mut have_version = false;
    for (k, val) in cbor::as_map(&v)? {
        let label = cbor::as_uint(k)
            .map_err(|_| crate::Error::new("envelope: map labels must be unsigned"))?;
        let bytes = || cbor::as_bytes(val).map(|b| b.to_vec());
        match label {
            0 => {
                if cbor::as_uint(val)? != 1 {
                    bail!("envelope: unsupported protocol version");
                }
                have_version = true;
            }
            1 => {
                env.class = Class::from_u64(cbor::as_uint(val)?)?;
                have_class = true;
            }
            2 => env.message_id = bytes()?,
            3 => env.request_id = Some(bytes()?),
            4 => env.sender_account_id = Some(bytes()?),
            5 => env.sender_device_id = Some(bytes()?),
            6 => env.sender_server_id = Some(bytes()?),
            7 => env.recipient_account_id = Some(bytes()?),
            8 => env.recipient_device_id = Some(bytes()?),
            9 => env.recipient_server_id = Some(bytes()?),
            10 => env.sequence = Some(cbor::as_uint(val)?),
            11 => env.created_at = cbor::as_uint(val)?,
            12 => env.expires_at = cbor::as_uint(val)?,
            13 => env.cms = bytes()?,
            other => bail!("envelope: unknown outer label {other}"),
        }
    }
    if !have_version || !have_class {
        bail!("envelope: version and class are required");
    }
    env.validate()?;
    Ok((env, s1))
}

pub fn verify(s1: &Sign1, pk: &VerifyKey) -> Result<()> {
    s1.verify(pk, crypto::EXTERNAL_AAD.as_bytes(), crypto::CONTENT_TYPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_open_verify() {
        let sk = crypto::mldsa_from_seed(&crypto::random_vec(32).unwrap()).unwrap();
        let env = Envelope {
            class: Class::PeerMessage,
            message_id: vec![1; 16],
            request_id: None,
            sender_account_id: Some(vec![7; 48]),
            sender_device_id: Some(vec![2; 16]),
            sender_server_id: None,
            recipient_account_id: Some(vec![9; 48]),
            recipient_device_id: Some(vec![3; 16]),
            recipient_server_id: None,
            sequence: None,
            created_at: 1000,
            expires_at: 1600,
            cms: b"cms".to_vec(),
        };
        let blob = build(&env, &sk).unwrap();
        let (back, s1) = open(&blob).unwrap();
        assert_eq!(back, env);
        let pk = crypto::parse_mldsa_spki(&crypto::mldsa_spki(&sk)).unwrap();
        verify(&s1, &pk).unwrap();

        let mut dual = env.clone();
        dual.sender_server_id = Some(vec![5; 48]);
        assert!(build(&dual, &sk).is_err());
    }
}

#[cfg(test)]
mod principal_form_tests {
    use super::*;
    use crate::crypto;

    fn base() -> Envelope {
        Envelope {
            class: Class::PeerMessage,
            message_id: vec![0u8; 16],
            request_id: None,
            sender_account_id: None,
            sender_device_id: None,
            sender_server_id: None,
            recipient_account_id: Some(vec![1u8; 48]),
            recipient_device_id: None,
            recipient_server_id: None,
            sequence: None,
            created_at: 1000,
            expires_at: 2000,
            cms: vec![1, 2, 3],
        }
    }

    #[test]
    fn partial_and_mixed_sender_principals_are_rejected() {
        // Account ID without a device ID is not a sender form.
        let mut e = base();
        e.sender_account_id = Some(vec![2u8; 48]);
        assert!(e.validate().is_err());
        // Device ID without an account ID is not a sender form.
        let mut e = base();
        e.sender_device_id = Some(vec![3u8; 16]);
        assert!(e.validate().is_err());
        // A server sender must not carry stray device-principal labels.
        let mut e = base();
        e.sender_account_id = Some(vec![2u8; 48]);
        e.sender_server_id = Some(vec![4u8; 48]);
        assert!(e.validate().is_err());
        // A complete device sender remains valid.
        let mut e = base();
        e.sender_account_id = Some(vec![2u8; 48]);
        e.sender_device_id = Some(vec![3u8; 16]);
        assert!(e.validate().is_ok());
        // Recipient forms: account(+device) and account(+server) are both
        // legitimate — the latter names an account hosted at another relay.
        let mut e = base();
        e.recipient_server_id = Some(vec![4u8; 48]);
        assert!(e.validate().is_err());
    }

    #[test]
    fn round_trip_preserves_principal_forms() {
        let sk = crypto::mldsa_from_seed(&[7u8; 32]).unwrap();
        for sender in [
            (Some(vec![2u8; 48]), Some(vec![3u8; 16]), None),
            (None, None, Some(vec![4u8; 48])),
        ] {
            let mut e = base();
            e.sender_account_id = sender.0.clone();
            e.sender_device_id = sender.1.clone();
            e.sender_server_id = sender.2.clone();
            let blob = build(&e, &sk).unwrap();
            let (back, _) = open(&blob).unwrap();
            assert_eq!(back.sender_account_id, sender.0);
            assert_eq!(back.sender_device_id, sender.1);
            assert_eq!(back.sender_server_id, sender.2);
        }
    }
}
