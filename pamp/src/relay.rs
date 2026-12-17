//! Relay operations (cddl/relay.cddl) and the request and response maps
//! of envelope.cddl. Every decoder is strict: closed maps, exact sizes,
//! CDDL choices checked.

use crate::cbor::{MapReader, Value, decode, encode};
use crate::crypto::HYBRID_SIG_SIZE;
use crate::envelope::Envelope;
use crate::{Error, Result};

/// envelope.cddl `delivery-capability`: `bytes .size 32`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryCapability(pub [u8; 32]);

/// relay.cddl `relay-op`.
pub mod relay_op {
    pub const DEPOSIT: u64 = 1;
    pub const FETCH: u64 = 2;
    pub const ACK: u64 = 3;
    pub const CAPABILITY_ISSUE: u64 = 4;
    pub const CAPABILITY_REVOKE: u64 = 5;
    pub const LOCATOR_GET: u64 = 6;
    pub const LOCATOR_RESOLVE: u64 = 7;
    pub const LOCATOR_PUBLISH: u64 = 8;
    pub const PREKEY_COUNT: u64 = 9;
    pub const MAILBOX_DELETE: u64 = 10;
    pub const PUSH_SUBSCRIBE: u64 = 11;
    /// onion document.
    pub const ONION_FORWARD: u64 = 12;
}

/// relay.cddl `relay-error-code`.
pub mod error_code {
    pub const CAPABILITY_MISSING: u64 = 1;
    pub const CAPABILITY_INVALID: u64 = 2;
    pub const CAPABILITY_EXPIRED: u64 = 3;
    pub const SIZE_MISMATCH: u64 = 4;
    pub const MAILBOX_UNKNOWN: u64 = 5;
    pub const RATE_LIMITED: u64 = 6;
    pub const PROOF_INVALID: u64 = 7;
    pub const VERSION_STALE: u64 = 8;
    pub const NOT_FOUND: u64 = 9;
    pub const INTERNAL: u64 = 10;
    pub const VERSION_UNSUPPORTED: u64 = 11;
    pub const UNSUPPORTED_MEDIA_TYPE: u64 = 12;
}

/// envelope.cddl `failure-reason`.
pub mod failure_reason {
    pub const TTL_EXPIRED: u64 = 1;
    pub const MAILBOX_FULL: u64 = 2;
    pub const CAPABILITY_REVOKED: u64 = 3;
    pub const UNKNOWN_MAILBOX: u64 = 4;
    pub const ALL: &[u64] = &[
        TTL_EXPIRED,
        MAILBOX_FULL,
        CAPABILITY_REVOKED,
        UNKNOWN_MAILBOX,
    ];
}

/// Capability scopes (envelope.cddl `capability-issue-request` field 3).
pub mod scope {
    pub const DEPOSIT: u64 = 1;
    pub const DEVICE: u64 = 2;
    pub const HOP: u64 = 3;
    pub const ALL: &[u64] = &[DEPOSIT, DEVICE, HOP];
}

fn push_cap(m: &mut Vec<(Value, Value)>, key: u64, cap: &Option<[u8; 32]>) {
    if let Some(c) = cap {
        m.push((Value::Uint(key), Value::Bytes(c.to_vec())));
    }
}

/// envelope.cddl `deposit-request`. The capability (field 2) is omitted
/// in the HTTPS binding, which carries it in the Authorization header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositRequest {
    pub mailbox_token: [u8; 32],
    pub capability: Option<[u8; 32]>,
    pub envelope: Envelope,
}

impl DepositRequest {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        push_cap(&mut m, 2, &self.capability);
        m.push((Value::Uint(3), self.envelope.to_value()));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "deposit-request")?;
        let out = DepositRequest {
            mailbox_token: r.fixed(1)?,
            capability: r.opt_fixed(2)?,
            envelope: Envelope::from_value(r.req(3)?)?,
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

/// envelope.cddl `fetch-request`: field 3 is the cursor (0 = from the
/// start).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub mailbox_token: [u8; 32],
    pub capability: Option<[u8; 32]>,
    pub from_counter: u64,
}

impl FetchRequest {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        push_cap(&mut m, 2, &self.capability);
        m.push((Value::Uint(3), Value::Uint(self.from_counter)));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "fetch-request")?;
        let out = FetchRequest {
            mailbox_token: r.fixed(1)?,
            capability: r.opt_fixed(2)?,
            from_counter: r.uint(3)?,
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

/// envelope.cddl `ack-request`: field 3 is the sequence number
/// acknowledged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub mailbox_token: [u8; 32],
    pub capability: Option<[u8; 32]>,
    pub seq: u64,
}

impl Ack {
    pub fn to_value(&self) -> Value {
        let mut m = vec![(Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec()))];
        push_cap(&mut m, 2, &self.capability);
        m.push((Value::Uint(3), Value::Uint(self.seq)));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "ack-request")?;
        let out = Ack {
            mailbox_token: r.fixed(1)?,
            capability: r.opt_fixed(2)?,
            seq: r.uint(3)?,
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

/// envelope.cddl `mailbox-delete-request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxDeleteRequest {
    pub capability: Option<[u8; 32]>,
    pub mailbox_token: [u8; 32],
}

impl MailboxDeleteRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        push_cap(&mut m, 1, &self.capability);
        m.push((Value::Uint(2), Value::Bytes(self.mailbox_token.to_vec())));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "mailbox-delete-request")?;
        let out = MailboxDeleteRequest {
            capability: r.opt_fixed(1)?,
            mailbox_token: r.fixed(2)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `capability-issue-request`. Scopes 1 (deposit) and 2
/// (device) name a mailbox token; scope 3 is the hop form, which carries
/// neither a device capability nor a token (relay draft,
/// "capability-issue"; onion draft).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityIssueRequest {
    pub capability: Option<[u8; 32]>,
    pub mailbox_token: Option<[u8; 32]>,
    pub scope: u64,
    /// Unix seconds; 0 = no expiry.
    pub expiry: u64,
    /// SHA-512 of the new capability, cut to 32.
    pub hash: [u8; 32],
}

impl CapabilityIssueRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        push_cap(&mut m, 1, &self.capability);
        push_cap(&mut m, 2, &self.mailbox_token);
        m.push((Value::Uint(3), Value::Uint(self.scope)));
        m.push((Value::Uint(4), Value::Uint(self.expiry)));
        m.push((Value::Uint(5), Value::Bytes(self.hash.to_vec())));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "capability-issue-request")?;
        let out = CapabilityIssueRequest {
            capability: r.opt_fixed(1)?,
            mailbox_token: r.opt_fixed(2)?,
            scope: r.choice(3, scope::ALL)?,
            expiry: r.uint(4)?,
            hash: r.fixed(5)?,
        };
        r.finish()?;
        out.check_shape()?;
        Ok(out)
    }
    /// The hop form carries no capability and no token; the other scopes
    /// name a mailbox token.
    pub fn check_shape(&self) -> Result<()> {
        match self.scope {
            scope::HOP if self.capability.is_some() || self.mailbox_token.is_some() => Err(
                Error::new("capability-issue-request: the hop form carries no capability or token"),
            ),
            scope::DEPOSIT | scope::DEVICE if self.mailbox_token.is_none() => Err(Error::new(
                "capability-issue-request: scopes 1 and 2 name a mailbox token",
            )),
            _ => Ok(()),
        }
    }
}

/// envelope.cddl `capability-revoke-request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityRevokeRequest {
    pub capability: Option<[u8; 32]>,
    /// 2: the capability to revoke.
    pub revoke: [u8; 32],
}

impl CapabilityRevokeRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        push_cap(&mut m, 1, &self.capability);
        m.push((Value::Uint(2), Value::Bytes(self.revoke.to_vec())));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "capability-revoke-request")?;
        let out = CapabilityRevokeRequest {
            capability: r.opt_fixed(1)?,
            revoke: r.fixed(2)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `prekey-count-request` (reserved in this revision: a
/// home answers `not_found`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyCountRequest {
    pub capability: Option<[u8; 32]>,
}

impl PrekeyCountRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        push_cap(&mut m, 1, &self.capability);
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "prekey-count-request")?;
        let out = PrekeyCountRequest {
            capability: r.opt_fixed(1)?,
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `prekey-count-response`: keys left in the spool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrekeyCountResponse {
    pub count: u64,
}

impl PrekeyCountResponse {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![(Value::Uint(1), Value::Uint(self.count))])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "prekey-count-response")?;
        let out = PrekeyCountResponse { count: r.uint(1)? };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `push-subscribe-request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushSubscribeRequest {
    pub capability: Option<[u8; 32]>,
    pub endpoint: String,
    pub keys: Vec<u8>,
}

impl PushSubscribeRequest {
    pub fn to_value(&self) -> Value {
        let mut m = Vec::new();
        push_cap(&mut m, 1, &self.capability);
        m.push((Value::Uint(2), Value::Text(self.endpoint.clone())));
        m.push((Value::Uint(3), Value::Bytes(self.keys.clone())));
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "push-subscribe-request")?;
        let out = PushSubscribeRequest {
            capability: r.opt_fixed(1)?,
            endpoint: r.text(2)?.to_string(),
            keys: r.bytes(3)?.to_vec(),
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `push-subscribe-response`: the wake-up token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushSubscribeResponse {
    pub wake_token: Vec<u8>,
}

impl PushSubscribeResponse {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![(
            Value::Uint(1),
            Value::Bytes(self.wake_token.clone()),
        )])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "push-subscribe-response")?;
        let out = PushSubscribeResponse {
            wake_token: r.bytes(1)?.to_vec(),
        };
        r.finish()?;
        Ok(out)
    }
}

/// envelope.cddl `failure-report`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureReport {
    pub mailbox_token: [u8; 32],
    pub counter: u64,
    /// 3: [`failure_reason`].
    pub reason: u64,
    /// 4: `hybrid-sig` (4741 bytes).
    pub sig: Vec<u8>,
}

impl FailureReport {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Bytes(self.mailbox_token.to_vec())),
            (Value::Uint(2), Value::Uint(self.counter)),
            (Value::Uint(3), Value::Uint(self.reason)),
            (Value::Uint(4), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "failure-report")?;
        let out = FailureReport {
            mailbox_token: r.fixed(1)?,
            counter: r.uint(2)?,
            reason: r.choice(3, failure_reason::ALL)?,
            sig: r.sized(4, HYBRID_SIG_SIZE)?,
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

/// relay.cddl `relay-error`: `{1: code, 2: title, 3: detail}`. The code
/// is from [`error_code`]; a later revision may add codes, so an unknown
/// one is carried, not rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayError {
    pub code: u64,
    pub title: String,
    pub detail: String,
}

impl RelayError {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.code)),
            (Value::Uint(2), Value::Text(self.title.clone())),
            (Value::Uint(3), Value::Text(self.detail.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "relay-error")?;
        let out = RelayError {
            code: r.uint(1)?,
            title: r.text(2)?.to_string(),
            detail: r.text(3)?.to_string(),
        };
        r.finish()?;
        Ok(out)
    }
}

/// The shaping levels of relay.cddl `bearer-capabilities` field 5.
pub mod shaping_level {
    pub const OFF: u64 = 0;
    pub const MINIMAL: u64 = 1;
    pub const REDUCED: u64 = 2;
    pub const FULL: u64 = 3;
    pub const ALL: &[u64] = &[OFF, MINIMAL, REDUCED, FULL];
}

/// relay.cddl `bearer-capabilities`. A rekey happens after
/// `rekey_messages` messages or `rekey_days` days, whichever comes first
/// (relay draft, "Capabilities").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BearerCapabilities {
    /// 1: max frame size in bytes, 0 = no limit.
    pub max_frame: u64,
    /// 2: supports resume.
    pub resume: bool,
    /// 3: supports push wake-up.
    pub push: bool,
    /// 4: rekey cadence: messages between rekeys.
    pub rekey_messages: u64,
    /// 5: [`shaping_level`].
    pub shaping_level: u64,
    /// 6: rekey cadence: most days between rekeys.
    pub rekey_days: Option<u64>,
}

impl BearerCapabilities {
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (Value::Uint(1), Value::Uint(self.max_frame)),
            (Value::Uint(2), Value::Bool(self.resume)),
            (Value::Uint(3), Value::Bool(self.push)),
            (Value::Uint(4), Value::Uint(self.rekey_messages)),
            (Value::Uint(5), Value::Uint(self.shaping_level)),
        ];
        if let Some(d) = self.rekey_days {
            m.push((Value::Uint(6), Value::Uint(d)));
        }
        Value::Map(m)
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "bearer-capabilities")?;
        let out = BearerCapabilities {
            max_frame: r.uint(1)?,
            resume: r.bool(2)?,
            push: r.bool(3)?,
            rekey_messages: r.uint(4)?,
            shaping_level: r.choice(5, shaping_level::ALL)?,
            rekey_days: r.opt_uint(6)?,
        };
        r.finish()?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Coercion visibility (relay draft, "Canary and seizure disclosure")
// ---------------------------------------------------------------------------

/// A statement a home signs: relay.cddl `canary` or `seizure-disclosure`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    /// relay.cddl `canary`: `{1: "pamp/canary/1", 2: time-bucket, ? 3:
    /// sequence, ? 4: previous}`, "as of this bucket no disclosure has
    /// been compelled".
    ///
    /// Fields 3 and 4 chain one canary to the one before it (pinned for
    /// -01): `sequence` counts from 1, and `previous` is the first 32
    /// bytes of SHA-512 over the previous signed statement's canonical
    /// encoding. They are absent in the first canary and in those of
    /// homes that do not chain, where `sequence` is 0. A client that has
    /// seen a chained canary refuses to go back to an unchained one, and
    /// checks that the next is exactly one step on from the last.
    Canary {
        bucket: u64,
        sequence: u64,
        previous: [u8; 32],
    },
    /// relay.cddl `seizure-disclosure`: `{1: "pamp/seizure/1", 2: [+
    /// mailbox-token], 3: time-bucket}`; burns the named mailboxes.
    Seizure { tokens: Vec<[u8; 32]>, bucket: u64 },
}

impl Statement {
    pub fn to_value(&self) -> Value {
        match self {
            Statement::Canary { bucket, sequence, previous } => {
                let mut m = vec![
                    (Value::Uint(1), Value::Text("pamp/canary/1".into())),
                    (Value::Uint(2), Value::Uint(*bucket)),
                ];
                if *sequence > 0 {
                    m.push((Value::Uint(3), Value::Uint(*sequence)));
                    m.push((Value::Uint(4), Value::Bytes(previous.to_vec())));
                }
                Value::Map(m)
            }
            Statement::Seizure { tokens, bucket } => Value::Map(vec![
                (Value::Uint(1), Value::Text("pamp/seizure/1".into())),
                (
                    Value::Uint(2),
                    Value::Array(tokens.iter().map(|t| Value::Bytes(t.to_vec())).collect()),
                ),
                (Value::Uint(3), Value::Uint(*bucket)),
            ]),
        }
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "statement")?;
        let out = match r.text(1)? {
            "pamp/canary/1" => {
                let bucket = r.uint(2)?;
                let sequence = r.opt_uint(3)?.unwrap_or(0);
                let previous = match r.opt_bytes(4)? {
                    Some(b) => crate::cbor::fixed_bytes::<32>(&Value::Bytes(b.to_vec()), "canary previous")?,
                    None => [0u8; 32],
                };
                Statement::Canary { bucket, sequence, previous }
            }
            "pamp/seizure/1" => {
                let tokens = r
                    .array(2)?
                    .iter()
                    .map(|t| crate::cbor::fixed_bytes::<32>(t, "seizure-disclosure token"))
                    .collect::<Result<Vec<_>>>()?;
                if tokens.is_empty() {
                    return Err(Error::new("seizure-disclosure: at least one token"));
                }
                Statement::Seizure {
                    tokens,
                    bucket: r.uint(3)?,
                }
            }
            other => return Err(Error::new(format!("statement: unknown label {other:?}"))),
        };
        r.finish()?;
        Ok(out)
    }
    /// The time bucket the statement covers.
    pub fn bucket(&self) -> u64 {
        match self {
            Statement::Canary { bucket, .. } | Statement::Seizure { bucket, .. } => *bucket,
        }
    }
}

/// relay.cddl `signed-statement`: `{1: canary / seizure-disclosure, 2:
/// hybrid-sig}`, the home's signature over the deterministic encoding
/// of field 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedStatement {
    pub statement: Statement,
    pub sig: Vec<u8>,
}

impl SignedStatement {
    pub fn sign(statement: Statement, home: &crate::crypto::RootSecretKey) -> Result<Self> {
        let sig = crate::crypto::root_sign(home, &encode(&statement.to_value())?);
        Ok(SignedStatement { statement, sig })
    }
    pub fn verify(&self, home: &crate::crypto::RootPublicKey) -> Result<()> {
        crate::crypto::root_verify(home, &encode(&self.statement.to_value())?, &self.sig)
    }
    /// The canary rule (relay draft): a client that pinned the home key
    /// treats a canary older than `deadline_buckets` (the profile
    /// deadline, 48 hours = 2880 buckets by default) as the home being
    /// dead or coerced, and refuses loudly and migrates.
    pub fn canary_is_current(&self, now_bucket: u64, deadline_buckets: u64) -> bool {
        matches!(self.statement, Statement::Canary { .. })
            && now_bucket.saturating_sub(self.statement.bucket()) <= deadline_buckets
    }
    /// The chain mark of a canary: its sequence and the first 32 bytes of
    /// SHA-512 over this signed statement's canonical encoding (what the
    /// next canary's field 4 commits to). `None` for an unchained canary
    /// or a seizure disclosure.
    pub fn canary_mark(&self) -> Option<(u64, [u8; 32])> {
        match self.statement {
            Statement::Canary { sequence, .. } if sequence > 0 => {
                let bytes = encode(&self.to_value()).ok()?;
                use sha2::{Digest, Sha512};
                let mut h = [0u8; 32];
                h.copy_from_slice(&Sha512::digest(&bytes)[..32]);
                Some((sequence, h))
            }
            _ => None,
        }
    }

    /// Checks a canary against the last mark this client kept for the
    /// home (relay draft, "Canary and seizure disclosure"; chained
    /// canaries pinned for -01): the chain only moves forward, by one
    /// step, and a chained canary is never replaced by an unchained one.
    pub fn canary_follows(&self, last: Option<(u64, [u8; 32])>) -> Result<()> {
        let Statement::Canary { sequence, previous, .. } = self.statement else {
            return Ok(());
        };
        let Some((last_seq, last_hash)) = last else {
            return Ok(());
        };
        if sequence == 0 {
            return Err(Error::new(
                "canary chain broken: a chained canary was replaced by an unchained one",
            ));
        }
        if sequence == last_seq {
            let mine = self.canary_mark().map(|m| m.1);
            if mine == Some(last_hash) {
                return Ok(());
            }
            return Err(Error::new(
                "canary fork: two canaries at the same sequence differ",
            ));
        }
        if sequence != last_seq + 1 || previous != last_hash {
            return Err(Error::new(format!(
                "canary chain broken: sequence {sequence} does not follow {last_seq}"
            )));
        }
        Ok(())
    }

    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), self.statement.to_value()),
            (Value::Uint(2), Value::Bytes(self.sig.clone())),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "signed-statement")?;
        let out = SignedStatement {
            statement: Statement::from_value(r.req(1)?)?,
            sig: r.sized(2, HYBRID_SIG_SIZE)?,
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

/// The default canary deadline: 7 days, in time buckets (relay draft,
/// "Parameters"; the draft leaves the deadline to the profile).
pub const CANARY_DEADLINE_BUCKETS: u64 = 7 * 24 * 60;

// ---------------------------------------------------------------------------
// Mailbox tokens (relay draft, "Mailbox token")
// ---------------------------------------------------------------------------

/// The `home-id` used on bearers with no home (envelope file, BLE,
/// LoRa): 32 zero bytes in the mailbox-token derivation.
/// (relay draft, "Mailbox token")
pub const ZERO_HOME_ID: [u8; 32] = [0u8; 32];

/// The side that fetches a mailbox, in the token derivation: its
/// account identifier, or, in a session between two devices of one
/// account, its device identifier, so each direction of a session has
/// its own tokens. (relay draft, "Mailbox token")
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecipientId {
    Account([u8; 48]),
    Device([u8; 16]),
}

impl RecipientId {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            RecipientId::Account(a) => a.as_slice(),
            RecipientId::Device(d) => d.as_slice(),
        }
    }
}

/// The epoch-0 mailbox key of a session:
/// `K_mbox(0) = HKDF-Expand(K_root, "pamp/mailbox/key/1", 32)`.
/// Every later epoch's key is 32 random bytes chosen by the recipient
/// and carried in a sealed epoch announcement (session module), so
/// mailbox keys heal with the session and both sides hold the same
/// key for an epoch whatever order messages arrive in.
/// (relay draft, "Mailbox token")
pub fn mailbox_key_epoch0(k_root: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    crate::hkdf_expand(k_root, b"pamp/mailbox/key/1", &mut out);
    out
}

/// A session mailbox token under the mailbox key in force for `epoch`:
/// `HKDF-Expand(K_mbox, "pamp/mailbox/1" || recipient-id || home-id ||
/// uint64(epoch), 32)`, with `epoch` as 8 bytes in network byte order.
/// The derivation is keyed by a session secret, so a home cannot
/// compute or test a token from account identifiers.
/// (relay draft, "Mailbox token")
///
/// `K_mbox` is 32 bytes, so this is the single-block case of
/// HKDF-Expand (RFC 5869): `T(1) = HMAC-SHA-512(K_mbox, info || 0x01)`,
/// cut to 32.
pub fn mailbox_token(
    k_mbox: &[u8; 32],
    recipient: &RecipientId,
    home_id: &[u8; 32],
    epoch: u64,
) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha512;
    let mut m = Hmac::<Sha512>::new_from_slice(k_mbox).expect("hmac accepts any key");
    m.update(b"pamp/mailbox/1");
    m.update(recipient.as_bytes());
    m.update(home_id);
    m.update(&epoch.to_be_bytes());
    m.update(&[1u8]);
    let out = m.finalize().into_bytes();
    let mut t = [0u8; 32];
    t.copy_from_slice(&out[..32]);
    t
}

/// The deposit acknowledgement: `{1: seq, 2: sig, 3: time-bucket}`.
/// `sig` is the home's composite signature over [`ack_input`]. It
/// returns the time bucket so the sender can rebuild the signed
/// input. A client that has not pinned a key for the home accepts an
/// empty `sig`; once it has pinned one, an empty `sig` is a pin break.
/// (relay draft, "deposit"; envelope.cddl `deposit-ack`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositAck {
    pub seq: u64,
    pub sig: Vec<u8>,
    pub time_bucket: u64,
}

impl DepositAck {
    pub fn to_value(&self) -> Value {
        Value::Map(vec![
            (Value::Uint(1), Value::Uint(self.seq)),
            (Value::Uint(2), Value::Bytes(self.sig.clone())),
            (Value::Uint(3), Value::Uint(self.time_bucket)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Self> {
        let mut r = MapReader::new(v, "deposit-ack")?;
        let out = DepositAck {
            seq: r.uint(1)?,
            sig: r.bytes(2)?.to_vec(),
            time_bucket: r.uint(3)?,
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

    fn envelope() -> Envelope {
        Envelope {
            mailbox_token: [0x33; 32],
            size_class: 2,
            time_class: 1,
            body: vec![0xaa],
        }
    }

    fn closed(mut v: Value, extra: u64) -> Value {
        if let Value::Map(m) = &mut v {
            m.push((Value::Uint(extra), Value::Uint(0)));
        }
        v
    }

    #[test]
    fn requests_roundtrip_with_and_without_capability() {
        for cap in [Some([0x22; 32]), None] {
            let d = DepositRequest {
                mailbox_token: [0x11; 32],
                capability: cap,
                envelope: envelope(),
            };
            assert_eq!(d, DepositRequest::decode(&d.encode().unwrap()).unwrap());
            let f = FetchRequest {
                mailbox_token: [0x44; 32],
                capability: cap,
                from_counter: 5,
            };
            assert_eq!(f, FetchRequest::decode(&f.encode().unwrap()).unwrap());
            let a = Ack {
                mailbox_token: [0x55; 32],
                capability: cap,
                seq: 9,
            };
            assert_eq!(a, Ack::decode(&a.encode().unwrap()).unwrap());
            let del = MailboxDeleteRequest {
                capability: cap,
                mailbox_token: [1; 32],
            };
            assert_eq!(
                del,
                MailboxDeleteRequest::from_value(&del.to_value()).unwrap()
            );
            let rev = CapabilityRevokeRequest {
                capability: cap,
                revoke: [2; 32],
            };
            assert_eq!(
                rev,
                CapabilityRevokeRequest::from_value(&rev.to_value()).unwrap()
            );
            let pc = PrekeyCountRequest { capability: cap };
            assert_eq!(pc, PrekeyCountRequest::from_value(&pc.to_value()).unwrap());
            let ps = PushSubscribeRequest {
                capability: cap,
                endpoint: "https://push.example/x".into(),
                keys: vec![9; 65],
            };
            assert_eq!(
                ps,
                PushSubscribeRequest::from_value(&ps.to_value()).unwrap()
            );
        }
        assert!(
            DepositRequest::from_value(&closed(
                DepositRequest {
                    mailbox_token: [0; 32],
                    capability: None,
                    envelope: envelope()
                }
                .to_value(),
                4
            ))
            .is_err()
        );
    }

    #[test]
    fn capability_issue_shapes() {
        let hop = CapabilityIssueRequest {
            capability: None,
            mailbox_token: None,
            scope: scope::HOP,
            expiry: 0,
            hash: [3; 32],
        };
        assert_eq!(
            hop,
            CapabilityIssueRequest::from_value(&hop.to_value()).unwrap()
        );
        let mut bad_hop = hop.clone();
        bad_hop.mailbox_token = Some([1; 32]);
        assert!(CapabilityIssueRequest::from_value(&bad_hop.to_value()).is_err());
        let mut device = hop.clone();
        device.scope = scope::DEVICE;
        assert!(CapabilityIssueRequest::from_value(&device.to_value()).is_err());
        device.mailbox_token = Some([1; 32]);
        assert_eq!(
            device,
            CapabilityIssueRequest::from_value(&device.to_value()).unwrap()
        );
        let mut bad_scope = device.to_value();
        if let Value::Map(m) = &mut bad_scope {
            for (k, v) in m.iter_mut() {
                if *k == Value::Uint(3) {
                    *v = Value::Uint(4);
                }
            }
        }
        assert!(CapabilityIssueRequest::from_value(&bad_scope).is_err());
    }

    #[test]
    fn responses_roundtrip() {
        let p = PrekeyCountResponse { count: 3 };
        assert_eq!(p, PrekeyCountResponse::from_value(&p.to_value()).unwrap());
        let w = PushSubscribeResponse {
            wake_token: vec![1; 16],
        };
        assert_eq!(w, PushSubscribeResponse::from_value(&w.to_value()).unwrap());
    }

    #[test]
    fn failure_report_rules() {
        let fr = FailureReport {
            mailbox_token: [0x88; 32],
            counter: 99,
            reason: failure_reason::MAILBOX_FULL,
            sig: vec![0xaa; HYBRID_SIG_SIZE],
        };
        assert_eq!(fr, FailureReport::decode(&fr.encode().unwrap()).unwrap());
        let mut bad = fr.clone();
        bad.reason = 5;
        assert!(FailureReport::decode(&bad.encode().unwrap()).is_err());
        let mut short = fr.clone();
        short.sig = vec![0; 64];
        assert!(FailureReport::decode(&short.encode().unwrap()).is_err());
    }

    #[test]
    fn mailbox_token_separates_inputs() {
        let k = [7u8; 32];
        let acct = RecipientId::Account([1u8; 48]);
        let dev = RecipientId::Device([2u8; 16]);
        let h1 = [3u8; 32];
        let t1 = mailbox_token(&k, &acct, &h1, 0);
        assert_eq!(t1, mailbox_token(&k, &acct, &h1, 0));
        assert_ne!(t1, mailbox_token(&k, &dev, &h1, 0));
        assert_ne!(t1, mailbox_token(&k, &acct, &ZERO_HOME_ID, 0));
        assert_ne!(t1, mailbox_token(&k, &acct, &h1, 1));
        assert_ne!(t1, mailbox_token(&[8u8; 32], &acct, &h1, 0));
    }

    #[test]
    fn mailbox_key_epoch0_binds_root() {
        let a = mailbox_key_epoch0(&[1u8; 64]);
        assert_eq!(a, mailbox_key_epoch0(&[1u8; 64]));
        assert_ne!(a, mailbox_key_epoch0(&[2u8; 64]));
    }

    #[test]
    fn deposit_ack_roundtrip() {
        let d = DepositAck {
            seq: 5,
            sig: vec![0xab; 114],
            time_bucket: 12345,
        };
        assert_eq!(d, DepositAck::decode(&d.encode().unwrap()).unwrap());
        let empty = DepositAck {
            seq: 1,
            sig: Vec::new(),
            time_bucket: 2,
        };
        assert_eq!(empty, DepositAck::decode(&empty.encode().unwrap()).unwrap());
    }

    #[test]
    fn bearer_capabilities_use_cbor_bools_and_levels() {
        let bc = BearerCapabilities {
            max_frame: 182,
            resume: true,
            push: false,
            rekey_messages: 8,
            shaping_level: shaping_level::MINIMAL,
            rekey_days: Some(7),
        };
        let b = encode(&bc.to_value()).unwrap();
        assert_eq!(
            bc,
            BearerCapabilities::from_value(&decode(&b).unwrap()).unwrap()
        );
        assert!(
            b.windows(2).any(|w| w == [0x02, 0xf5]),
            "resume is a CBOR true"
        );
        let mut bad = bc.clone();
        bad.shaping_level = 4;
        assert!(BearerCapabilities::from_value(&bad.to_value()).is_err());
    }

    #[test]
    fn relay_error_roundtrip() {
        let re = RelayError {
            code: error_code::NOT_FOUND,
            title: "not_found".into(),
            detail: "no mailbox".into(),
        };
        assert_eq!(re, RelayError::from_value(&re.to_value()).unwrap());
    }

    #[test]
    fn statements_sign_verify_and_round_trip() {
        let (sk, pk) = crate::crypto::root_keygen().unwrap();
        let canary = SignedStatement::sign(Statement::Canary { bucket: 1000, sequence: 0, previous: [0u8; 32] }, &sk).unwrap();
        canary.verify(&pk).unwrap();
        assert_eq!(
            canary,
            SignedStatement::decode(&canary.encode().unwrap()).unwrap()
        );
        assert!(canary.canary_is_current(1000 + CANARY_DEADLINE_BUCKETS, CANARY_DEADLINE_BUCKETS));
        assert!(!canary.canary_is_current(1001 + CANARY_DEADLINE_BUCKETS, CANARY_DEADLINE_BUCKETS));
        let seizure = SignedStatement::sign(
            Statement::Seizure {
                tokens: vec![[1; 32], [2; 32]],
                bucket: 1001,
            },
            &sk,
        )
        .unwrap();
        seizure.verify(&pk).unwrap();
        assert_eq!(
            seizure,
            SignedStatement::decode(&seizure.encode().unwrap()).unwrap()
        );
        assert!(!seizure.canary_is_current(1001, CANARY_DEADLINE_BUCKETS));
        let mut forged = canary.clone();
        forged.statement = Statement::Canary { bucket: 2000, sequence: 0, previous: [0u8; 32] };
        assert!(forged.verify(&pk).is_err());
        let empty = Statement::Seizure {
            tokens: Vec::new(),
            bucket: 1,
        };
        assert!(Statement::from_value(&empty.to_value()).is_err());
    }
}

/// The signed deposit acknowledgement input, per the relay draft's
/// "deposit" section:
/// `{1: "pamp/ack/1", 2: seq, 3: envelope-hash, 4: home-id,
///   5: time-bucket, 6: mailbox-commit}`,
/// deterministically encoded, where `mailbox-commit` is
/// `SHA-512("pamp/ack/mailbox/1" || mailbox-token)` cut to 32. This is
/// the single normative implementation: the relay signs these bytes and
/// the client verifies them.
/// relay.cddl `ack-input`.
pub fn ack_input(
    home_id: &[u8; 32],
    seq: u64,
    envelope: &[u8],
    bucket: u64,
    mailbox_token: &[u8; 32],
) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha512};
    let hash = Sha512::digest(envelope);
    let mut mh = Sha512::new();
    mh.update(b"pamp/ack/mailbox/1");
    mh.update(mailbox_token);
    let commit: [u8; 64] = mh.finalize().into();
    let input = Value::Map(vec![
        (Value::Uint(1), Value::Text("pamp/ack/1".into())),
        (Value::Uint(2), Value::Uint(seq)),
        (Value::Uint(3), Value::Bytes(hash[..32].to_vec())),
        (Value::Uint(4), Value::Bytes(home_id.to_vec())),
        (Value::Uint(5), Value::Uint(bucket)),
        (Value::Uint(6), Value::Bytes(commit[..32].to_vec())),
    ]);
    encode(&input)
}

#[cfg(test)]
mod ack_and_types_tests {
    use super::*;
    use crate::cbor::{as_bytes, as_map, as_text, as_uint};

    fn get(m: &[(Value, Value)], k: u64) -> Result<&Value> {
        m.iter()
            .find(|(kk, _)| *kk == Value::Uint(k))
            .map(|(_, vv)| vv)
            .ok_or_else(|| Error::new(format!("missing field {k}")))
    }
    use crate::{AbuseReport, SenderEpochKey};
    use crate::{franking_key, franking_tag};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn ack_input_is_pinned() {
        let home_id = [3u8; 32];
        let env = vec![5u8; 40];
        let out = ack_input(&home_id, 9, &env, 12345, &[0x0c; 32]).unwrap();
        // Structure pin: map(6), key 1, text "pamp/ack/1" first; the
        // mailbox commitment last.
        assert_eq!(&hex(&out)[..14], "a6016a70616d70", "map(6), key 1, text");
        let v = decode(&out).unwrap();
        let m = as_map(&v).unwrap();
        assert_eq!(as_text(get(m, 1).unwrap()).unwrap(), "pamp/ack/1");
        assert_eq!(as_uint(get(m, 2).unwrap()).unwrap(), 9);
        assert_eq!(as_uint(get(m, 5).unwrap()).unwrap(), 12345);
        assert_eq!(as_bytes(get(m, 6).unwrap()).unwrap().len(), 32);
    }

    #[test]
    fn franking_is_deterministic() {
        let k_mac = [7u8; 32];
        let env = vec![1u8, 2, 3];
        let k1 = franking_key(&k_mac);
        let k2 = franking_key(&k_mac);
        assert_eq!(k1, k2);
        let t1 = franking_tag(&k1, &env);
        let t2 = franking_tag(&k1, &env);
        assert_eq!(t1, t2);
        assert_ne!(t1, franking_tag(&k1, &[9u8, 2, 3]), "binds the envelope");
    }

    #[test]
    fn sender_epoch_key_roundtrip() {
        let k = SenderEpochKey {
            key: [9u8; 32],
            epoch: 4,
        };
        let back = SenderEpochKey::decode(&k.encode().unwrap()).unwrap();
        assert_eq!(k, back);
    }

    #[test]
    fn abuse_report_roundtrip() {
        let r = AbuseReport {
            envelope: vec![7u8; 33],
            tag: [2u8; 32],
        };
        let back = AbuseReport::decode(&r.encode().unwrap()).unwrap();
        assert_eq!(r, back);
    }
}
