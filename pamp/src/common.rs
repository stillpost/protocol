//! Common identifiers, lengths and bucketed values (cddl/common.cddl).
//!
//! Each name below carries the CDDL rule it implements. Identifiers are
//! fixed-size byte arrays, so a value of the wrong length cannot be
//! constructed; the strict decoders (`cbor::MapReader::fixed`) enforce
//! the same sizes on the wire.

use crate::{Error, Result};

/// common.cddl `ACCOUNT-ID-FULL` (constant, 48 bytes).
pub const ACCOUNT_ID_FULL: usize = 48;
/// common.cddl `ACCOUNT-ID-COMMIT` (constant, 32 bytes).
pub const ACCOUNT_ID_COMMIT: usize = 32;
/// common.cddl `DEVICE-ID` (constant, 16 bytes).
pub const DEVICE_ID: usize = 16;
/// common.cddl `MAILBOX-TOKEN` (constant, 32 bytes).
pub const MAILBOX_TOKEN: usize = 32;
/// common.cddl `ENVELOPE-NONCE` (constant, 16 bytes).
pub const ENVELOPE_NONCE: usize = 16;
/// common.cddl `SESSION-ID` (constant, 32 bytes).
pub const SESSION_ID: usize = 32;
/// common.cddl `ROOM-ID` (constant, 32 bytes).
pub const ROOM_ID: usize = 32;
/// common.cddl `MAX-SKIPPED-KEYS`: the most skipped message keys a
/// receiver keeps per chain.
pub const MAX_SKIPPED_KEYS: usize = 1000;

/// common.cddl `account-id`: `bytes .size 48`.
pub type AccountIdBytes = [u8; ACCOUNT_ID_FULL];
/// common.cddl `account-commit`: `bytes .size 32`.
pub type AccountCommit = [u8; ACCOUNT_ID_COMMIT];
/// common.cddl `device-id`: `bytes .size 16`.
pub type DeviceIdBytes = [u8; DEVICE_ID];
/// common.cddl `mailbox-token`: `bytes .size 32`.
pub type MailboxToken = [u8; MAILBOX_TOKEN];
/// common.cddl `session-id`: `bytes .size 32`.
pub type SessionId = [u8; SESSION_ID];
/// common.cddl `room-id`: `bytes .size 32`.
pub type RoomIdBytes = [u8; ROOM_ID];
/// common.cddl `envelope-nonce`: `bytes .size 16`.
pub type EnvelopeNonce = [u8; ENVELOPE_NONCE];
/// common.cddl `contact-token`: `bytes .size 32`.
pub type ContactToken = [u8; 32];

/// common.cddl `unix-seconds`: seconds since the Unix epoch, used only
/// for leases and TTLs, never for security.
pub type UnixSeconds = u64;
/// common.cddl `time-bucket`: Unix time divided by 60 (receipts,
/// canaries, channel inputs).
pub type TimeBucket = u64;
/// common.cddl `ttl-seconds`: a message TTL, signed inside the body.
pub type TtlSeconds = u64;
/// common.cddl `roster-version`.
pub type RosterVersion = u64;
/// common.cddl `locator-version`.
pub type LocatorVersion = u64;
/// common.cddl `epoch`.
pub type Epoch = u64;
/// common.cddl `sequence`.
pub type Sequence = u64;

/// The largest size or time class (`uint .le 63`).
pub const MAX_CLASS: u64 = 63;

/// common.cddl `size-class`: an index into the profile's bucket table,
/// `uint .le 63`.
pub fn size_class(n: u64) -> Result<u64> {
    if n > MAX_CLASS {
        return Err(Error::new(format!("size-class {n} exceeds {MAX_CLASS}")));
    }
    Ok(n)
}

/// common.cddl `time-class`: an index into the profile's time bucket
/// table, `uint .le 63`.
pub fn time_class(n: u64) -> Result<u64> {
    if n > MAX_CLASS {
        return Err(Error::new(format!("time-class {n} exceeds {MAX_CLASS}")));
    }
    Ok(n)
}

/// The time bucket of a Unix time: the time divided by 60.
pub fn time_bucket(unix: UnixSeconds) -> TimeBucket {
    unix / 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_bounded() {
        assert_eq!(size_class(63).unwrap(), 63);
        assert!(size_class(64).is_err());
        assert_eq!(time_class(0).unwrap(), 0);
        assert!(time_class(64).is_err());
        assert_eq!(time_bucket(3599), 59);
    }
}
