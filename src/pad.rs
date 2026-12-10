//! Metadata padding (SPECIFICATION-1.1 §10): the bucket ladder and the
//! helpers that land letter contents and attachment last chunks on it.
//!
//! Padding is a client feature — the relay never decrypts peer content,
//! so the relay needs nothing from this module. The ladder is exact
//! integer arithmetic so every implementation computes the same buckets.

/// First bucket: every padded letter is at least this size.
pub const PAD_BASE: u64 = 1024;
/// Padding stops here: content at or above this size is sent unpadded,
/// where bucketing hides nothing meaningful.
pub const PAD_CEILING: u64 = 1 << 24;

/// The smallest ladder bucket ≥ `len`, or `None` when `len` is at or
/// above the ceiling (send unpadded).
pub fn pad_bucket(len: u64) -> Option<u64> {
    if len >= PAD_CEILING {
        return None;
    }
    let mut b = PAD_BASE;
    while b < len {
        b = (7 * b).div_ceil(5); // exact ceil(7b/5) in integers
    }
    Some(b)
}

/// The smallest ladder bucket ≥ `tail`, capped at the chunk size: a
/// last chunk never exceeds one chunk (§10.3).
pub fn attachment_pad_bucket(tail: u64, chunk_size: u64) -> u64 {
    pad_bucket(tail).map_or(chunk_size, |b| b.min(chunk_size))
}

/// Zero-octet padding that lands a byte string of `bare` octets (the
/// encoded content without the pad entry) on `bucket`. The pad entry
/// costs one octet for the label plus the CBOR head of a byte string of
/// `n` octets; the rule is the final encoded length (§10.2), so `n` is
/// solved directly.
pub fn pad_len(bare: u64, bucket: u64) -> Option<u64> {
    if bucket <= bare {
        return None;
    }
    let room = bucket - bare - 1; // label head
    for head in [1u64, 2, 3, 5] {
        // head lengths for byte strings of ≤23, ≤255, ≤65535, ≤2^32-1
        let n = match room.checked_sub(head) {
            Some(n) => n,
            None => continue,
        };
        let fits = match head {
            1 => n <= 23,
            2 => (24..=255).contains(&n),
            3 => (256..=65535).contains(&n),
            _ => n >= 65536 && n < u64::from(u32::MAX),
        };
        if fits {
            return Some(n);
        }
    }
    None
}

/// The bucket and zero-octet pad length that land a content of `bare`
/// octets (encoded without the pad entry) on a ladder bucket. The
/// smallest bucket is tried first; the empty pad entry costs two octets
/// (label head + empty-string head), so a content one octet below a
/// bucket walks to the next one. `None` at or above the ceiling.
pub fn pad_for(bare: u64) -> Option<(u64, u64)> {
    let mut b = pad_bucket(bare)?;
    loop {
        if let Some(n) = pad_len(bare, b) {
            return Some((b, n));
        }
        b = (7 * b).div_ceil(5);
        if b > PAD_CEILING {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_is_monotone_and_exact() {
        let mut b = PAD_BASE;
        for _ in 0..64 {
            let next = (7 * b).div_ceil(5);
            assert!(next > b);
            b = next;
        }
        assert_eq!(pad_bucket(1), Some(PAD_BASE));
        assert_eq!(pad_bucket(PAD_BASE), Some(PAD_BASE));
        assert_eq!(pad_bucket(PAD_BASE + 1), Some((7 * PAD_BASE).div_ceil(5)));
        assert_eq!(pad_bucket(PAD_CEILING), None);
    }

    #[test]
    fn pad_for_lands_exactly() {
        for bare in [
            1u64, 500, 1023, 1024, 1025, 2000, 5000, 70000, 1_000_000, 5_000_000,
        ] {
            if let Some((b, n)) = pad_for(bare) {
                let head = if n <= 23 {
                    1
                } else if n <= 255 {
                    2
                } else if n <= 65535 {
                    3
                } else {
                    5
                };
                assert_eq!(bare + 1 + head + n, b, "bare {bare}");
                assert!(b >= bare);
            } else {
                assert!(bare >= PAD_CEILING - 2);
            }
        }
    }

    #[test]
    fn pad_len_lands_exactly() {
        // Direct pad_len/bucket pairs for lengths where a solution exists;
        // bare=1023 has none (the empty entry costs two octets) — the
        // sender walks up via pad_for, covered above.
        for (bare, bucket) in [
            (1u64, 1024u64),
            (500, 1024),
            (2000, 2008),
            (5000, 5512),
            (70000, 81357),
        ] {
            if bare == bucket {
                assert!(
                    pad_len(bare, bucket).is_none(),
                    "exactly on a bucket: no pad"
                );
                continue;
            }
            let n = pad_len(bare, bucket).expect("a pad length exists");
            // recompute the encoded total: bare + label(1) + head(n) + n
            let head = if n <= 23 {
                1
            } else if n <= 255 {
                2
            } else if n <= 65535 {
                3
            } else {
                5
            };
            assert_eq!(bare + 1 + head + n, bucket, "bare {bare} bucket {bucket}");
        }
    }
}
