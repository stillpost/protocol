//! Protocol version constants and negotiation. The version lanes themselves
//! (naming, compatibility rules) are product-plan matters; this module only
//! carries what the wire needs: the major version this build speaks, the
//! versions it accepts, and highest-common-version selection.
//!
//! Versioning on the wire: one endpoint namespace per major version
//! (`/v1`, `/v2`, ...). Minor versions never receive a path; they are
//! negotiated through descriptor capabilities (descriptor label 12).
//! Major versions are complete reimplementations and share no code.

/// The major protocol version this build implements.
pub const MAJOR_VERSION: u64 = 1;

/// Every major version this build can speak, highest last.
pub const SUPPORTED_VERSIONS: &[u64] = &[1];

/// Returns the highest major version present in both `ours` and `theirs`,
/// or None when the peers share no major version.
pub fn negotiate(ours: &[u64], theirs: &[u64]) -> Option<u64> {
    theirs
        .iter()
        .filter(|t| ours.contains(t))
        .max()
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_highest_common() {
        assert_eq!(negotiate(&[1, 2], &[1, 2, 3]), Some(2));
        assert_eq!(negotiate(&[1], &[2, 3]), None);
        assert_eq!(negotiate(&[2], &[1]), None);
        assert_eq!(negotiate(&[1], &[]), None);
    }
}
