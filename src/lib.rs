//! Stillpost protocol core (SPT/1).
//!
//! The shared implementation of the wire format and cryptographic profile
//! used by every Stillpost client (the architecture). It is the second,
//! independent implementation that the Go relay is cross-verified against
//! (conformance gate). It has no I/O and no platform
//! dependencies beyond a CSPRNG, so it builds for native targets and WASM.
//!
//! # Protocol edition
//!
//! This build implements SPT/1 with errata 1-3 applied (all three are
//! prose alignments; nothing parses differently between them) plus the
//! strictly additive SPT/1.1 (Boletus) features. The edition is exposed
//! as constants for callers that want to assert what they are talking:
//! [`SPT_PROTOCOL`], [`SPT_ERRATA`], [`SPT_MINOR`].
//!
//! # Feature flags
//!
//! `spt1` is the base edition; `spt1_1` (default on, implies `spt1`)
//! gates the 1.1 additions: the backup container
//! and recovery phrase (§4), sync ops (§8), manifest update (§5-6),
//! the last-resort prekey flag (§7), metadata padding (§10), DNS
//! discovery parsing (§13), and the matching conformance vectors. A
//! strict-1.0 build (`--no-default-features`) refuses the 1.1
//! operations at the API and falls back to 1.0 behaviour on the wire;
//! receive-side parsing stays tolerant in both builds, because 1.1
//! additions are ignorable by design. Erratas are prose alignments, so
//! there is no feature per errata — the level is the [`SPT_ERRATA`]
//! constant.

pub mod cbor;
pub mod crypto;
pub mod der;
pub mod error;

pub use error::{Error, Result};

/// The protocol identifier this build speaks: `SPT/1`. Major versions are
/// separate protocols; minor versions are additive (see [`SPT_MINOR`]).
pub const SPT_PROTOCOL: &str = "SPT/1";

/// The frozen specification edition this build implements: errata 3.
/// Erratas are prose alignments only — no value parses differently
/// between errata levels, so this is a statement of record, not a
/// behaviour switch.
pub const SPT_ERRATA: u32 = 3;

/// The highest minor version of SPT/1 this build implements additions
/// from: 1 (the SPT/1.1 continuation, Boletus). Strictly additive; a
/// 1.0 peer interoperates unchanged.
pub const SPT_MINOR: u32 = 1;
pub mod attachment;
#[cfg(feature = "spt1_1")]
pub mod backup;
pub mod client;
pub mod cms;
pub mod conformance;
pub mod cose;
#[cfg(feature = "spt1_1")]
pub mod discovery;
pub mod envelope;
pub mod group;
#[cfg(feature = "spt1_1")]
pub mod pad;
pub mod profile;
pub mod protocol;
pub mod stillcode;
pub mod version;

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub mod wasm;

/// C ABI for the native clients (macOS first). One dispatch entry point
/// over [`client::call`], mirroring the wasm binding's shape: JSON in,
/// JSON out, bulk bytes beside the arguments. Versioned by
/// [`ffi::sp_abi_version`] so a Swift client can refuse a core it does
/// not understand.
#[cfg(not(target_arch = "wasm32"))]
pub mod ffi;

/// The PAMP implementation (the `pamp` crate), re-exported so callers of
/// the `stillpost` crate reach the whole protocol family through one
/// dependency. Enabled by the default `pamp` feature.
#[cfg(feature = "pamp")]
pub use pamp;
