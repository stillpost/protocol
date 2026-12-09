//! Stillpost protocol core (SPT/1).
//!
//! The shared implementation of the wire format and cryptographic profile
//! used by every Stillpost client (product plan §6.2). It is the second,
//! independent implementation that the Go relay is cross-verified against
//! (plan §10 Phase 0 exit gate). It has no I/O and no platform
//! dependencies beyond a CSPRNG, so it builds for native targets and WASM.

pub mod error;
pub mod cbor;
pub mod der;
pub mod crypto;

pub use error::{Error, Result};
pub mod cose;
pub mod cms;
pub mod envelope;
pub mod protocol;
pub mod profile;
pub mod group;
pub mod attachment;
pub mod backup;
pub mod discovery;
pub mod pad;
pub mod conformance;
pub mod client;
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
