// SPDX-License-Identifier: AGPL-3.0-only
//! The key adapter: the only crate with an edge to libsignal (`libsignal-protocol`,
//! `libsignal-core`, `libsignal-account-keys`, `signal-crypto`, `spqr`), held by
//! the `[[bans.deny]]` rows of `deny.toml` (ADR 0004 section 3; ADR 0001
//! section 2.9).
//!
//! - R1: every public function takes and returns Pigeon types only. Key bytes
//!   enter through the canonical parsers (exact length, type byte, canonical
//!   encoding, re-serialization equal to the input) of `curve`, `kem`, `bundle`
//!   and `session_record`, never straight into a libsignal decoder.
//! - R2: no libsignal item is public: every newtype keeps its field private,
//!   no public type implements a libsignal trait, and `clippy::pub_use` and the
//!   API lints of `Cargo.toml` are `forbid`.
//! - R3: a leaf adapter, not a protocol layer: one-call wrappers of libsignal.
//!   Session, prekey, framing and seed policy stay in `pigeon-crypto`; the
//!   rules that read libsignal state (the session floor, the account rule of
//!   the identity store) are fixed here with no trait a caller implements.

pub mod aead;
pub mod bundle;
#[cfg(test)]
mod canary_tests;
pub mod curve;
pub mod decrypt;
pub mod entropy_pool;
pub mod error;
pub mod fingerprint;
pub mod ids;
pub mod kem;
#[cfg(test)]
mod kem_acvp_vectors;
pub mod kyber_store;
pub mod message;
mod ready;
mod records;
pub mod self_test;
pub mod session_cipher;
#[cfg(test)]
mod session_pair;
#[cfg(test)]
mod session_parts;
// The public API under its own name in the unit tests, so that a test module
// shared with the integration tests (`session_parts`) compiles in both.
#[cfg(test)]
extern crate self as pigeon_keys;
pub mod session_record;
pub mod session_store;
#[cfg(test)]
mod session_store_tests;
mod signal_error;
#[cfg(any(test, feature = "software-chip"))]
pub mod software_chip;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod test_support_tests;
#[cfg(test)]
mod wire_tests;
