// SPDX-License-Identifier: AGPL-3.0-only
//! Every size of a `HandleEntry`, and the size cap derived from them (design
//! section 3.6.4, "Size of the cap"; ADR 0012 section 10.6).
//!
//! The record encoding is the signed layout without the domain, then the two
//! signatures, with no other framing: so the cap is the exact maximum of the
//! encoding, the sum of every field at its maximum, and a compile-time check
//! keeps it within the one record cap [`MAX_RECORD_BYTES`].

use crate::identity_records::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
    IDENTITY_PUBLIC_KEY_BYTES, MAX_NETWORK_ID_BYTES, MAX_RECORD_BYTES,
    POST_QUANTUM_SIGNATURE_BYTES,
};

use super::HANDLE_ENTRY_DOMAIN;

/// Shortest name, in characters (all ASCII, so also bytes; spec 3.6.3).
pub const MIN_HANDLE_NAME_BYTES: usize = 3;
/// Longest name, in characters (all ASCII, so also bytes; spec 3.6.3).
pub const MAX_HANDLE_NAME_BYTES: usize = 24;
/// The suffix: the first 10 bytes (80 bits) of the `AccountId` (spec 3.6.4).
pub const HANDLE_SUFFIX_BYTES: usize = 10;
/// Seconds in a day: the unit of every day count that is compared with a `published_at`
/// (the entry lifetime, the renewal age, the rename interval).
pub const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// How long a record is valid after its `published_at`: 90 days (spec 3.6.5).
pub const HANDLE_ENTRY_LIFETIME_SECONDS: u64 = 90 * SECONDS_PER_DAY;

/// The `kind` byte.
const KIND_BYTES: usize = 1;
/// The one-byte length in front of `name` and of `network_id`.
const LENGTH_BYTE: usize = 1;
/// `version` and `published_at`, big-endian `u64`.
const U64_BYTES: usize = 8;

/// Every field covered by the signatures, at its maximum, without the domain:
/// 1 + 25 + 32 + 33 + 2 592 + 256 + 8 + 8 bytes.
const MAX_SIGNED_FIELDS: usize = KIND_BYTES
    + LENGTH_BYTE
    + MAX_HANDLE_NAME_BYTES
    + ACCOUNT_ID_BYTES
    + IDENTITY_PUBLIC_KEY_BYTES
    + IDENTITY_PQ_PUBLIC_KEY_BYTES
    + LENGTH_BYTE
    + MAX_NETWORK_ID_BYTES
    + U64_BYTES
    + U64_BYTES;

/// Longest signed message: the domain and every field except the two
/// signatures (2 977 bytes).
pub const MAX_HANDLE_ENTRY_SIGNED_BYTES: usize =
    HANDLE_ENTRY_DOMAIN.as_bytes().len() + MAX_SIGNED_FIELDS;

/// The size cap of an encoded `HandleEntry`, checked before anything is
/// decoded (refusal step 1): every field at its maximum, the two signatures
/// included (7 646 bytes).
pub const MAX_HANDLE_ENTRY_ENCODED: usize =
    MAX_SIGNED_FIELDS + CLASSICAL_SIGNATURE_BYTES + POST_QUANTUM_SIGNATURE_BYTES;

const _: () = assert!(MAX_HANDLE_ENTRY_ENCODED <= MAX_RECORD_BYTES);
// Spec 3.6.5: the entry lifetime is 90 days of 86 400 seconds.
const _: () = assert!(SECONDS_PER_DAY == 86_400);
const _: () = assert!(HANDLE_ENTRY_LIFETIME_SECONDS == 7_776_000);
// The one-byte length of `name` must hold its maximum.
const _: () = assert!(MAX_HANDLE_NAME_BYTES <= u8::MAX as usize);
