// SPDX-License-Identifier: AGPL-3.0-only
//! The contacts of a profile in the `SQLCipher` database: a contact
//! loads back after a restart, a newer record replaces it in one
//! compare-and-swap, and an older record, another record at an equal version, a
//! changed pin or a stale read cannot replace it.
//!
//! The database, the root key and the accounts' identity keys are real
//! (Argon2id at 256 MiB, a `SQLCipher` file). The signed record bytes are
//! opaque to the store, which verifies nothing, so the tests use plain bytes
//! for them; the verification of real signed records is in `pigeon-sdk`.
//! The delete of a contact and its tombstone are in `removal`; the first write of a deleted
//! account again is in `readd`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod checkpoint;
mod key_checks;
mod malformed;
mod pins;
mod readd;
mod removal;
mod replacement;
mod revoked_keys;
mod stored_account_ids;
pub(crate) mod support;
mod username;

/// The lookup of one held contact by the account bytes a card claims.
mod held_claim;
