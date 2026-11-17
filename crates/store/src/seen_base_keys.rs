// SPDX-License-Identifier: AGPL-3.0-only
//! The base keys of the first messages this device accepted (ADR 0011 section
//! 2.6, "Replay and delivery order"): a first message whose base key is here
//! is a replay, and every open of a first message refuses it.
//!
//! libsignal refuses a replayed first message only while the session record
//! of its sender still holds the state the message started: the record keeps
//! the current state and 40 archived ones, and a record can be lost. Its own
//! check of a reused base key lives in a store that one open builds and
//! drops. This set is that check made durable: `pigeon-crypto` asks it through
//! its `SeenBaseKeys` port on every open of a first message that would start a
//! new state, and the receiver stores the key that open reports
//! (`BoundFirstMessage::fresh_state`) with [`insert_in`], in the transaction
//! that also stores the session, the contact and the prekey record. The key
//! is stored with the session or not at all. [`SeenBaseKeyTable`] is that port
//! over a [`Database`], read only, as `SessionTable` is for the sessions.
//!
//! # Record name and layout
//!
//! ```text
//! seen-base-key.v1.<signed prekey id, 8 hex>.<Kyber prekey id, 8 hex>.<base key, 66 hex>
//!   format (1) = 1                                                       1 byte
//! ```
//!
//! Digits are lower-case. The name is computed from a [`SeenBaseKey`], which
//! `pigeon-crypto` builds only from the key libsignal marked, after the
//! canonical check of the 33-byte encoding (ADR 0001 section 2.9): one key has
//! one name, so a re-encoded replay cannot look new. The name is never parsed
//! back. The prekey pair comes first so that the rows of a retired pair can be
//! removed together when the pair rotates.
//!
//! The value is exactly one format byte. A stored value that is anything else
//! is refused whole ([`SessionError::SeenBaseKeyMalformed`]): it is never read as
//! "not seen" (that would let the replay open again) and never written over.
//!
//! The set has no cap: it grows by one row of about 110 bytes per accepted
//! first message that starts a state, so it is bounded by the number of
//! accepted first messages until the rotation of the prekey pair removes the
//! rows of the retired pair (PS-451, M4). A repeated first message from a known
//! device replaces its session row and keeps its contact, so these rows are its
//! only growth; a first message from a new account already stores a contact of
//! kilobytes, so the set adds no new growth class. Base keys are public (they
//! travel in clear in the message); a row names nothing secret and is not
//! logged.

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{SessionError, StoreError};
use crate::mailbox_names::hex;

/// The prefix of a seen-base-key record name; the prekey pair and the base key
/// follow.
const NAME_PREFIX: &str = "seen-base-key.v1.";

/// The format byte of a seen base key, the only one this version writes and
/// reads.
const FORMAT_SEEN: u8 = 1;

/// The whole value of a seen base key's record.
const SEEN_RECORD: [u8; 1] = [FORMAT_SEEN];

/// The seen base keys of a [`Database`], read only: the `SeenBaseKeys` port
/// that every open of a first message asks. Any failure to read, also a stored
/// record that is not the one this module writes, is an error and never "not
/// seen", so the open fails instead of letting a replay through.
pub struct SeenBaseKeyTable<'database> {
    database: &'database Database,
}

impl<'database> SeenBaseKeyTable<'database> {
    /// The seen base keys of `database`.
    #[must_use]
    pub const fn new(database: &'database Database) -> Self {
        Self { database }
    }
}

impl SeenBaseKeys for SeenBaseKeyTable<'_> {
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        contains(self.database, base_key).map_err(|_| CryptoError::SessionStoreFailed)
    }
}

/// Whether `base_key` was stored, with the same prekey pair.
///
/// # Errors
///
/// [`SessionError::SeenBaseKeyMalformed`] for a stored record that is not the one
/// this module writes: a damaged record is never read as "not seen";
/// [`StoreError::Sqlite`].
pub fn contains(database: &Database, base_key: &SeenBaseKey) -> Result<bool, StoreError> {
    contains_named(database, &record_name(base_key))
}

/// Stores `base_key` inside `transaction`, with the other writes of the
/// transaction or not at all. Returns `true` when this call stored it and
/// `false` when it was already stored (by an earlier commit, or by another
/// handle or process since the caller opened the message): the caller then
/// refuses the message and rolls the whole transaction back. A stored record
/// is never written over.
///
/// # Errors
///
/// [`SessionError::SeenBaseKeyMalformed`] when the stored record is not the one
/// this module writes; [`StoreError::Sqlite`].
pub fn insert_in(
    transaction: &Transaction<'_>,
    base_key: &SeenBaseKey,
) -> Result<bool, StoreError> {
    insert_named(transaction, &record_name(base_key))
}

/// Whether the record `name` is stored; a stored one must be the record of a
/// seen base key.
fn contains_named(reader: &impl RecordWriter, name: &str) -> Result<bool, StoreError> {
    match reader.get(name)? {
        Some(stored) => check_record(&stored).map(|()| true),
        None => Ok(false),
    }
}

/// Writes the record `name` unless one is stored, in one statement, and says
/// whether this call wrote it.
fn insert_named(writer: &impl RecordWriter, name: &str) -> Result<bool, StoreError> {
    if writer.put_if_absent(name, &SEEN_RECORD)? {
        return Ok(true);
    }
    let stored = writer
        .get(name)?
        .ok_or(StoreError::Session(SessionError::SeenBaseKeyMalformed))?;
    check_record(&stored).map(|()| false)
}

/// Accepts exactly the value this module writes: one byte, format 1.
fn check_record(stored: &[u8]) -> Result<(), StoreError> {
    if stored == SEEN_RECORD {
        Ok(())
    } else {
        Err(StoreError::Session(SessionError::SeenBaseKeyMalformed))
    }
}

/// The name of the record of `base_key`.
fn record_name(base_key: &SeenBaseKey) -> String {
    record_name_of(
        base_key.signed_prekey_id(),
        base_key.kyber_prekey_id(),
        base_key.base_key(),
    )
}

/// The one name of a base key accepted with a prekey pair: both ids as eight
/// lower-case hex digits, then the hex of exactly the canonical key bytes.
fn record_name_of(signed_prekey_id: u32, kyber_prekey_id: u32, base_key: &[u8]) -> String {
    format!(
        "{NAME_PREFIX}{signed_prekey_id:08x}.{kyber_prekey_id:08x}.{}",
        hex(base_key)
    )
}

#[cfg(test)]
mod tests;
