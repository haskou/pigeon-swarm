// SPDX-License-Identifier: AGPL-3.0-only
//! The record that says a recovery from the seed made this profile (ADR 0025
//! section 2.8.4, the recovery paragraph).
//!
//! The gated finishing and giving up remove a profile that never kept a
//! `DeviceList` only if a recovery made it: a linked new device or a first
//! device also keeps no own records for a while and must never be taken for a
//! leftover. The mark is written in the staged database with the device id when
//! the profile is created with `OpenMode::CreateNew` (only the recovery) and
//! nowhere else. One record, `recovery.made.v1`, exactly the byte `1`; anything
//! else is local corruption (`StoredRecord::RecoveryMark`) and is never
//! rewritten.

use pigeon_store::{database::Database, error::StoreError};

use crate::profile::{Profile, ProfileError, StoredRecord, pending_publication::PublicationState};

/// The name of the record in the database.
const RECORD_NAME: &str = "recovery.made.v1";
/// The only value written and accepted.
const MARK: [u8; 1] = [1];

/// Writes the mark into `database`. Errors: [`StoreError`] from the database.
pub(in crate::profile) fn write(database: &Database) -> Result<(), StoreError> {
    database.put(RECORD_NAME, &MARK)
}

/// As [`Profile::made_by_recovery`], on a database that is not yet wrapped in a
/// [`Profile`] (the check of every open).
pub(in crate::profile) fn is_set(database: &Database) -> Result<bool, ProfileError> {
    match database.get(RECORD_NAME)? {
        None => Ok(false),
        Some(record) if record.as_slice() == MARK => Ok(true),
        Some(_) => Err(StoredRecord::RecoveryMark.malformed()),
    }
}

/// How far the restore from the seed that made a profile came, read from an
/// open profile. A restore that ended before its device list was confirmed never
/// opens ([`ProfileError::ListingUnconfirmed`]), so it has no variant here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "how far a restore came decides what the client does with the open profile; it must see a new standing at compile time"
)]
pub enum RestoreStanding {
    /// No restore made this profile: a first device or a linked one.
    NotARestore,
    /// The device is listed, but its bundle and its one-time prekeys are not
    /// known to be published: nobody can start a conversation with it. Go on
    /// with [`RecoveryCandidate::resume`](crate::recovery::RecoveryCandidate::resume).
    KeysNotPublished,
    /// The restore is complete.
    Complete,
}

impl Profile {
    /// Whether a recovery from the seed made this profile. Errors:
    /// [`ProfileError::StoredRecordMalformed`] (`RecoveryMark`) for a stored
    /// record that is not exactly the mark; [`ProfileError::Store`] for the
    /// database.
    pub(crate) fn made_by_recovery(&self) -> Result<bool, ProfileError> {
        is_set(&self.database)
    }

    /// How far the restore that made this profile came. Reads the profile only;
    /// sends nothing.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] for a damaged record (never read
    /// as "no record"), [`ProfileError::Store`].
    pub fn restore_standing(&self) -> Result<RestoreStanding, ProfileError> {
        if !self.made_by_recovery()? {
            return Ok(RestoreStanding::NotARestore);
        }
        Ok(match self.publication_state()? {
            PublicationState::Fresh | PublicationState::Interrupted(_) => {
                RestoreStanding::KeysNotPublished
            }
            PublicationState::Published => RestoreStanding::Complete,
        })
    }
}

#[cfg(test)]
mod tests;
