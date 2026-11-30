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

use crate::profile::{Profile, ProfileError, StoredRecord};

/// The name of the record in the database.
const RECORD_NAME: &str = "recovery.made.v1";
/// The only value written and accepted.
const MARK: [u8; 1] = [1];

/// Writes the mark into `database`. Errors: [`StoreError`] from the database.
pub(in crate::profile) fn write(database: &Database) -> Result<(), StoreError> {
    database.put(RECORD_NAME, &MARK)
}

impl Profile {
    /// Whether a recovery from the seed made this profile. Errors:
    /// [`ProfileError::StoredRecordMalformed`] (`RecoveryMark`) for a stored
    /// record that is not exactly the mark; [`ProfileError::Store`] for the
    /// database.
    pub(crate) fn made_by_recovery(&self) -> Result<bool, ProfileError> {
        match self.database.get(RECORD_NAME)? {
            None => Ok(false),
            Some(record) if record.as_slice() == MARK => Ok(true),
            Some(_) => Err(StoredRecord::RecoveryMark.malformed()),
        }
    }
}

#[cfg(test)]
mod tests;
