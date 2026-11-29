// SPDX-License-Identifier: AGPL-3.0-only
//! The record that says a recovery from the seed made this profile (ADR 0025
//! section 2.8.4, the recovery paragraph).
//!
//! The gated finishing and giving up may remove a profile that never kept a
//! `DeviceList` (nothing of it ever left the device) only if a recovery made
//! it. A profile of a linked new device, or of the first device, also keeps no
//! own records of its own for a while, and its key may already be listed: it
//! must never be taken for a recovery leftover. So the mark is written in the
//! same staged database file that holds the device id, when the profile is
//! created with `OpenMode::CreateNew` (only the recovery does that), and
//! nowhere else.
//!
//! One record, `recovery.made.v1`, exactly one byte, `1`. Anything else is
//! local corruption ([`ProfileError::StoredRecordMalformed`], `RecoveryMark`)
//! and is never rewritten.

use pigeon_store::{database::Database, error::StoreError};

use crate::profile::{Profile, ProfileError, StoredRecord};

/// The name of the record in the database.
const RECORD_NAME: &str = "recovery.made.v1";
/// The only value written and accepted.
const MARK: [u8; 1] = [1];

/// Writes the mark into `database`.
///
/// # Errors
/// [`StoreError`] from the database.
pub(in crate::profile) fn write(database: &Database) -> Result<(), StoreError> {
    database.put(RECORD_NAME, &MARK)
}

impl Profile {
    /// Whether a recovery from the seed made this profile.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] (`RecoveryMark`) for a stored
    /// record that is not exactly the mark; [`ProfileError::Store`] for the database.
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
