// SPDX-License-Identifier: AGPL-3.0-only
//! The time another node first refused a kept publication (ADR 0014 section 8,
//! exit O1, and section 2.9). A kept batch is signed for one node only (ADR
//! 0014 section 2.6 rule 3); 24 hours after the first refusal a call at another
//! node signs a fresh batch (`exits`). The time comes from the injected clock,
//! is written with `put_if_absent` (a later refusal never moves it) and cleared
//! with the publication, not by a re-sign after `STALE` (exit O2): a kept node
//! cannot restart the 24 hours. The record is `u8 format (1) || u64 BE Unix
//! seconds`.

use pigeon_core::{
    record::{LayoutError, RecordReader, RecordWriter},
    registration::window::window_has_passed,
};
use pigeon_store::{database::Transaction, error::StoreError};

use crate::profile::{Profile, ProfileError, StoredRecord};

/// The name of the record in the database.
pub(super) const FIRST_REFUSAL_RECORD_NAME: &str = "publication.first_refusal.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

/// The exact length of the record: the format byte and one `u64`.
const RECORD_BYTES: usize = 9;

/// How long after the first refusal a call at another node may move the
/// publication there: 24 hours (ADR 0014 section 8, exit O1).
pub(super) const MOVE_AFTER_SECONDS: u64 = 86_400;

/// When another node first refused the kept publication. A public time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::profile) struct FirstRefusal {
    /// The Unix seconds of the first refusal, at least 1.
    pub(in crate::profile) at: u64,
}

impl FirstRefusal {
    /// The first Unix second at which a call at another node moves the
    /// publication there (the largest `u64` when the sum does not fit).
    pub(in crate::profile) const fn may_move_after(self) -> u64 {
        self.at.saturating_add(MOVE_AFTER_SECONDS)
    }

    /// Whether a call at `now` may move the publication: the 24 hours have
    /// passed. A sum that does not fit is never reached.
    pub(super) fn allows_move_at(self, now: u64) -> bool {
        window_has_passed(self.at, now, MOVE_AFTER_SECONDS)
    }

    fn encode(self) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(self.at);
        record.finish()
    }

    /// Reads a stored record: exactly 9 bytes, the format byte and a time of 1
    /// or later. A fixed-width layout has one encoding, so the exact length
    /// and the format byte are its canonical gate.
    pub(super) fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let refusal = Self::parse(record).map_err(StoredRecord::FirstRefusal.refusing())?;
        if refusal.at == 0 {
            return Err(StoredRecord::FirstRefusal.malformed());
        }
        Ok(refusal)
    }

    fn parse(record: &[u8]) -> Result<Self, LayoutError> {
        let mut reader = RecordReader::open_exact(record, FORMAT, RECORD_BYTES)?;
        let at = reader.u64()?;
        reader.finish()?;
        Ok(Self { at })
    }
}

/// The first refusal the profile holds, or `None` when no other node refused
/// the kept publication yet. Errors: `StoredRecordMalformed` (`FirstRefusal`)
/// for a record that is not exactly what [`record_first_refusal`] writes;
/// `Store`.
pub(in crate::profile) fn read(profile: &Profile) -> Result<Option<FirstRefusal>, ProfileError> {
    profile
        .database
        .get(FIRST_REFUSAL_RECORD_NAME)?
        .map(|record| FirstRefusal::decode(&record))
        .transpose()
}

/// Stores `now` as the first refusal unless one is stored, and returns the one
/// in force: a later refusal never moves it. Errors: `StoredRecordMalformed`
/// (`FirstRefusal`), `Store`.
pub(super) fn record_first_refusal(
    profile: &Profile,
    now: u64,
) -> Result<FirstRefusal, ProfileError> {
    profile.database.put_if_absent(
        FIRST_REFUSAL_RECORD_NAME,
        &FirstRefusal { at: now }.encode(),
    )?;
    read(profile)?.ok_or(ProfileError::PublicationChanged)
}

/// Deletes the first refusal inside `transaction`, if there is one: the
/// publication it was about moved, finished or was replaced. Errors:
/// [`StoreError::BackendFault`].
pub(super) fn clear_in(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    transaction.delete(FIRST_REFUSAL_RECORD_NAME)?;
    Ok(())
}

#[cfg(test)]
mod tests;
