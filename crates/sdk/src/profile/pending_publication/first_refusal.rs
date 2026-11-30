// SPDX-License-Identifier: AGPL-3.0-only
//! The time another node first refused a kept publication (spec section 1,
//! decision row "Re-sign window and publication exits", exit O1; ADR 0014
//! section 2.9, "Resend of a signed bundle and batch").
//!
//! A kept batch is signed for one node only (ADR 0014 section 2.6 rule 3), so a
//! call at another node is refused. The first such refusal is stored here, and
//! from 24 hours after it a call at another node signs a fresh batch for that
//! node (`exits`). The time only ever comes from the clock the caller injects.
//!
//! # Rules
//!
//! - **Stored once.** The first refusal is written with `put_if_absent`, so a
//!   later refusal never moves it, whatever its clock says.
//! - **Cleared with the publication.** The record goes in the transaction that
//!   moves the publication to another node, in the one that finishes it, and in
//!   the one that writes a new record (`keep_publication`); a re-sign after a
//!   `STALE` answer (exit O2) leaves it, so a kept node that answers `STALE`
//!   cannot restart the 24 hours.
//! - **A clock set back waits.** A `now` before the stored time is earlier than
//!   the end of the 24 hours, so it is a refusal and nothing moves.
//!
//! # Layout
//!
//! `publication.first_refusal.v1` is `u8 format (1) || u64 BE Unix seconds`,
//! exactly 9 bytes, with a time of 1 or later (0 is no time a usable clock
//! gives). Any other shape is [`ProfileError::StoredRecordMalformed`]
//! (`FirstRefusal`), never read as "no record".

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
/// publication there: 24 hours (spec section 1, decision row "Re-sign window
/// and publication exits", exit O1).
pub(super) const MOVE_AFTER_SECONDS: u64 = 86_400;

/// When another node first refused the kept publication. A public time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FirstRefusal {
    /// The Unix seconds of the first refusal, at least 1.
    pub(super) at: u64,
}

impl FirstRefusal {
    /// The first Unix second at which a call at another node moves the
    /// publication there (the largest `u64` when the sum does not fit).
    pub(super) const fn may_move_after(self) -> u64 {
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
/// the kept publication yet.
///
/// # Errors
/// [`ProfileError::StoredRecordMalformed`] (`FirstRefusal`) for a record that is
/// not exactly what [`record_first_refusal`] writes; [`ProfileError::Store`].
pub(super) fn read(profile: &Profile) -> Result<Option<FirstRefusal>, ProfileError> {
    profile
        .database
        .get(FIRST_REFUSAL_RECORD_NAME)?
        .map(|record| FirstRefusal::decode(&record))
        .transpose()
}

/// Stores `now` as the first refusal unless one is stored, and returns the one
/// in force: a later refusal never moves it.
///
/// # Errors
/// [`ProfileError::StoredRecordMalformed`] (`FirstRefusal`) for a stored record
/// that is not exactly what this writes; [`ProfileError::Store`].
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
/// publication it was about moved, finished or was replaced.
///
/// # Errors
/// [`StoreError::Sqlite`].
pub(super) fn clear_in(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    transaction.delete(FIRST_REFUSAL_RECORD_NAME)?;
    Ok(())
}

#[cfg(test)]
mod tests;
