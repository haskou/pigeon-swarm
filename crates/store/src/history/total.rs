// SPDX-License-Identifier: AGPL-3.0-only
//! The total of the profile: the rows and the value bytes of every conversation, kept so that an
//! append reads two records and never ranges over the rows (layout: `counter.rs`). It is derived
//! from the counters, so it is never a reason to lose a message: a total that is missing while a
//! counter exists, or that is below the counter being written, is rebuilt from the counter range,
//! and a delete always rebuilds it. A profile with no row has no total.
//!
//! A malformed total is refused by every reader and only a delete of a conversation repairs it;
//! a malformed counter fails a rebuild closed, so nothing is written over it (a counter cannot be
//! planted from outside, its tag and the keyed set sum are checked at every open).

use pigeon_core::history::charge::Usage;

use super::counter::{self, malformed};
use super::names::{COUNTER_PREFIX, TOTAL_NAME};
use crate::database::{RawRecords, range_of_prefix};
use crate::error::StoreError;

/// The usage of the whole profile as the rows say it: the sum of every counter. The width of
/// the range is the number of conversations, at most one per contact.
///
/// # Errors
/// [`crate::error::HistoryError::HistoryMalformed`] for a counter the writer would not write or
/// a sum that does not fit.
pub(super) fn rebuild(reader: &impl RawRecords) -> Result<Usage, StoreError> {
    let (first, end) = range_of_prefix(COUNTER_PREFIX);
    let mut total = Usage::default();
    for (_, value) in reader.read_name_range(&first, &end)? {
        let usage = counter::decode(&value)?;
        total = Usage::new(
            total
                .rows()
                .checked_add(usage.rows())
                .ok_or_else(malformed)?,
            total
                .value_bytes()
                .checked_add(usage.value_bytes())
                .ok_or_else(malformed)?,
        );
    }
    Ok(total)
}

/// The usage of the whole profile, given the counter `conversation` of the account at hand: the
/// stored total when it is at or above that counter, else the rebuilt one. Writes nothing; a
/// writer stores what it returns, grown, in its transaction.
///
/// # Errors
/// [`crate::error::HistoryError::HistoryMalformed`] for a total or a counter the writer would not
/// write.
pub(super) fn read(reader: &impl RawRecords, conversation: Usage) -> Result<Usage, StoreError> {
    match reader.get(TOTAL_NAME)? {
        Some(stored) => {
            let total = counter::decode(&stored)?;
            if total.rows() >= conversation.rows()
                && total.value_bytes() >= conversation.value_bytes()
            {
                Ok(total)
            } else {
                rebuild(reader)
            }
        }
        None => rebuild(reader),
    }
}

/// Writes the total, or removes it when `usage` holds no row: absence is the one encoding of a
/// profile with no history.
pub(super) fn write(writer: &impl RawRecords, usage: Usage) -> Result<(), StoreError> {
    if usage.rows() == 0 {
        writer.delete(TOTAL_NAME).map(drop)
    } else {
        writer.put(TOTAL_NAME, &counter::encode(usage))
    }
}
