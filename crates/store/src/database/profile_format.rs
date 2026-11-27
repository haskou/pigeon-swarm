// SPDX-License-Identifier: AGPL-3.0-only
//! The format record of a profile database: `profile.format`, one byte.
//!
//! The creation of a profile writes it as the first row, in its own
//! transaction, and every open requires it after the record set is verified
//! (ADR 0028 section 2.5.9). A missing record, another number or another
//! length refuses the open ([`ProfileFormatError`]); no migration runs and no
//! older format is accepted. The generic writers and removers refuse its name,
//! so only the creation writes it.

use super::rows::Rows;
use crate::error::{ProfileFormatError, StoreError};

/// The name of the format record.
pub(super) const RECORD_NAME: &str = "profile.format";

/// The one format this build writes and opens.
pub(super) const CURRENT_FORMAT: u8 = 1;

/// Writes the format record, in the transaction of the creation.
pub(super) fn write(rows: &Rows<'_>) -> Result<(), StoreError> {
    rows.put(RECORD_NAME, &[CURRENT_FORMAT])
}

/// Requires the format record: exactly the current format byte.
///
/// # Errors
///
/// [`ProfileFormatError::Missing`] when there is no record,
/// [`ProfileFormatError::Unknown`] for any value but the current one byte.
pub(super) fn require(rows: &Rows<'_>) -> Result<(), StoreError> {
    match rows.get(RECORD_NAME)?.as_deref().map(Vec::as_slice) {
        Some([CURRENT_FORMAT]) => Ok(()),
        Some(_) => Err(ProfileFormatError::Unknown.into()),
        None => Err(ProfileFormatError::Missing.into()),
    }
}

/// Refuses the name of the format record, for the generic writers and removers.
///
/// # Errors
///
/// [`ProfileFormatError::ReservedRecordName`].
pub(super) fn refuse_format_name(name: &str) -> Result<(), StoreError> {
    if name == RECORD_NAME {
        Err(ProfileFormatError::ReservedRecordName.into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
