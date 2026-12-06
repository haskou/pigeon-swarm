// SPDX-License-Identifier: AGPL-3.0-only
//! The structural checks every identity record kind applies to its fields and
//! to its capabilities and extensions: an exact length, a count cap and one
//! order for a list (spec §3.10.3).

use super::error::{RecordEncodingError, RecordField};

/// `bytes` as an array of exactly `N` bytes.
pub(super) fn exact<const N: usize>(
    bytes: &[u8],
    field: RecordField,
) -> Result<[u8; N], RecordEncodingError> {
    bytes
        .try_into()
        .map_err(|_| RecordEncodingError::FieldLength {
            field,
            len: bytes.len(),
        })
}

pub(super) fn check_count(
    count: usize,
    max: usize,
    field: RecordField,
) -> Result<(), RecordEncodingError> {
    if count > max {
        return Err(RecordEncodingError::TooManyEntries { field, count, max });
    }
    Ok(())
}

/// Strictly ascending: sorted and without duplicates, so a list has one order.
pub(super) fn check_strictly_ascending<T: Ord>(
    items: &[T],
    field: RecordField,
) -> Result<(), RecordEncodingError> {
    if items.windows(2).all(|pair| pair[0] < pair[1]) {
        Ok(())
    } else {
        Err(RecordEncodingError::NotInCanonicalOrder { field })
    }
}
