// SPDX-License-Identifier: AGPL-3.0-only
//! What the decoder counts from the bytes of an identity record before
//! protobuf runs: the entries of every repeated field (spec §3.10.1 step 1).
//!
//! Why: protobuf collects every entry of a `repeated` field into a `Vec`
//! before any cap applies, and an empty entry costs one or two bytes on the
//! wire but a whole item in memory. A [`MAX_RECORD_BYTES`](super::limits::MAX_RECORD_BYTES)
//! record of empty entries would make protobuf allocate tens of thousands of
//! items before the cap is checked. Walking the tags first, with each count
//! checked before the next entry is read, bounds the work to the caps
//! whatever the bytes say.
//!
//! Only top-level fields are walked, and the values of a packed field: the
//! contents of an entry are protobuf's to read. A body the walk cannot read
//! is refused here and never handed to protobuf.

use super::device_fields::DeviceList;
use super::error::{RecordEncodingError, RecordField};
use super::fields::IdentityDoc;
use super::limits::{MAX_CAPABILITIES, MAX_DEVICE_ENTRIES, MAX_EXTENSIONS, MAX_NETWORKS};
use super::profile_fields::Profile;
use crate::one_body::split_length_delimited;

/// Most bytes a protobuf varint has (it holds 64 bits, seven per byte).
const MAX_VARINT_BYTES: usize = 10;

/// A repeated field whose entries the walk counts: its cap and the field a
/// refusal names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CountedList {
    /// `IdentityDoc.network_ids`, capped at [`MAX_NETWORKS`].
    NetworkIds,
    /// `DeviceList.devices`, capped at [`MAX_DEVICE_ENTRIES`].
    Devices,
    /// The packed `capabilities` of every record, capped at [`MAX_CAPABILITIES`].
    Capabilities,
    /// The `extensions` of every record, capped at [`MAX_EXTENSIONS`].
    Extensions,
}

impl CountedList {
    /// The cap the spec sets for the list (spec §3.10.3).
    const fn cap(self) -> usize {
        match self {
            Self::NetworkIds => MAX_NETWORKS,
            Self::Devices => MAX_DEVICE_ENTRIES,
            Self::Capabilities => MAX_CAPABILITIES,
            Self::Extensions => MAX_EXTENSIONS,
        }
    }

    /// The field a refusal names.
    const fn field(self) -> RecordField {
        match self {
            Self::NetworkIds => RecordField::NetworkIds,
            Self::Devices => RecordField::Devices,
            Self::Capabilities => RecordField::Capabilities,
            Self::Extensions => RecordField::Extensions,
        }
    }

    /// The slot of the list's running count.
    const fn slot(self) -> usize {
        match self {
            Self::NetworkIds => 0,
            Self::Devices => 1,
            Self::Capabilities => 2,
            Self::Extensions => 3,
        }
    }
}

/// How the walk reads one top-level field of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FieldShape {
    /// A varint (`version`, `format`): skipped.
    Varint,
    /// A singular length-delimited field: skipped.
    Bytes,
    /// One entry of a repeated length-delimited field: counted, then skipped.
    Entry(CountedList),
    /// A packed run of varints: each value counted.
    Packed(CountedList),
}

/// The tag of field `number` with wire type `wire_type` (one byte: every
/// field number of the records is below 16). The wire type (0 to 7) fills the
/// three low bits that the shift leaves zero, so the sum is the protobuf
/// `(number << 3) | wire_type`.
const fn tag(number: u8, wire_type: u8) -> u8 {
    (number << 3) + wire_type
}

const VARINT: u8 = 0;
const LENGTH_DELIMITED: u8 = 2;

/// The record types whose body is walked before protobuf: the shape of every
/// top-level tag of the message (`identity.proto`); any other tag is refused.
pub(super) trait EntryCounted {
    /// Each top-level tag of the record with how the walk reads it.
    const FIELDS: &'static [(u8, FieldShape)];
}

impl EntryCounted for IdentityDoc {
    const FIELDS: &'static [(u8, FieldShape)] = &[
        (tag(1, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(2, VARINT), FieldShape::Varint),
        (tag(3, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(4, LENGTH_DELIMITED), FieldShape::Bytes),
        (
            tag(5, LENGTH_DELIMITED),
            FieldShape::Entry(CountedList::NetworkIds),
        ),
        (tag(6, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(7, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(8, VARINT), FieldShape::Varint),
        (
            tag(9, LENGTH_DELIMITED),
            FieldShape::Packed(CountedList::Capabilities),
        ),
        (
            tag(10, LENGTH_DELIMITED),
            FieldShape::Entry(CountedList::Extensions),
        ),
    ];
}

impl EntryCounted for DeviceList {
    const FIELDS: &'static [(u8, FieldShape)] = &[
        (tag(1, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(2, VARINT), FieldShape::Varint),
        (
            tag(3, LENGTH_DELIMITED),
            FieldShape::Entry(CountedList::Devices),
        ),
        (tag(4, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(5, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(6, VARINT), FieldShape::Varint),
        (
            tag(7, LENGTH_DELIMITED),
            FieldShape::Packed(CountedList::Capabilities),
        ),
        (
            tag(8, LENGTH_DELIMITED),
            FieldShape::Entry(CountedList::Extensions),
        ),
        (tag(9, VARINT), FieldShape::Varint),
        (tag(10, VARINT), FieldShape::Varint),
    ];
}

impl EntryCounted for Profile {
    const FIELDS: &'static [(u8, FieldShape)] = &[
        (tag(1, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(2, VARINT), FieldShape::Varint),
        (tag(3, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(4, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(5, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(6, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(7, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(8, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(9, LENGTH_DELIMITED), FieldShape::Bytes),
        (tag(10, VARINT), FieldShape::Varint),
        (
            tag(11, LENGTH_DELIMITED),
            FieldShape::Packed(CountedList::Capabilities),
        ),
        (
            tag(12, LENGTH_DELIMITED),
            FieldShape::Entry(CountedList::Extensions),
        ),
    ];
}

/// Counts the entries of every repeated field in the record body `body`, read
/// by `fields`, and refuses the first entry past its cap before protobuf
/// reads anything.
///
/// A count is checked when an entry is reached, before it is read, so the walk
/// stops at cap + 1 whatever follows. Fields in any order pass here; the
/// canonical re-encode check after protobuf refuses an order the encoder never
/// writes, and an unknown tag is refused here as
/// [`RecordEncodingError::NotCanonical`], the error that check would give it.
///
/// # Errors
/// [`RecordEncodingError::TooManyEntries`] naming the list, with the count at
/// the refusal (cap + 1); [`RecordEncodingError::NotCanonical`] for a tag the
/// record does not define or a padded length; [`RecordEncodingError::Malformed`]
/// for a varint that does not end or does not fit 64 bits, or a field that runs
/// past the body.
pub(super) fn check_entry_counts(
    fields: &[(u8, FieldShape)],
    body: &[u8],
) -> Result<(), RecordEncodingError> {
    let mut counts = [0_usize; 4];
    let mut rest = body;
    while let Some((&tag, after_tag)) = rest.split_first() {
        let shape = fields
            .iter()
            .find(|(known, _)| *known == tag)
            .map(|(_, shape)| *shape)
            .ok_or(RecordEncodingError::NotCanonical)?;
        rest = match shape {
            FieldShape::Varint => skip_varint(after_tag)?,
            FieldShape::Bytes => split_length_delimited(after_tag)?.1,
            FieldShape::Entry(list) => {
                count_entry(&mut counts, list)?;
                split_length_delimited(after_tag)?.1
            }
            FieldShape::Packed(list) => {
                let (mut values, after_field) = split_length_delimited(after_tag)?;
                while !values.is_empty() {
                    count_entry(&mut counts, list)?;
                    values = skip_varint(values)?;
                }
                after_field
            }
        };
    }
    Ok(())
}

/// Counts one more entry of `list`, refusing it when the count is already at
/// the cap.
fn count_entry(counts: &mut [usize; 4], list: CountedList) -> Result<(), RecordEncodingError> {
    let count = &mut counts[list.slot()];
    if *count >= list.cap() {
        return Err(RecordEncodingError::TooManyEntries {
            field: list.field(),
            count: *count + 1,
            max: list.cap(),
        });
    }
    *count += 1;
    Ok(())
}

/// The bytes after a varint. A padded varint passes here: the canonical
/// re-encode check after protobuf refuses it.
fn skip_varint(bytes: &[u8]) -> Result<&[u8], RecordEncodingError> {
    for (index, byte) in bytes.iter().take(MAX_VARINT_BYTES).enumerate() {
        if byte & 0x80 == 0 {
            // The tenth byte holds bit 63 only; more would not fit 64 bits.
            if index == MAX_VARINT_BYTES - 1 && byte & 0x7F > 1 {
                return Err(RecordEncodingError::Malformed);
            }
            return Ok(bytes.get(index + 1..).unwrap_or_default());
        }
    }
    Err(RecordEncodingError::Malformed)
}

#[cfg(test)]
#[path = "entry_count_tests.rs"]
mod entry_count_tests;
