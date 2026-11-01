// SPDX-License-Identifier: AGPL-3.0-only
//! What the decoder counts from the bytes of an identity record before
//! protobuf runs (PS-838): how many entries the repeated field of an
//! `IdentityDoc` or a `DeviceList` holds.
//!
//! Why: protobuf collects every entry of a `repeated` field into a `Vec`
//! before any cap applies, and an empty entry costs two bytes on the wire but a
//! whole item in memory (a `Vec<u8>` for a network id, a `DeviceEntry` for a
//! device). A [`MAX_RECORD_BYTES`](super::limits::MAX_RECORD_BYTES) record of
//! empty entries would make protobuf allocate about 32 000 items, and the
//! count is checked only after that. Walking the tags first, with the count
//! checked before the next entry is read, bounds the work to [`MAX_NETWORKS`]
//! or [`MAX_DEVICE_ENTRIES`] whatever the bytes say.
//!
//! Only top-level fields are walked: the contents of an entry are protobuf's
//! to read. A body the walk cannot read (a varint that does not end, a length
//! that runs past the body) is refused here and never handed to protobuf.

use super::device_fields::DeviceList;
use super::error::{RecordEncodingError, RecordField};
use super::fields::IdentityDoc;
use super::limits::{MAX_DEVICE_ENTRIES, MAX_NETWORKS};
use super::profile_fields::Profile;
use crate::one_body::split_length_delimited;

/// Tag of `IdentityDoc.network_ids` (field 5, wire type 2).
const NETWORK_ID_TAG: u8 = (5 << 3) | 2;
/// Tag of `DeviceList.devices` (field 3, wire type 2).
const DEVICE_ENTRY_TAG: u8 = (3 << 3) | 2;
/// Tag of `version` (field 2, wire type 0) in both records: the only top-level
/// varint either message has.
const VERSION_TAG: u8 = 2 << 3;
/// Most bytes a protobuf varint has (it holds 64 bits, seven per byte).
const MAX_VARINT_BYTES: usize = 10;

/// The top-level tags of `IdentityDoc` other than `version` and the counted
/// `network_ids`, each wire type 2: `account_id` (1), `identity_public_key`
/// (3), `identity_pq_public_key` (4), `classical_signature` (6) and
/// `post_quantum_signature` (7).
const IDENTITY_DOC_SINGULAR_TAGS: &[u8] = &[
    (1 << 3) | 2,
    (3 << 3) | 2,
    (4 << 3) | 2,
    (6 << 3) | 2,
    (7 << 3) | 2,
];

/// The top-level tags of `DeviceList` other than `version` and the counted
/// `devices`, each wire type 2: `account_id` (1), `classical_signature` (4) and
/// `post_quantum_signature` (5).
const DEVICE_LIST_SINGULAR_TAGS: &[u8] = &[(1 << 3) | 2, (4 << 3) | 2, (5 << 3) | 2];

/// The repeated field a record is counted by: its tag, its cap and the field a
/// refusal names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CountedList {
    /// `IdentityDoc.network_ids`, capped at [`MAX_NETWORKS`].
    NetworkIds,
    /// `DeviceList.devices`, capped at [`MAX_DEVICE_ENTRIES`].
    Devices,
}

impl CountedList {
    /// The tag the walk counts, read from the message definition.
    const fn tag(self) -> u8 {
        match self {
            Self::NetworkIds => NETWORK_ID_TAG,
            Self::Devices => DEVICE_ENTRY_TAG,
        }
    }

    /// The cap the spec sets for the list.
    const fn cap(self) -> usize {
        match self {
            Self::NetworkIds => MAX_NETWORKS,
            Self::Devices => MAX_DEVICE_ENTRIES,
        }
    }

    /// The field a refusal names.
    const fn field(self) -> RecordField {
        match self {
            Self::NetworkIds => RecordField::NetworkIds,
            Self::Devices => RecordField::Devices,
        }
    }

    /// The record's other top-level tags, all length-delimited: `version` is
    /// the walk's one varint and is not in this list.
    const fn singular_tags(self) -> &'static [u8] {
        match self {
            Self::NetworkIds => IDENTITY_DOC_SINGULAR_TAGS,
            Self::Devices => DEVICE_LIST_SINGULAR_TAGS,
        }
    }
}

/// The record types whose body is walked before protobuf, with the list each
/// one counts.
pub(super) trait EntryCounted {
    /// The record's one repeated field, or `None` when every field is singular
    /// ([`Profile`]).
    const COUNTED: Option<CountedList>;
}

impl EntryCounted for IdentityDoc {
    const COUNTED: Option<CountedList> = Some(CountedList::NetworkIds);
}

impl EntryCounted for DeviceList {
    const COUNTED: Option<CountedList> = Some(CountedList::Devices);
}

impl EntryCounted for Profile {
    const COUNTED: Option<CountedList> = None;
}

/// Counts the entries of `list` in the record body `body` and refuses the
/// first entry past its cap, before protobuf reads anything.
///
/// The count is checked when an entry's tag is read, before the entry is read,
/// so the walk stops at entry cap + 1 whatever follows it, and every field is
/// read through [`split_length_delimited`], so a cut-short or padded field is
/// refused and nothing indexes past the end. Fields in any order pass here;
/// the canonical re-encode check after protobuf refuses an order the encoder
/// never writes, and an unknown tag is refused here as
/// [`RecordEncodingError::NotCanonical`], the error the re-encode check would
/// give it.
///
/// # Errors
/// [`RecordEncodingError::TooManyEntries`] naming the list, with the count at
/// the refusal (cap + 1); [`RecordEncodingError::NotCanonical`] for a tag that
/// is not a top-level field of the record or a length varint that is padded;
/// [`RecordEncodingError::Malformed`] for a varint that does not end or does
/// not fit 64 bits, or a field that runs past the body.
pub(super) fn check_entry_counts(
    list: CountedList,
    body: &[u8],
) -> Result<(), RecordEncodingError> {
    let mut count = 0_usize;
    let mut rest = body;
    while let Some((&tag, after_tag)) = rest.split_first() {
        rest = if tag == list.tag() {
            count_entry(&mut count, list)?;
            length_delimited(after_tag)?
        } else if tag == VERSION_TAG {
            skip_varint(after_tag)?
        } else if list.singular_tags().contains(&tag) {
            length_delimited(after_tag)?
        } else {
            return Err(RecordEncodingError::NotCanonical);
        };
    }
    Ok(())
}

/// Counts one more entry, refusing it when the count is already at the cap.
fn count_entry(count: &mut usize, list: CountedList) -> Result<(), RecordEncodingError> {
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

/// The bytes after a length-delimited field whose tag has just been read.
fn length_delimited(after_tag: &[u8]) -> Result<&[u8], RecordEncodingError> {
    let (_contents, after_field) = split_length_delimited(after_tag)?;
    Ok(after_field)
}

/// The bytes after the varint of `version`. A padded varint passes here: the
/// canonical re-encode check after protobuf refuses it.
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
