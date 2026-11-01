// SPDX-License-Identifier: AGPL-3.0-only
//! What the decoder counts from the bytes of a `PublishPrekeysRequest` before
//! protobuf runs (PS-844): how many entries the repeated `one_time_prekeys`
//! field holds.
//!
//! Why: protobuf collects every entry of a `repeated` field into a `Vec`
//! before any cap applies, and an empty entry costs two bytes on the wire but a
//! whole `OneTimePrekey` in memory. A
//! [`MAX_PUBLISH_PREKEYS_REQUEST_BYTES`](super::limits::MAX_PUBLISH_PREKEYS_REQUEST_BYTES)
//! request of empty entries would make protobuf allocate about 4 000 items, and
//! the count is checked only after that. Walking the tags first, with the count
//! checked before the next entry is read, bounds the work to
//! [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`] whatever the bytes say.
//!
//! Only top-level fields are walked: the contents of an entry are protobuf's
//! to read. A body the walk cannot read (a varint that does not end, a length
//! that runs past the body) is refused here and never handed to protobuf.

use super::error::DirectoryEncodingError;
use super::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
use crate::one_body::split_length_delimited;

/// Tag of `PublishPrekeysRequest.account_id` (field 1, wire type 2).
const ACCOUNT_ID_TAG: u8 = (1 << 3) | 2;
/// Tag of `device_id` (field 2, wire type 0).
const DEVICE_ID_TAG: u8 = 2 << 3;
/// Tag of `sequence` (field 3, wire type 0).
const SEQUENCE_TAG: u8 = 3 << 3;
/// Tag of `one_time_prekeys` (field 4, wire type 2): the counted list.
const ONE_TIME_PREKEY_TAG: u8 = (4 << 3) | 2;
/// Tag of `signature` (field 5, wire type 2).
const SIGNATURE_TAG: u8 = (5 << 3) | 2;
/// Most bytes a protobuf varint has (it holds 64 bits, seven per byte).
const MAX_VARINT_BYTES: usize = 10;

/// Counts the `one_time_prekeys` entries of the request body `body` and refuses
/// the first entry past [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`], before protobuf
/// reads anything.
///
/// The count is checked when an entry's tag is read, before the entry is read,
/// so the walk stops at entry cap + 1 whatever follows it, and every field is
/// read through [`split_length_delimited`], so a cut-short or padded field is
/// refused and nothing indexes past the end. Fields in any order pass here;
/// the canonical re-encode check after protobuf refuses an order the encoder
/// never writes, and an unknown tag is refused here as
/// [`DirectoryEncodingError::NotCanonical`], the error the re-encode check
/// would give it.
///
/// # Errors
/// [`DirectoryEncodingError::TooManyPrekeys`], whose message names
/// `one_time_prekeys`, with the count at the refusal (cap + 1);
/// [`DirectoryEncodingError::NotCanonical`] for a tag that is not a top-level
/// field of the request or a length varint that is padded;
/// [`DirectoryEncodingError::Malformed`] for a varint that does not end or does
/// not fit 64 bits, or a field that runs past the body.
pub(super) fn check_one_time_prekey_count(body: &[u8]) -> Result<(), DirectoryEncodingError> {
    let mut count = 0_usize;
    let mut rest = body;
    while let Some((&tag, after_tag)) = rest.split_first() {
        rest = match tag {
            ONE_TIME_PREKEY_TAG => {
                count_entry(&mut count)?;
                length_delimited(after_tag)?
            }
            ACCOUNT_ID_TAG | SIGNATURE_TAG => length_delimited(after_tag)?,
            DEVICE_ID_TAG | SEQUENCE_TAG => skip_varint(after_tag)?,
            _ => return Err(DirectoryEncodingError::NotCanonical),
        };
    }
    Ok(())
}

/// Counts one more entry, refusing it when the count is already at the cap.
fn count_entry(count: &mut usize) -> Result<(), DirectoryEncodingError> {
    if *count >= MAX_ONE_TIME_PREKEYS_PER_PUBLISH {
        return Err(DirectoryEncodingError::TooManyPrekeys {
            count: *count + 1,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        });
    }
    *count += 1;
    Ok(())
}

/// The bytes after a length-delimited field whose tag has just been read.
fn length_delimited(after_tag: &[u8]) -> Result<&[u8], DirectoryEncodingError> {
    let (_contents, after_field) = split_length_delimited(after_tag)?;
    Ok(after_field)
}

/// The bytes after the varint of `device_id` or `sequence`. A padded varint
/// passes here: the canonical re-encode check after protobuf refuses it.
fn skip_varint(bytes: &[u8]) -> Result<&[u8], DirectoryEncodingError> {
    for (index, byte) in bytes.iter().take(MAX_VARINT_BYTES).enumerate() {
        if byte & 0x80 == 0 {
            // The tenth byte holds bit 63 only; more would not fit 64 bits.
            if index == MAX_VARINT_BYTES - 1 && byte & 0x7F > 1 {
                return Err(DirectoryEncodingError::Malformed);
            }
            return Ok(bytes.get(index + 1..).unwrap_or_default());
        }
    }
    Err(DirectoryEncodingError::Malformed)
}

#[cfg(test)]
#[path = "prekey_count_tests.rs"]
mod prekey_count_tests;
