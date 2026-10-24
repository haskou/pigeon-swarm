// SPDX-License-Identifier: AGPL-3.0-only
//! The size cap of each message of `/pigeon/directory/0` (ADR 0014 section
//! 2.8), chosen from the first byte of the message, so that a message is
//! refused for its size before protobuf touches it and so that one message
//! cannot use the room of another.
//!
//! A directory message is a protobuf `oneof` with exactly one field, so its
//! first byte is the tag of that field: the field number shifted left by three
//! and the wire type 2 (length-delimited). A message that does not start with
//! one of those tags is not a canonical message of the protocol.

use pigeon_proto::directory::limits::{
    MAX_DEVICE_BUNDLE_BYTES, MAX_DIRECTORY_MESSAGE_BYTES, MAX_PUBLISH_PREKEYS_REQUEST_BYTES,
};

use super::DirectoryWireError;

/// The most a fetch request may be (`FetchRecordRequest`,
/// `FetchBundleRequest`): a kind or an id, a 32-byte account id and the
/// framing (ADR 0014 section 2.8).
pub const MAX_FETCH_REQUEST_BYTES: usize = 128;
/// The most an `ErrorResponse` and the small responses may be (ADR 0014
/// section 2.8).
pub const MAX_SMALL_RESPONSE_BYTES: usize = 128;
/// The most a `FetchBundleResponse` may be: the bundle at its cap, one
/// one-time prekey and the framing (ADR 0014 section 2.8).
pub const MAX_FETCH_BUNDLE_RESPONSE_BYTES: usize = 4352;
/// The `record` field of a request or response is at most the message cap less
/// this envelope room (ADR 0014 section 2.8: 65 520).
pub const MAX_RECORD_FIELD_BYTES: usize = MAX_DIRECTORY_MESSAGE_BYTES - 16;
/// The room the envelope adds around a message that has its own cap: the tag
/// and length prefix of the `oneof` field and of the wrapped message (two
/// levels of at most 1 + 3 bytes). A round ceiling, as the caps of section 2.8.
const ENVELOPE_FRAMING_BYTES: usize = 16;

/// A request: `DirectoryRequest.publish_record` (field 1).
const TAG_PUBLISH_RECORD: u8 = 0x0a;
/// A request: `fetch_record` (field 2).
const TAG_FETCH_RECORD: u8 = 0x12;
/// A request: `publish_bundle` (field 3).
const TAG_PUBLISH_BUNDLE: u8 = 0x1a;
/// A request: `publish_prekeys` (field 4).
const TAG_PUBLISH_PREKEYS: u8 = 0x22;
/// A request: `fetch_bundle` (field 5).
const TAG_FETCH_BUNDLE: u8 = 0x2a;
/// A response: `error` (field 6).
const TAG_ERROR: u8 = 0x32;

/// The largest encoded request that starts with `first_byte`. A transport uses
/// it to stop reading a stream at the cap of the message it carries.
///
/// # Errors
/// [`DirectoryWireError::UnknownBody`] for a byte that is no request tag.
pub const fn request_cap(first_byte: u8) -> Result<usize, DirectoryWireError> {
    match first_byte {
        TAG_PUBLISH_RECORD => Ok(MAX_DIRECTORY_MESSAGE_BYTES),
        TAG_FETCH_RECORD | TAG_FETCH_BUNDLE => Ok(MAX_FETCH_REQUEST_BYTES),
        TAG_PUBLISH_BUNDLE => Ok(MAX_DEVICE_BUNDLE_BYTES + ENVELOPE_FRAMING_BYTES),
        TAG_PUBLISH_PREKEYS => Ok(MAX_PUBLISH_PREKEYS_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES),
        _ => Err(DirectoryWireError::UnknownBody),
    }
}

/// The largest encoded response that starts with `first_byte`.
///
/// # Errors
/// [`DirectoryWireError::UnknownBody`] for a byte that is no response tag.
pub const fn response_cap(first_byte: u8) -> Result<usize, DirectoryWireError> {
    match first_byte {
        TAG_PUBLISH_RECORD | TAG_PUBLISH_BUNDLE | TAG_PUBLISH_PREKEYS | TAG_ERROR => {
            Ok(MAX_SMALL_RESPONSE_BYTES)
        }
        TAG_FETCH_RECORD => Ok(MAX_DIRECTORY_MESSAGE_BYTES),
        TAG_FETCH_BUNDLE => Ok(MAX_FETCH_BUNDLE_RESPONSE_BYTES),
        _ => Err(DirectoryWireError::UnknownBody),
    }
}

/// Checks `bytes` against the stream cap and the cap of its kind, before any
/// decoding. `cap_of` is [`request_cap`] or [`response_cap`].
///
/// # Errors
/// [`DirectoryWireError::TooLarge`] over a cap, [`DirectoryWireError::UnknownBody`]
/// for an empty message or an unknown first byte.
pub(super) fn check(
    bytes: &[u8],
    cap_of: fn(u8) -> Result<usize, DirectoryWireError>,
) -> Result<(), DirectoryWireError> {
    if bytes.len() > MAX_DIRECTORY_MESSAGE_BYTES {
        return Err(DirectoryWireError::TooLarge {
            len: bytes.len(),
            max: MAX_DIRECTORY_MESSAGE_BYTES,
        });
    }
    let first = bytes.first().ok_or(DirectoryWireError::UnknownBody)?;
    let max = cap_of(*first)?;
    if bytes.len() > max {
        return Err(DirectoryWireError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    Ok(())
}

const _: () = assert!(MAX_RECORD_FIELD_BYTES == 65_520);
const _: () =
    assert!(MAX_DEVICE_BUNDLE_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_FETCH_BUNDLE_RESPONSE_BYTES);
const _: () = assert!(
    MAX_PUBLISH_PREKEYS_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_DIRECTORY_MESSAGE_BYTES
);
