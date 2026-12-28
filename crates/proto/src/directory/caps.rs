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

use super::DirectoryWireError;
use super::handle_limits::{
    MAX_FETCH_HANDLES_RESPONSE_BYTES, MAX_HANDLE_READ_REQUEST_BYTES,
    MAX_PUBLISH_HANDLE_REQUEST_BYTES,
};
use super::limits::{
    ENVELOPE_FRAMING_BYTES, MAX_DEVICE_BUNDLE_BYTES, MAX_DIRECTORY_MESSAGE_BYTES,
    MAX_FETCH_BUNDLE_RESPONSE_BYTES, MAX_FETCH_REQUEST_BYTES, MAX_OPEN_NETWORK_REQUEST_BYTES,
    MAX_PROVE_ACCESS_REQUEST_BYTES, MAX_PROVE_ACCESS_RESPONSE_BYTES,
    MAX_PUBLISH_PREKEYS_REQUEST_BYTES, MAX_SMALL_RESPONSE_BYTES,
};

/// A request: `DirectoryRequest.publish_record` (field 1).
const TAG_PUBLISH_RECORD: u8 = 0x0a;
/// A request: `fetch_record` (field 2).
const TAG_FETCH_RECORD: u8 = 0x12;
/// A request: `publish_bundle` (field 3).
const TAG_PUBLISH_BUNDLE: u8 = 0x1a;
/// A request: `publish_prekeys` (field 4, wire type 2). `0x22` is
/// `(4 << 3) | 2`: field number 4 shifted past the 3 wire-type bits, then wire
/// type 2 (length-delimited). The request decoder counts the entries of this
/// body before protobuf reads them.
pub(super) const TAG_PUBLISH_PREKEYS: u8 = 0x22;
/// A request: `fetch_bundle` (field 5).
const TAG_FETCH_BUNDLE: u8 = 0x2a;
/// A request: `publish_handle` (field 6).
const TAG_PUBLISH_HANDLE: u8 = 0x32;
/// A request: `lookup_handle` (field 7).
const TAG_LOOKUP_HANDLE: u8 = 0x3a;
/// A request: `search_handles` (field 8).
const TAG_SEARCH_HANDLES: u8 = 0x42;
/// A request and its response: `open_network` (field 9 of both).
pub(super) const TAG_OPEN_NETWORK: u8 = 0x4a;
/// A request and its response: `prove_access` (field 10 of both).
const TAG_PROVE_ACCESS: u8 = 0x52;
/// A response: `error` (field 6).
const TAG_ERROR: u8 = 0x32;
/// A response: `fetch_handles` (field 7).
const TAG_FETCH_HANDLES: u8 = 0x3a;
/// A response: `publish_handle` (field 8).
const TAG_PUBLISH_HANDLE_RESPONSE: u8 = 0x42;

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
        TAG_PUBLISH_HANDLE => Ok(MAX_PUBLISH_HANDLE_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES),
        TAG_LOOKUP_HANDLE | TAG_SEARCH_HANDLES => {
            Ok(MAX_HANDLE_READ_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES)
        }
        TAG_OPEN_NETWORK => Ok(MAX_OPEN_NETWORK_REQUEST_BYTES),
        TAG_PROVE_ACCESS => Ok(MAX_PROVE_ACCESS_REQUEST_BYTES),
        _ => Err(DirectoryWireError::UnknownBody),
    }
}

/// The largest encoded response that starts with `first_byte`.
///
/// # Errors
/// [`DirectoryWireError::UnknownBody`] for a byte that is no response tag.
pub const fn response_cap(first_byte: u8) -> Result<usize, DirectoryWireError> {
    match first_byte {
        TAG_PUBLISH_RECORD
        | TAG_PUBLISH_BUNDLE
        | TAG_PUBLISH_PREKEYS
        | TAG_PUBLISH_HANDLE_RESPONSE
        | TAG_OPEN_NETWORK
        | TAG_ERROR => Ok(MAX_SMALL_RESPONSE_BYTES),
        TAG_FETCH_RECORD => Ok(MAX_DIRECTORY_MESSAGE_BYTES),
        TAG_FETCH_BUNDLE => Ok(MAX_FETCH_BUNDLE_RESPONSE_BYTES),
        TAG_PROVE_ACCESS => Ok(MAX_PROVE_ACCESS_RESPONSE_BYTES),
        TAG_FETCH_HANDLES => Ok(MAX_FETCH_HANDLES_RESPONSE_BYTES + ENVELOPE_FRAMING_BYTES),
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
