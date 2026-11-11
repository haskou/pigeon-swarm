// SPDX-License-Identifier: AGPL-3.0-only
//! How much of a `/pigeon/mailbox/1` stream the reader takes, chosen from the
//! first byte of the message (ADR 0025 section 2.5, card PS-618), the pattern
//! of the directory reader (`crate::directory::codec`).
//!
//! A mailbox message is an envelope with one body, and the encoder writes that
//! body first, so the first byte is the tag of the body: the field number shifted
//! left by three and the wire type 2 (length-delimited). For the linking
//! messages and the confirms the cap is small and exact, so the reader stops
//! there instead of taking the 256 KiB the `Put` messages need; a publish
//! stream of 300 KiB is read for 1 906 bytes, a mailbox confirm stream for
//! 2 961. Every other first byte, including the tag of an
//! envelope that starts with an unknown field, keeps the overall cap, and
//! `pigeon-proto` then applies the cap of the variant it finds and the canonical
//! check, so a message whose body is not first is refused there, never accepted.
//!
//! The tag values are the field numbers of `mailbox_v1.proto`; the caps are the
//! constants of `pigeon-proto` (ADR 0025 section 2.5, ADR 0021 section 2.12),
//! not new numbers.

use std::io;

use libp2p::futures::{AsyncRead, AsyncReadExt as _};
use pigeon_proto::mailbox_v1::{
    MailboxV1Error,
    limits::{
        MAX_CLOSE_LINKING_REQUEST_BYTES, MAX_CONFIRM_INTRO_REQUEST_BYTES,
        MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES, MAX_CONFIRM_MAILBOX_REQUEST_BYTES,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES, MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    },
};

/// `MailboxRequest.publish_linking_bundle` (field 8, wire type 2).
pub(super) const PUBLISH_LINKING_BUNDLE_TAG: u8 = (8 << 3) | 2;
/// `MailboxRequest.fetch_linking_bundle` (field 9, wire type 2).
pub(super) const FETCH_LINKING_BUNDLE_TAG: u8 = (9 << 3) | 2;
/// `MailboxRequest.close_linking` (field 10, wire type 2).
pub(super) const CLOSE_LINKING_TAG: u8 = (10 << 3) | 2;
/// `MailboxRequest.confirm_linking_intro` (field 11, wire type 2).
pub(super) const CONFIRM_LINKING_INTRO_TAG: u8 = (11 << 3) | 2;
/// `MailboxRequest.confirm_mailbox` (field 12, wire type 2).
pub(super) const CONFIRM_MAILBOX_TAG: u8 = (12 << 3) | 2;
/// `MailboxRequest.confirm_intro` (field 13, wire type 2).
pub(super) const CONFIRM_INTRO_TAG: u8 = (13 << 3) | 2;
/// `MailboxResponse.fetch_linking_bundle` (field 11, wire type 2).
pub(super) const FETCH_LINKING_BUNDLE_RESPONSE_TAG: u8 = (11 << 3) | 2;

/// The requests with a tight cap, by the tag of their body: the linking
/// requests (ADR 0025 section 2.5) and the three confirms (ADR 0025 section
/// 2.8.3, ADR 0021 section 2.12). The one table the reader and its tests
/// read, so a kind added here is skipped by the test of the overall cap.
pub(super) const TIGHT_REQUEST_CAPS: [(u8, usize); 6] = [
    (
        PUBLISH_LINKING_BUNDLE_TAG,
        MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
    ),
    (
        FETCH_LINKING_BUNDLE_TAG,
        MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
    ),
    (CLOSE_LINKING_TAG, MAX_CLOSE_LINKING_REQUEST_BYTES),
    (
        CONFIRM_LINKING_INTRO_TAG,
        MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES,
    ),
    (CONFIRM_MAILBOX_TAG, MAX_CONFIRM_MAILBOX_REQUEST_BYTES),
    (CONFIRM_INTRO_TAG, MAX_CONFIRM_INTRO_REQUEST_BYTES),
];

/// The most a request that starts with `first_byte` may be: its tight cap
/// from [`TIGHT_REQUEST_CAPS`], else the overall cap (the `Put` messages).
pub(super) const fn request_cap(first_byte: u8) -> usize {
    let mut index = 0;
    while index < TIGHT_REQUEST_CAPS.len() {
        let (tag, cap) = TIGHT_REQUEST_CAPS[index];
        if tag == first_byte {
            return cap;
        }
        index += 1;
    }
    MAX_REQUEST_BYTES
}

/// The most a response that starts with `first_byte` may be.
pub(super) const fn response_cap(first_byte: u8) -> usize {
    match first_byte {
        FETCH_LINKING_BUNDLE_RESPONSE_TAG => MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES,
        _ => MAX_RESPONSE_BYTES,
    }
}

/// Reads one message: its first byte, then at most the cap of that kind of
/// message plus one more byte (enough for the decoder to refuse it). The bytes
/// are never more than `cap + 1`, whatever the peer sends.
pub(super) async fn read_capped<T>(io: &mut T, cap_of: fn(u8) -> usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut first = [0_u8; 1];
    if io.read(&mut first).await? == 0 {
        return Ok(Vec::new());
    }
    let cap = cap_of(first[0]);
    // Fail closed: a cap that does not fit the reader's width is an error of the
    // stream, never "no limit".
    let rest = u64::try_from(cap).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            MailboxV1Error::TooLarge { len: cap, max: cap },
        )
    })?;
    let mut buffer = first.to_vec();
    // `cap + 1` bytes in all: `cap` is the largest message, one more refuses it.
    io.take(rest).read_to_end(&mut buffer).await?;
    Ok(buffer)
}
