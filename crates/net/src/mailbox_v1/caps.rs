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

use std::{io, sync::Arc};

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

use super::{ByteBudget, Reserve};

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

/// What [`read_capped_within`] took from a stream.
pub(super) enum Admitted {
    /// The message bytes (empty for an empty stream) and the reserve that holds
    /// them in the budget (`None` for an empty stream, which held nothing).
    Read {
        bytes: Vec<u8>,
        reserve: Option<Reserve>,
    },
    /// The cap named by the first byte does not fit the budget: nothing but
    /// that byte was read.
    OverBudget,
}

/// Reads one message: its first byte, then at most the cap of that kind of
/// message plus one more byte (enough for the decoder to refuse it). The bytes
/// are never more than `cap + 1`, whatever the peer sends.
pub(super) async fn read_capped<T>(io: &mut T, cap_of: fn(u8) -> usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let Some((first, cap)) = read_first(io, cap_of).await? else {
        return Ok(Vec::new());
    };
    read_rest(io, first, cap).await
}

/// Like [`read_capped`], with the cap of the message reserved in `budget`
/// **between the first byte and every other byte** (PS-596, holder
/// SL-HOLD-PS596 H1): a request that does not fit the budget is refused after
/// its first byte and before any body byte is read, at the cost of one byte,
/// one atomic operation and the short answer. The reserve is of the cap, the
/// most the message may be, not of what it turns out to be: the cap is what the
/// buffer is allowed to grow to.
pub(super) async fn read_capped_within<T>(
    io: &mut T,
    cap_of: fn(u8) -> usize,
    budget: &Arc<ByteBudget>,
) -> io::Result<Admitted>
where
    T: AsyncRead + Unpin + Send,
{
    let Some((first, cap)) = read_first(io, cap_of).await? else {
        return Ok(Admitted::Read {
            bytes: Vec::new(),
            reserve: None,
        });
    };
    let Some(reserve) = budget.try_acquire(cap) else {
        return Ok(Admitted::OverBudget);
    };
    let bytes = read_rest(io, first, cap).await?;
    Ok(Admitted::Read {
        bytes,
        reserve: Some(reserve),
    })
}

/// The first byte of the message and the cap it names, or `None` for a stream
/// that ended before it.
async fn read_first<T>(io: &mut T, cap_of: fn(u8) -> usize) -> io::Result<Option<(u8, usize)>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut first = [0_u8; 1];
    if io.read(&mut first).await? == 0 {
        return Ok(None);
    }
    Ok(Some((first[0], cap_of(first[0]))))
}

/// The rest of the message after `first`: at most `cap` more bytes.
async fn read_rest<T>(io: &mut T, first: u8, cap: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    // Fail closed: a cap that does not fit the reader's width is an error of the
    // stream, never "no limit".
    let rest = u64::try_from(cap).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            MailboxV1Error::TooLarge { len: cap, max: cap },
        )
    })?;
    let mut buffer = vec![first];
    // `cap + 1` bytes in all: `cap` is the largest message, one more refuses it.
    io.take(rest).read_to_end(&mut buffer).await?;
    Ok(buffer)
}
