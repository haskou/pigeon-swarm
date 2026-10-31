// SPDX-License-Identifier: AGPL-3.0-only
//! What `Response::decode` reads from the bytes of a response before protobuf
//! runs (PS-835): that the body is the one field of the envelope, and, for the
//! two responses that carry repeated entries, how many entries it holds.
//!
//! Why: protobuf collects every entry of a `repeated bytes` field into a
//! `Vec` before any cap applies, and an empty entry costs two bytes on the
//! wire but a whole `Vec<u8>` (24 bytes) in memory. A response of 1 MiB made
//! of empty blobs or names would make protobuf allocate more than 500 000
//! items, and the count is checked only after that. Walking the entries
//! first, with the count checked before the next entry is read, bounds the
//! work to the caps whatever the bytes say.

use super::{MailboxV1Error, limits::MAX_GET_BLOBS};
use crate::one_body::{one_body_contents, split_length_delimited};

/// Tag of `MailboxResponse.get` (field 2, wire type 2).
const GET_ENVELOPE_TAG: u8 = (2 << 3) | 2;
/// Tag of `MailboxResponse.read_intro` (field 8, wire type 2).
const READ_INTRO_ENVELOPE_TAG: u8 = (8 << 3) | 2;
/// Tag of `blobs` (field 1, wire type 2) in `GetResponse` and
/// `ReadIntroResponse`.
const BLOB_ENTRY_TAG: u8 = (1 << 3) | 2;
/// Tag of `names` (field 2, wire type 2) in `ReadIntroResponse`.
const NAME_ENTRY_TAG: u8 = (2 << 3) | 2;

/// The checks of [`Response::decode`](super::Response::decode) that need no
/// protobuf: the one-body check of every response, then the entry walk of a
/// `Get` or `ReadIntro` body.
///
/// Empty bytes pass: they have no body, and the parse refuses them as
/// [`MailboxV1Error::MissingBody`].
///
/// # Errors
/// The one-body refusals ([`MailboxV1Error::Malformed`], a body cut short or
/// a first byte that is no field tag; [`MailboxV1Error::NotCanonical`], a
/// padded length or bytes after the body) and the refusals of
/// [`check_entry_counts`].
pub(super) fn check_before_protobuf(bytes: &[u8]) -> Result<(), MailboxV1Error> {
    let Some(&envelope_tag) = bytes.first() else {
        return Ok(());
    };
    let body = one_body_contents(bytes)?;
    check_entry_counts(envelope_tag, body)
}

/// Walks the entries of the body of a `Get` (`envelope_tag` 0x12) or
/// `ReadIntro` (0x42) response and refuses the first entry past the cap, any
/// other field and any other wire type. Any other envelope tag is not walked.
///
/// The cap is [`MAX_GET_BLOBS`] for blobs and for names: an intro read has one
/// name per blob (ADR 0025 §2.8.3), and
/// [`MAX_READ_INTRO_RESPONSE_BYTES`](super::limits::MAX_READ_INTRO_RESPONSE_BYTES)
/// is sized for exactly that many of each.
///
/// The count is checked when an entry's tag is read, before the entry is
/// read, so the walk stops at entry cap + 1 whatever follows it, and it reads
/// each entry through [`split_length_delimited`], so a cut-short or padded
/// entry is refused and nothing indexes past the end. Entries of the two
/// fields in any order pass here; the canonical re-encode check after
/// protobuf refuses an order the encoder never writes.
///
/// # Errors
/// [`MailboxV1Error::TooManyBlobs`] and [`MailboxV1Error::TooManyNames`]
/// with the count at the refusal (cap + 1); [`MailboxV1Error::NotCanonical`]
/// for a tag that is not an entry of this response or is not one byte, and
/// the [`MailboxV1Error::Malformed`] or [`MailboxV1Error::NotCanonical`] of
/// an entry whose length is cut short or padded.
fn check_entry_counts(envelope_tag: u8, body: &[u8]) -> Result<(), MailboxV1Error> {
    let names_allowed = match envelope_tag {
        GET_ENVELOPE_TAG => false,
        READ_INTRO_ENVELOPE_TAG => true,
        _ => return Ok(()),
    };
    let mut blobs = 0_usize;
    let mut names = 0_usize;
    let mut rest = body;
    while let Some((&tag, after_tag)) = rest.split_first() {
        match tag {
            BLOB_ENTRY_TAG => count_entry(&mut blobs, MailboxV1Error::TooManyBlobs)?,
            NAME_ENTRY_TAG if names_allowed => {
                count_entry(&mut names, MailboxV1Error::TooManyNames)?;
            }
            _ => return Err(MailboxV1Error::NotCanonical),
        }
        let (_entry, after_entry) = split_length_delimited(after_tag)?;
        rest = after_entry;
    }
    Ok(())
}

/// Counts one more entry, refusing it when the count is already at the cap.
fn count_entry(
    count: &mut usize,
    too_many: fn(usize) -> MailboxV1Error,
) -> Result<(), MailboxV1Error> {
    if *count >= MAX_GET_BLOBS {
        return Err(too_many(*count + 1));
    }
    *count += 1;
    Ok(())
}
