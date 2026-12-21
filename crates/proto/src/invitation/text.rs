// SPDX-License-Identifier: AGPL-3.0-only
//! The text form of an invitation, which is also the content of its QR code:
//! `PIGEON://INVITE/` and the Crockford base32 of the payload (ADR 0025
//! section 9.3 for the alphabet, the bit order and the padding), upper case,
//! no separators.
//!
//! The reader works in this order, so no work is done on a hostile input
//! before its cheap limits: refuse an input over the raw cap before looking at
//! it; drop one trailing LF or CRLF and nothing else; match the prefix in
//! either case (RFC 3986 section 3.1: a scheme is case-insensitive); refuse a
//! body that cannot be a payload within its cap; decode in either case,
//! refusing a non-canonical length or a padding bit that is not zero. Any
//! character outside the alphabet is refused, never folded or skipped.

use zeroize::Zeroizing;

use super::{
    InvitationError,
    limits::{MAX_SYMBOLS, MAX_TEXT_BYTES, PREFIX},
};
use crate::crockford;

/// The payload bytes of the text `input`.
///
/// The symbols and the payload may hold the admission token, so both buffers
/// are wiped on drop, also on a refusal half way, and allocated once.
pub(super) fn payload_of(input: &[u8]) -> Result<Zeroizing<Vec<u8>>, InvitationError> {
    if input.len() > MAX_TEXT_BYTES {
        return Err(InvitationError::TooLong);
    }
    let body = body_of(without_line_end(input))?;
    if body.len() > MAX_SYMBOLS {
        return Err(InvitationError::PayloadTooLong);
    }
    let symbols = symbols_of(body)?;
    crockford::decode(&symbols).ok_or(InvitationError::Malformed)
}

/// Whether `value` holds the invitation prefix `PIGEON://INVITE/` anywhere, in
/// any letter case: an invitation, or a part of one that starts at the prefix,
/// where a path or a name belongs. The refusal of a caller never repeats the
/// value, so a text that is not an invitation yet cannot leak through it.
#[must_use]
pub fn holds_invitation_prefix(value: &[u8]) -> bool {
    value
        .windows(PREFIX.len())
        .any(|window| window.eq_ignore_ascii_case(PREFIX.as_bytes()))
}

/// `input` without one trailing LF or CRLF.
fn without_line_end(input: &[u8]) -> &[u8] {
    input
        .strip_suffix(b"\r\n")
        .or_else(|| input.strip_suffix(b"\n"))
        .unwrap_or(input)
}

/// What follows the prefix of `text`, which is matched in either case.
fn body_of(text: &[u8]) -> Result<&[u8], InvitationError> {
    let (head, body) = text
        .split_at_checked(PREFIX.len())
        .ok_or(InvitationError::Malformed)?;
    if head.eq_ignore_ascii_case(PREFIX.as_bytes()) {
        Ok(body)
    } else {
        Err(InvitationError::Malformed)
    }
}

/// The value of every character of `body`, or a refusal for the first one
/// outside the alphabet.
fn symbols_of(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, InvitationError> {
    let mut symbols = Zeroizing::new(Vec::with_capacity(body.len()));
    for &character in body {
        let value = crockford::symbol_value(char::from(character));
        symbols.push(value.ok_or(InvitationError::Malformed)?);
    }
    Ok(symbols)
}
