// SPDX-License-Identifier: AGPL-3.0-only
//! The one-body check of an envelope that is a protobuf `oneof`: shared by
//! the `/pigeon/mailbox/1` request and response decoders and the
//! `/pigeon/directory/0` request and response decoders of [`crate::directory`], so
//! the arithmetic and the varint rules exist once. The entry walk of a
//! mailbox blob response reads its fields through `split_length_delimited`,
//! the same reader, and the entry counts of the directory and identity
//! records pass over a varint field through `skip_varint`.
//!
//! The check runs before protobuf reads anything. A protobuf `oneof` keeps the
//! last body it reads, so the first byte of a message does not fix the kind of
//! the message it carries: a small-cap body followed by a second, large body
//! passes the cap of the first, and protobuf would allocate every entry of the
//! second before the field checks refuse it.

/// Why [`check_one_body_field`] refused the bytes. Carries no content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OneBodyError {
    /// The length varint does not end, does not fit 64 bits, or the body it
    /// names runs past the end of the bytes.
    #[error("the body length is not a complete length-delimited field")]
    Malformed,
    /// The length varint is padded, or bytes follow the body: not the one
    /// canonical encoding of an envelope with one field.
    #[error("the envelope is not a single canonical body field")]
    NotCanonical,
}

/// Most bytes a protobuf varint has (it holds 64 bits, seven per byte).
const MAX_VARINT_BYTES: usize = 10;

/// Checks that the body whose tag is `bytes[0]` is the only field of the
/// envelope: its length varint is minimal and the body ends exactly at the end
/// of the bytes. Nothing the canonical encoding of an envelope with one body
/// produces is refused.
///
/// `bytes[0]` must be the one-byte tag of a length-delimited field (field
/// number 1 to 15, wire type 2); any other first byte is
/// [`OneBodyError::Malformed`], because no length varint follows it. Empty
/// bytes are [`OneBodyError::Malformed`] too.
///
/// # Errors
/// [`OneBodyError::Malformed`] for a first byte that is no such tag, a length
/// varint that does not end or does not fit 64 bits, or a body longer than
/// the bytes; [`OneBodyError::NotCanonical`] for a padded varint or bytes
/// after the body.
pub fn check_one_body_field(bytes: &[u8]) -> Result<(), OneBodyError> {
    one_body_contents(bytes).map(|_| ())
}

/// The bytes of the one body of the envelope `bytes`, after the same checks
/// as [`check_one_body_field`] and with the same errors, so a caller that
/// walks the body reads exactly the bytes the check has bounded.
///
/// # Errors
/// As [`check_one_body_field`].
pub fn one_body_contents(bytes: &[u8]) -> Result<&[u8], OneBodyError> {
    // Why here: every current caller has refused such a first byte already
    // (`caps::check` of `directory`, the cap lookup of `mailbox_v1`), so this
    // cannot be reached today; the function is public and checks its own
    // precondition so a new caller cannot skip it.
    if bytes
        .first()
        .is_some_and(|&tag| !is_length_delimited_tag(tag))
    {
        return Err(OneBodyError::Malformed);
    }
    let (contents, after) = split_length_delimited(bytes.get(1..).unwrap_or_default())?;
    if after.is_empty() {
        Ok(contents)
    } else {
        Err(OneBodyError::NotCanonical)
    }
}

/// Splits the length-delimited field that starts at `after_tag` (the bytes
/// after its tag) into its contents and what follows it. The one reader of a
/// length varint and of the extent it names, so the envelope check and the
/// entry walk of a response cannot disagree on them.
///
/// # Errors
/// [`OneBodyError::Malformed`] for a length varint that does not end or does
/// not fit 64 bits, or contents that run past the end of `after_tag`;
/// [`OneBodyError::NotCanonical`] for a padded length varint.
pub(crate) fn split_length_delimited(after_tag: &[u8]) -> Result<(&[u8], &[u8]), OneBodyError> {
    let (length, varint_len) = read_length_varint(after_tag)?;
    let rest = after_tag.get(varint_len..).unwrap_or_default();
    if length > rest.len() {
        return Err(OneBodyError::Malformed);
    }
    Ok(rest.split_at(length))
}

/// Whether `tag` is a complete one-byte tag (below `0x80`) of a field numbered
/// 1 to 15 with wire type 2 (length-delimited).
const fn is_length_delimited_tag(tag: u8) -> bool {
    const LENGTH_DELIMITED: u8 = 2;
    tag < 0x80 && tag >> 3 != 0 && tag & 0x07 == LENGTH_DELIMITED
}

/// The bytes after the varint at the start of `bytes`. A padded varint passes:
/// the canonical re-encode check that follows protobuf refuses it. The value is
/// not read, so a 64-bit value passes on a 32-bit target too.
///
/// # Errors
/// [`OneBodyError::Malformed`] for a varint that does not end or does not fit
/// 64 bits.
pub(crate) fn skip_varint(bytes: &[u8]) -> Result<&[u8], OneBodyError> {
    varint_end(bytes)
        .and_then(|end| bytes.get(end..))
        .ok_or(OneBodyError::Malformed)
}

/// The value and the encoded length of the length varint at the start of
/// `bytes`. One whose last byte is zero after a first byte has a shorter
/// encoding and is not canonical.
fn read_length_varint(bytes: &[u8]) -> Result<(usize, usize), OneBodyError> {
    let end = varint_end(bytes).ok_or(OneBodyError::Malformed)?;
    let varint = bytes.get(..end).unwrap_or_default();
    if end > 1 && varint.last() == Some(&0) {
        return Err(OneBodyError::NotCanonical);
    }
    let value = varint
        .iter()
        .rev()
        .fold(0_u64, |value, byte| (value << 7) + u64::from(byte & 0x7F));
    let value = usize::try_from(value).map_err(|_| OneBodyError::Malformed)?;
    Ok((value, end))
}

/// The length of the varint at the start of `bytes`: `None` when it does not
/// end within [`MAX_VARINT_BYTES`], or when it does not fit 64 bits (the tenth
/// byte holds bit 63 only).
fn varint_end(bytes: &[u8]) -> Option<usize> {
    let last = bytes
        .iter()
        .take(MAX_VARINT_BYTES)
        .position(|byte| byte & 0x80 == 0)?;
    let fits_64_bits =
        last < MAX_VARINT_BYTES - 1 || bytes.get(last).is_some_and(|byte| *byte <= 1);
    fits_64_bits.then_some(last + 1)
}

#[cfg(test)]
mod tests;
