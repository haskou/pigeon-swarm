// SPDX-License-Identifier: AGPL-3.0-only
//! The one-body check of an envelope that is a protobuf `oneof` (SL-PS827
//! round 2, SL-PS831): shared by the `/pigeon/mailbox/1` request and response
//! decoders and the `/pigeon/directory/0` request and response decoders of
//! `pigeon-net`, so the arithmetic and the varint rules exist once. The entry
//! walk of a mailbox blob response (PS-835) reads its fields through
//! `split_length_delimited`, the same reader.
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
/// walks the body (PS-835) reads exactly the bytes the check has bounded.
///
/// # Errors
/// As [`check_one_body_field`].
pub fn one_body_contents(bytes: &[u8]) -> Result<&[u8], OneBodyError> {
    // Why here: every current caller has refused such a first byte already
    // (`caps::check` in `pigeon-net`, the cap lookup of `mailbox_v1`), so this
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

/// The value and the encoded length of the length varint at the start of
/// `bytes`. A varint has at most 10 bytes; one whose last byte is zero after a
/// first byte has a shorter encoding and is not canonical.
fn read_length_varint(bytes: &[u8]) -> Result<(usize, usize), OneBodyError> {
    let mut value: u64 = 0;
    for (index, byte) in bytes.iter().take(MAX_VARINT_BYTES).enumerate() {
        let payload = u64::from(byte & 0x7F);
        // The tenth byte holds bit 63 only; more would not fit 64 bits.
        if index == MAX_VARINT_BYTES - 1 && payload > 1 {
            return Err(OneBodyError::Malformed);
        }
        let shift = 7 * u32::try_from(index).map_err(|_| OneBodyError::Malformed)?;
        value |= payload << shift;
        if byte & 0x80 == 0 {
            if index > 0 && *byte == 0 {
                return Err(OneBodyError::NotCanonical);
            }
            let value = usize::try_from(value).map_err(|_| OneBodyError::Malformed)?;
            return Ok((value, index + 1));
        }
    }
    Err(OneBodyError::Malformed)
}

#[cfg(test)]
mod tests;
