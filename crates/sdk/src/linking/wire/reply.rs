// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device to the existing device (ADR 0025 section 2.8.4, "The reply"): the
//! writer the new device runs. The layout and the strict reader of rule A3 are in
//! `pigeon_core::linking::reply`.
//!
//! The reply may carry private write keys, so the writer builds the padded plaintext inside one
//! `SecretPayload` (ADR 0021 section 2.2, "Secret exits") and never passes it through a plain
//! `Vec`. It is a plain ratchet message (the new device answers as responder), so its padding is
//! the plain ratchet layout of `pigeon_core::padding` (padding version 2, ADR 0011 section 2.6):
//! the header `padding::ratchet_header` writes, with its fresh bytes, and the smallest bucket that
//! holds the reply.

use pigeon_core::{
    linking::reply::{
        CONFIRMED_REPLY_HEADER_BYTES, KIND_CONFIRMED, REPLY_VERSION, ReplyError as ReplyReadError,
    },
    padding,
};
use pigeon_crypto::{
    secret_payload::SecretPayload, session::linking::REFUSED_REPLY_BODY, write_grant::WriteGrant,
};
pub use pigeon_new_device::ReplyError;

use crate::identifiers::DeviceAuthPublicKey;

/// What a reply says, to be written.
pub(crate) enum ReplyBody<'a> {
    /// Kind "confirmed" with the permanent key and the grants of the new
    /// device's own mailboxes, ascending by network id.
    Confirmed {
        /// The permanent device key (never the temporary one).
        device_key: &'a DeviceAuthPublicKey,
        /// The write grants, ascending by network id, at most one per network.
        grants: &'a [WriteGrant],
    },
    /// Kind "refused".
    Refused,
}

/// Writes the padded plaintext of `body` into one `SecretPayload`.
///
/// # Errors
///
/// [`ReplyError::GrantsNotAscending`] and [`ReplyError::TooManyGrants`] for
/// grants the reader would refuse; [`ReplyError::Padding`] when the reply
/// passes the largest padded size.
pub(crate) fn write_reply(body: &ReplyBody<'_>) -> Result<SecretPayload, ReplyError> {
    let length = reply_length(body)?;
    let size = padding::ratchet_padded_size(length)?;
    let mut payload = SecretPayload::with_capacity(size)?;
    payload.extend_from_slice(&padding::ratchet_header(length)?)?;
    match body {
        // The body `pigeon-crypto` accepts for the refused reply: its one
        // definition (ADR 0025 section 9.7).
        ReplyBody::Refused => payload.extend_from_slice(&REFUSED_REPLY_BODY)?,
        ReplyBody::Confirmed { device_key, grants } => {
            payload.extend_from_slice(&[REPLY_VERSION, KIND_CONFIRMED])?;
            payload.extend_from_slice(&device_key.serialize())?;
            let count = u8::try_from(grants.len()).map_err(|_| ReplyError::TooManyGrants)?;
            payload.extend_from_slice(&[count])?;
            for grant in *grants {
                grant.append_to(&mut payload)?;
            }
        }
    }
    payload.pad_with_zeros_to(size)?;
    Ok(payload)
}

/// The bytes of the reply before padding, after checking the grant order.
fn reply_length(body: &ReplyBody<'_>) -> Result<usize, ReplyError> {
    match body {
        ReplyBody::Refused => Ok(REFUSED_REPLY_BODY.len()),
        ReplyBody::Confirmed { grants, .. } => {
            if u8::try_from(grants.len()).is_err() {
                return Err(ReplyError::TooManyGrants);
            }
            let ascending = grants.windows(2).all(|pair| {
                matches!(pair, [left, right]
                    if left.network_id().as_bytes() < right.network_id().as_bytes())
            });
            if !ascending {
                return Err(ReplyError::GrantsNotAscending);
            }
            Ok(CONFIRMED_REPLY_HEADER_BYTES
                + grants.iter().map(WriteGrant::encoded_len).sum::<usize>())
        }
    }
}

/// The refusal of the reader as an error of the linking.
pub(crate) const fn reply_error(error: ReplyReadError) -> ReplyError {
    match error {
        ReplyReadError::UnknownVersion => ReplyError::UnknownVersion,
        ReplyReadError::UnknownKind => ReplyError::UnknownKind,
        ReplyReadError::Truncated => ReplyError::Truncated,
        ReplyReadError::TrailingBytes => ReplyError::TrailingBytes,
        ReplyReadError::KeyNotCanonical => ReplyError::KeyNotCanonical,
        ReplyReadError::GrantsNotAscending => ReplyError::GrantsNotAscending,
        ReplyReadError::Grant(error) => ReplyError::Grant(error),
        ReplyReadError::Padding(error) => ReplyError::Padding(error),
    }
}

#[cfg(test)]
mod tests;
