// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device to the existing device (ADR 0025 section 2.8.4, "The reply"): the
//! writer the new device runs and the strict reader of rule A3.
//!
//! Layout: `u8 reply_version (1) || u8 kind (1 confirmed, 2 refused)`, and for kind 1 `||
//! permanent_device_auth_public_key (33) || u8 grant_count || grants`. A reply of kind `0x02` is
//! exactly 2 bytes; one of kind `0x01` is exactly `36 + sum of grant lengths`; no trailing byte.
//! The grants are write-grant records of the new device's own mailboxes, at most one per network,
//! strictly ascending by network id, so one reply has one encoding.
//!
//! The reply may carry private write keys, so the writer builds the padded plaintext inside one
//! `SecretPayload` (ADR 0021 section 2.2, "Secret exits") and never passes it through a plain
//! `Vec`. It is a plain ratchet message (the new device answers as responder), so its padding is
//! the plain ratchet layout of `pigeon_core::padding` (padding version 2, ADR 0011 section 2.6):
//! the header `padding::ratchet_header` writes, with its fresh bytes, and the smallest bucket that
//! holds the reply.

use pigeon_core::padding;
use pigeon_crypto::{
    secret_payload::SecretPayload,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
pub use pigeon_new_device::ReplyError;

use crate::identifiers::{DEVICE_KEY_BYTES, DeviceAuthPublicKey};

/// The only reply version (ADR 0025 section 2.8.4).
pub const REPLY_VERSION: u8 = 1;

const KIND_CONFIRMED: u8 = 1;
const KIND_REFUSED: u8 = 2;

/// The length of a reply of kind "refused".
pub const REFUSED_REPLY_BYTES: usize = 2;

/// The bytes before the first grant of a reply of kind "confirmed": version,
/// kind, the 33-byte key and the grant count.
pub const CONFIRMED_REPLY_HEADER_BYTES: usize = 2 + DEVICE_KEY_BYTES + 1;

/// A reply that passed the strict reader.
#[expect(
    clippy::exhaustive_enums,
    reason = "the two kinds of the reply wire format: a third kind is a format change that every \
              reader of the kind byte must meet, so a caller's match names both"
)]
pub enum ParsedReply {
    /// The new device confirmed the account number and gives its permanent
    /// device key and the write grants of its own mailboxes.
    Confirmed(ConfirmedReply),
    /// The new device refused (the numbers differ): the linking is cancelled.
    Refused,
}

/// The content of a reply of kind "confirmed". The grants hold private write
/// keys: no `Debug`, `Clone` or `Display`.
pub struct ConfirmedReply {
    device_key: DeviceAuthPublicKey,
    grants: Vec<ReceivedWriteGrant>,
}

impl ConfirmedReply {
    /// The permanent device authentication key the new device offers.
    #[must_use]
    pub const fn device_key(&self) -> &DeviceAuthPublicKey {
        &self.device_key
    }

    /// The write grants of the new device's own mailboxes, ascending by
    /// network id.
    #[must_use]
    pub fn grants(&self) -> &[ReceivedWriteGrant] {
        &self.grants
    }

    /// Consumes the reply and returns the device key and the grants, which the
    /// caller then owns (and wipes on drop).
    #[must_use]
    pub fn into_parts(self) -> (DeviceAuthPublicKey, Vec<ReceivedWriteGrant>) {
        (self.device_key, self.grants)
    }
}

/// What a reply says, to be written.
#[non_exhaustive]
pub enum ReplyBody<'a> {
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
pub fn write_reply(body: &ReplyBody<'_>) -> Result<SecretPayload, ReplyError> {
    let length = reply_length(body)?;
    let size = padding::ratchet_padded_size(length)?;
    let mut payload = SecretPayload::with_capacity(size)?;
    payload.extend_from_slice(&padding::ratchet_header(length)?)?;
    payload.extend_from_slice(&[REPLY_VERSION])?;
    match body {
        ReplyBody::Refused => payload.extend_from_slice(&[KIND_REFUSED])?,
        ReplyBody::Confirmed { device_key, grants } => {
            payload.extend_from_slice(&[KIND_CONFIRMED])?;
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
        ReplyBody::Refused => Ok(REFUSED_REPLY_BYTES),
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

/// Unpads the plaintext of a reply canonically (the plain ratchet layout,
/// padding version 2, in the smallest bucket that holds it) and reads it
/// strictly (rule A3).
///
/// # Errors
///
/// [`ReplyError::Padding`] for a plaintext that is not canonically padded; the
/// other variants for the first layout rule the reply breaks.
pub fn read_padded_reply(plaintext: &[u8]) -> Result<ParsedReply, ReplyError> {
    parse_reply(padding::unpad_ratchet(plaintext)?)
}

/// Reads `reply` strictly: version, kind, exact length, canonical key, grant
/// count and order.
///
/// # Errors
///
/// A [`ReplyError`] naming the first rule the reply breaks.
pub fn parse_reply(reply: &[u8]) -> Result<ParsedReply, ReplyError> {
    let [version, kind, rest @ ..] = reply else {
        return Err(ReplyError::Truncated);
    };
    if *version != REPLY_VERSION {
        return Err(ReplyError::UnknownVersion);
    }
    match *kind {
        KIND_REFUSED if rest.is_empty() => Ok(ParsedReply::Refused),
        KIND_REFUSED => Err(ReplyError::TrailingBytes),
        KIND_CONFIRMED => parse_confirmed(rest).map(ParsedReply::Confirmed),
        _ => Err(ReplyError::UnknownKind),
    }
}

fn parse_confirmed(body: &[u8]) -> Result<ConfirmedReply, ReplyError> {
    let (key, rest) = body
        .split_at_checked(DEVICE_KEY_BYTES)
        .ok_or(ReplyError::Truncated)?;
    let device_key =
        DeviceAuthPublicKey::from_serialized(key).map_err(|_| ReplyError::KeyNotCanonical)?;
    let (&count, mut rest) = rest.split_first().ok_or(ReplyError::Truncated)?;
    let mut grants: Vec<ReceivedWriteGrant> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (grant, used) = WriteGrant::parse_prefix(rest)?;
        rest = rest.get(used..).ok_or(ReplyError::Truncated)?;
        if grants.last().is_some_and(|previous| {
            previous.network_id().as_bytes() >= grant.network_id().as_bytes()
        }) {
            return Err(ReplyError::GrantsNotAscending);
        }
        grants.push(grant);
    }
    if !rest.is_empty() {
        return Err(ReplyError::TrailingBytes);
    }
    Ok(ConfirmedReply { device_key, grants })
}

#[cfg(test)]
mod tests;
