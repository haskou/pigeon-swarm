// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of the new device to the existing device (ADR 0025 section 2.8.4,
//! "The reply"): the writer the new device runs and the strict reader of rule
//! A3.
//!
//! ```text
//! u8 reply_version (1) || u8 kind (1 confirmed, 2 refused)
//!   kind 1: || permanent_device_auth_public_key (33) || u8 grant_count || grants
//! ```
//!
//! A reply of kind `0x02` is exactly 2 bytes; one of kind `0x01` is exactly
//! `36 + sum of grant lengths`; no trailing byte. The grants are write-grant
//! records of the new device's own mailboxes, at most one per network, strictly
//! ascending by network id, so one reply has one encoding.
//!
//! The reply may carry private write keys, so the writer builds the padded
//! plaintext inside one `SecretPayload` (ADR 0021 section 2.5, "Secret
//! exits"): it never passes through a plain `Vec`. The padding is the normal
//! rule of `pigeon_core::padding` (the smallest bucket that holds the reply).

use pigeon_core::padding::{self, HEADER_BYTES, PADDED_PLAINTEXT_BYTES, PaddingError};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    secret_payload::{SecretPayload, SecretPayloadError},
    write_grant::{ReceivedWriteGrant, WriteGrant, WriteGrantError},
};

/// The only reply version (ADR 0025 section 2.8.4).
pub const REPLY_VERSION: u8 = 1;

/// The padding version byte of `pigeon_core::padding`, repeated here because
/// the padded plaintext is built inside a `SecretPayload` (a test reads the
/// result back with `padding::unpad`, so the two layouts cannot drift apart).
const PADDING_VERSION: u8 = 1;

const KIND_CONFIRMED: u8 = 1;
const KIND_REFUSED: u8 = 2;

/// The length of a reply of kind "refused".
pub const REFUSED_REPLY_BYTES: usize = 2;

/// The bytes before the first grant of a reply of kind "confirmed": version,
/// kind, the 33-byte key and the grant count.
pub const CONFIRMED_REPLY_HEADER_BYTES: usize = 2 + DEVICE_KEY_BYTES + 1;

/// The serialized length of a device authentication public key.
const DEVICE_KEY_BYTES: usize = 33;

/// Why a reply cannot be written or was refused. No variant carries reply
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    /// The version byte is not [`REPLY_VERSION`].
    #[error("the linking reply has an unknown version")]
    UnknownVersion,
    /// The kind byte is neither "confirmed" nor "refused".
    #[error("the linking reply has an unknown kind")]
    UnknownKind,
    /// The reply ends before a field or a grant does.
    #[error("the linking reply is truncated")]
    Truncated,
    /// Bytes remain after the last grant, or after the kind of a refusal (a
    /// refused reply is exactly version and kind).
    #[error("the linking reply has bytes after its last field")]
    TrailingBytes,
    /// The permanent device key is not a canonical public key.
    #[error("the linking reply key is not a canonical device key")]
    KeyNotCanonical,
    /// The grants are not in strictly ascending order of network id, which
    /// also forbids two grants for one network.
    #[error("the linking reply grants are not in strictly ascending network order")]
    GrantsNotAscending,
    /// A grant record is not canonical.
    #[error(transparent)]
    Grant(#[from] WriteGrantError),
    /// More grants than the one-byte count holds.
    #[error("the linking reply has more grants than its count holds")]
    TooManyGrants,
    /// The reply does not fit the largest padded size.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// The secret buffer refused a write.
    #[error(transparent)]
    Payload(#[from] SecretPayloadError),
}

/// A reply that passed the strict reader.
pub enum ParsedReply {
    /// The new device confirmed the safety number and gives its permanent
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
    let size = padded_size(length)?;
    let declared = u32::try_from(length).map_err(|_| PaddingError::PayloadTooLarge)?;
    let mut payload = SecretPayload::with_capacity(size)?;
    payload.extend_from_slice(&[PADDING_VERSION])?;
    payload.extend_from_slice(&declared.to_be_bytes())?;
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

/// The smallest padded size that holds `length` reply bytes and the header.
fn padded_size(length: usize) -> Result<usize, PaddingError> {
    let needed = length
        .checked_add(HEADER_BYTES)
        .ok_or(PaddingError::PayloadTooLarge)?;
    PADDED_PLAINTEXT_BYTES
        .iter()
        .copied()
        .find(|size| *size >= needed)
        .ok_or(PaddingError::PayloadTooLarge)
}

/// Unpads the plaintext of a reply canonically (the normal rule: the smallest
/// bucket that holds it) and reads it strictly (rule A3).
///
/// # Errors
///
/// [`ReplyError::Padding`] for a plaintext that is not canonically padded; the
/// other variants for the first layout rule the reply breaks.
pub fn read_padded_reply(plaintext: &[u8]) -> Result<ParsedReply, ReplyError> {
    parse_reply(padding::unpad(plaintext)?)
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
