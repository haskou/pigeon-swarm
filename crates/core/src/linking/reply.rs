// SPDX-License-Identifier: AGPL-3.0-only
//! The strict reader of the reply of the new device to the existing device (ADR 0025 section 2.8.4,
//! "The reply"; rule A3).
//!
//! Layout: `u8 reply_version (1) || u8 kind (1 confirmed, 2 refused)`, and for kind 1 `||
//! permanent_device_auth_public_key (33) || u8 grant_count || grants`. A reply of kind `0x02` is
//! exactly 2 bytes; one of kind `0x01` is exactly `36 + sum of grant lengths`; no trailing byte.
//! The grants are write-grant records of the new device's own mailboxes, at most one per network,
//! strictly ascending by network id, so one reply has one encoding.
//!
//! The reply is a plain ratchet message (the new device answers as responder), so its padding is
//! the plain ratchet layout of [`crate::padding`] (padding version 2, ADR 0011 section 2.6).

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    write_grant::{ReceivedWriteGrant, WriteGrant, WriteGrantError},
};
use pigeon_proto::identity_records::DEVICE_AUTH_PUBLIC_KEY_BYTES;

use crate::padding::{self, PaddingError};

/// The only reply version (ADR 0025 section 2.8.4).
pub const REPLY_VERSION: u8 = 1;

/// The kind byte of a reply that confirms the account number.
pub const KIND_CONFIRMED: u8 = 1;
/// The kind byte of a reply that refuses it.
pub const KIND_REFUSED: u8 = 2;

/// The length of a reply of kind "refused".
pub const REFUSED_REPLY_BYTES: usize = 2;

/// The bytes before the first grant of a reply of kind "confirmed": version,
/// kind, the 33-byte key and the grant count.
pub const CONFIRMED_REPLY_HEADER_BYTES: usize = 2 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 1;

/// Why a received reply was refused (A3). No variant carries reply bytes.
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
    /// The plaintext is not canonically padded.
    #[error(transparent)]
    Padding(#[from] PaddingError),
}

/// A reply that passed the strict reader.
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
        .split_at_checked(DEVICE_AUTH_PUBLIC_KEY_BYTES)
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
