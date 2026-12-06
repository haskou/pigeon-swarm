// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning payload, version 1 (ADR 0025 section 2.8.2): the writer of the existing device,
//! and the parse of the seed a new device received. The strict reader and the layout are in
//! `pigeon_core::linking::payload`; the correspondents section is written in `correspondents`.
//!
//! The writer puts the seed and the private write keys straight into the [`ProvisioningPlaintext`]
//! (one `SecretPayload`) through the `pigeon-crypto` exits. It holds a key this device made or
//! received ([`CarriedGrant`]); the reader always gets a received key.

use pigeon_core::linking::payload::{
    PROVISIONING_VERSION, PayloadError as PayloadReadError, ProvisioningPayload,
};
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    error::SeedError,
    identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    seed::Seed,
    session::linking::{error::ProvisioningError, plaintext::ProvisioningPlaintext},
    write_grant::WriteGrantError,
};

use crate::error::{ProvisioningCause, from_lower};

pub(crate) use super::grants::CarriedGrant;
pub(crate) use crate::profile::directory::address::GrantSender;

mod correspondents;

/// Writes the payload into `plaintext`, which the caller made for exactly the
/// frame this payload ends.
///
/// `total_grant_count` is every grant the device holds, `entries` the ones in
/// this message, already in the strictly ascending order of the payload.
/// `correspondents` are the accepted correspondents the message carries, in
/// strictly ascending order, without the account of this device and at most
/// `MAX_CARRIED_CORRESPONDENTS` of them (`plan_grants` makes that list).
///
/// # Errors
///
/// [`ProvisioningError::FrameLengthMismatch`] when the payload passes the room
/// the plaintext was made with (nothing of the entry is written then).
pub(crate) fn write_payload(
    plaintext: &mut ProvisioningPlaintext,
    seed: &Seed,
    nonce: &[u8; LINKING_NONCE_BYTES],
    total_grant_count: u32,
    entries: &[CarriedGrant],
    correspondents: &[[u8; ACCOUNT_ID_LEN]],
) -> Result<(), PayloadWriteError> {
    let entry_count =
        u16::try_from(entries.len()).map_err(|_| PayloadWriteError::TooManyEntries)?;
    plaintext.extend_from_slice(&[PROVISIONING_VERSION])?;
    seed.provision_into(plaintext)?;
    plaintext.extend_from_slice(nonce)?;
    plaintext.extend_from_slice(&total_grant_count.to_be_bytes())?;
    plaintext.extend_from_slice(&entry_count.to_be_bytes())?;
    for entry in entries {
        plaintext.extend_from_slice(entry.sender.account_id())?;
        plaintext.extend_from_slice(entry.sender.device_key_hash())?;
        entry.append_to(plaintext)?;
    }
    correspondents::write(plaintext, correspondents)
}

/// Why the payload could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PayloadWriteError {
    /// More entries than the two-byte count holds.
    #[error("the provisioning payload has more entries than its count holds")]
    TooManyEntries,
    /// More correspondents than the two-byte count holds.
    #[error("the provisioning payload has more correspondents than its count holds")]
    TooManyCorrespondents,
    /// The plaintext refused a write.
    #[error(transparent)]
    Plaintext(ProvisioningCause),
}

from_lower!(PayloadWriteError {
    ProvisioningError => Plaintext(ProvisioningCause),
});

/// Why a received payload was refused (N3). No variant carries payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PayloadError {
    /// The version byte is not `PROVISIONING_VERSION`.
    #[error("the provisioning payload has an unknown version")]
    UnknownVersion,
    /// The payload ends before a field or an entry does.
    #[error("the provisioning payload is truncated")]
    Truncated,
    /// Bytes remain after the last correspondent.
    #[error("the provisioning payload has bytes after its last field")]
    TrailingBytes,
    /// This message claims more entries than the account holds in all.
    #[error("the provisioning payload carries more grants than its total")]
    CountAboveTotal,
    /// Two entries are in the wrong order or repeat a (sender, network).
    #[error("the provisioning grants are not in strictly ascending order")]
    NotAscending,
    /// The correspondent count is above what the 256 KiB bucket can hold
    /// (`MAX_CARRIED_CORRESPONDENTS`); no entry was read.
    #[error("the provisioning payload counts more correspondents than it can hold")]
    TooManyCorrespondents,
    /// Two correspondents are in the wrong order or repeat.
    #[error("the provisioning correspondents are not in strictly ascending order")]
    CorrespondentsNotAscending,
    /// A correspondent is the account that sent the provisioning.
    #[error("the provisioning names its own account as a correspondent")]
    CorrespondentIsSender,
    /// A grant record is not canonical.
    #[error(transparent)]
    Grant(WriteGrantError),
}

/// The refusal of the reader as an error of this crate.
pub(crate) const fn payload_error(error: PayloadReadError) -> PayloadError {
    match error {
        PayloadReadError::UnknownVersion => PayloadError::UnknownVersion,
        PayloadReadError::Truncated => PayloadError::Truncated,
        PayloadReadError::TrailingBytes => PayloadError::TrailingBytes,
        PayloadReadError::CountAboveTotal => PayloadError::CountAboveTotal,
        PayloadReadError::NotAscending => PayloadError::NotAscending,
        PayloadReadError::TooManyCorrespondents => PayloadError::TooManyCorrespondents,
        PayloadReadError::CorrespondentsNotAscending => PayloadError::CorrespondentsNotAscending,
        PayloadReadError::CorrespondentIsSender => PayloadError::CorrespondentIsSender,
        PayloadReadError::Grant(error) => PayloadError::Grant(error),
    }
}

/// The seed of `payload`, read straight from the plaintext (check N5 belongs to
/// the caller, who compares the seed's identity with the message's). Inside
/// this crate only: a front end never holds the seed (spec section 3.2).
///
/// # Errors
///
/// [`SeedError`] unless the 64 bytes are the canonical seed.
pub(crate) fn provisioned_seed(payload: &ProvisioningPayload<'_>) -> Result<Seed, SeedError> {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0025 section 2.8.2): the one parse of the seed of a received provisioning payload, whose 64 bytes the caller of `provisioned_seed` compares with the message"
    )]
    let parsed = Seed::from_provisioning(payload.seed_bytes());
    parsed
}

#[cfg(test)]
mod tests;
