// SPDX-License-Identifier: AGPL-3.0-only
//! The error of the domain layer. No variant carries a key, a seed or a
//! plaintext (handbook security rules).

use pigeon_crypto::{
    error::{CryptoError, DirectoryError, RecordError, SeedError},
    identity_records::handle_entry::HandleEntryError,
    secret_payload::SecretPayloadError,
    session::{binding::BindingError, record::SessionRecordError},
    write_grant::WriteGrantError,
};
use pigeon_proto::payload_envelope::PayloadEnvelopeError;

use crate::{envelope::EnvelopeError, frame::FrameError, padding::PaddingError};

/// Everything the domain logic can fail with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    /// The recovery seed is not canonical.
    #[error("invalid recovery seed")]
    InvalidSeed(#[source] SeedError),
    /// A cryptographic operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The padded blob is not valid.
    #[error(transparent)]
    Padding(#[from] PaddingError),
    /// The envelope inside the blob is not valid.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// An identity record (`IdentityDoc`, `DeviceList`) could not be built.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// A `HandleEntry` could not be built or signed; the cause is the source.
    #[error("a handle entry could not be signed")]
    HandleEntry(#[from] HandleEntryError),
    /// A device bundle or a prekey batch could not be built.
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    /// The envelope names another sender than the verified device the caller
    /// opened it for.
    #[error("the envelope does not come from the device it was opened for")]
    SenderMismatch,
    /// The first-message frame inside the padded plaintext is not valid.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The session binding of a first message was refused, or none could be
    /// made (ADR 0011 section 2.6, CB1).
    #[error(transparent)]
    Binding(#[from] BindingError),
    /// A message that is not a first message arrived from a device this inbox
    /// holds no session with. Only a first message starts a session.
    #[error("there is no session with the sending device")]
    NoSession,
    /// A stored session record could not be exported, imported, read, written
    /// or committed (ADR 0011 section 2.6, R1 and R2).
    #[error(transparent)]
    SessionRecord(#[from] SessionRecordError),
    /// The account already has an active device under every id from 1 to
    /// 127, so a new device cannot take one (ADR 0011 section 2.6).
    #[error("the account has no free device id")]
    NoFreeDeviceId,
    /// The payload of a device-bound message is not one canonical payload
    /// envelope (ADR 0012 section 10.2 row V21), or a planned one would not be.
    /// No byte of the payload is in the error.
    #[error(transparent)]
    PayloadEnvelope(#[from] PayloadEnvelopeError),
    /// The write-grant entry of a payload envelope is not exactly one grant
    /// record (ADR 0021 section 2.5). The whole payload is refused; no byte of
    /// it is in the error.
    #[error(transparent)]
    WriteGrant(#[from] WriteGrantError),
    /// The buffer of a device-bound plaintext refused a write. A payload of
    /// the planned size never makes it.
    #[error(transparent)]
    SecretPayload(#[from] SecretPayloadError),
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn a_refused_handle_entry_keeps_the_cause_of_the_signer_as_its_source() {
        let error = CoreError::from(HandleEntryError::WrongAccount);

        assert_eq!(error.to_string(), "a handle entry could not be signed");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(HandleEntryError::WrongAccount.to_string())
        );
    }

    #[test]
    fn an_invalid_seed_names_itself_and_leaves_the_cause_to_the_source() {
        let error = CoreError::InvalidSeed(SeedError::WrongLength);
        assert_eq!(error.to_string(), "invalid recovery seed");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(SeedError::WrongLength.to_string())
        );
    }
}
