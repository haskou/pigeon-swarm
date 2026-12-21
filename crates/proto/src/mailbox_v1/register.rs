// SPDX-License-Identifier: AGPL-3.0-only
//! The `Register` request: a registration record and, on a node that admits
//! new mailboxes by token, the single-use admission token that opens a place
//! for it (ADR 0021 section 2.3.1).
//!
//! The token is a bearer secret, so it lives only in [`AdmissionTokenBytes`]:
//! it wipes itself on drop and has no `Debug`, `Display`, `Serialize`, `Clone`
//! or `PartialEq`. The generated message that carries it on the wire wipes its
//! copy on drop too and has a `Debug` that names no byte. Hashing the token and
//! comparing it with what the node stored is `pigeon-crypto`'s.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{
    MailboxField, MailboxV1Error, RegistrationRecord,
    limits::ADMISSION_TOKEN_BYTES,
    wire::{self, RegisterRequest},
};

/// The 32 bytes of an admission token as they travel in a `Register`.
///
/// A secret: the field is wiped when the value drops, and the type has no
/// `Debug`, `Display`, `Serialize`, `Clone` or `PartialEq`, so the bytes cannot
/// be printed, copied or compared by accident. `pigeon-crypto` builds one from
/// its own token type and turns one back into it.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AdmissionTokenBytes([u8; ADMISSION_TOKEN_BYTES]);

impl AdmissionTokenBytes {
    /// Checks the length of a wire field: exactly [`ADMISSION_TOKEN_BYTES`].
    ///
    /// # Errors
    /// [`MailboxV1Error::FieldLength`] for any other length.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        <&[u8; ADMISSION_TOKEN_BYTES]>::try_from(bytes)
            .map(Self::from_array)
            .map_err(|_| MailboxV1Error::FieldLength {
                field: MailboxField::AdmissionToken,
                len: bytes.len(),
            })
    }

    /// Copies a token of the right length. The copy is wiped on drop; the
    /// caller wipes the array it came from.
    #[must_use]
    pub fn from_array(bytes: &[u8; ADMISSION_TOKEN_BYTES]) -> Self {
        Self(*bytes)
    }

    /// The bytes, for the encoder of a `Register` and for `pigeon-crypto`.
    #[must_use]
    pub const fn as_wire_bytes(&self) -> &[u8; ADMISSION_TOKEN_BYTES] {
        &self.0
    }
}

/// Register a mailbox: the signed record and the admission token a token node
/// asks for.
///
/// Not `Clone` and not `PartialEq`, because the token type is neither. `Debug`
/// says only whether a token is present.
pub struct Register {
    /// The registration record (ADR 0021 section 2.3).
    pub record: RegistrationRecord,
    /// The admission token, or `None` when the request carries none.
    pub admission_token: Option<AdmissionTokenBytes>,
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Register")
            .field("record", &self.record)
            .field("has_admission_token", &self.admission_token.is_some())
            .finish()
    }
}

impl Register {
    /// A `Register` without a token.
    #[must_use]
    pub const fn without_token(record: RegistrationRecord) -> Self {
        Self {
            record,
            admission_token: None,
        }
    }

    pub(super) fn to_wire(&self) -> RegisterRequest {
        RegisterRequest {
            record: Some(self.record.to_wire()),
            admission_token: self
                .admission_token
                .as_ref()
                .map_or_else(Vec::new, |token| token.as_wire_bytes().to_vec()),
        }
    }

    /// The structural checks of a decoded message, in the order of ADR 0021
    /// section 2.3: the record, then the token (absent, or exactly 32 bytes).
    pub(super) fn from_wire(message: &RegisterRequest) -> Result<Self, MailboxV1Error> {
        let record = message
            .record
            .as_ref()
            .ok_or(MailboxV1Error::Missing(MailboxField::Record))?;
        let admission_token = if message.admission_token.is_empty() {
            None
        } else {
            Some(AdmissionTokenBytes::from_wire(&message.admission_token)?)
        };
        Ok(Self {
            record: RegistrationRecord::from_wire(record)?,
            admission_token,
        })
    }
}

impl fmt::Debug for wire::RegisterRequest {
    /// Shows the record and whether a token is present, never a token byte.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("record", &self.record)
            .field("has_admission_token", &!self.admission_token.is_empty())
            .finish()
    }
}

impl Drop for wire::RegisterRequest {
    /// The token of the generated message is wiped wherever the message ends:
    /// after the decoder copied it out, after the encoder used it, or on an
    /// error path.
    fn drop(&mut self) {
        self.admission_token.zeroize();
    }
}
