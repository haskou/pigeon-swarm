// SPDX-License-Identifier: AGPL-3.0-only
//! The registration record (ADR 0021 §2.3): the binding of a mailbox key to
//! its current write key, signed by the mailbox key.
//!
//! The record is self-certifying, so it travels alone (replication, the
//! node's registry) as well as inside a `Register` request; both forms go
//! through the same checks. This module checks the structure only: the
//! signing bytes, the mailbox id derivation and the signature are
//! `pigeon-crypto`'s.

use std::fmt;

use prost::Message as _;

use super::{
    MailboxField, MailboxV1Error, curve_key, decode_canonical, exact,
    limits::{
        MAILBOX_PUBLIC_KEY_BYTES, MAX_REGISTRATION_RECORD_BYTES, SIGNATURE_BYTES,
        WRITE_PUBLIC_KEY_BYTES,
    },
    wire,
};

/// A registration record as it travels: 138 bytes of content (ADR 0021 §2.3).
///
/// `Debug` shows the version only, never a key or signature byte.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegistrationRecord {
    /// The mailbox public key: 33 bytes, type byte `0x05`. The mailbox id is
    /// computed from it.
    pub mailbox_public_key: [u8; MAILBOX_PUBLIC_KEY_BYTES],
    /// The registration version; a higher one replaces a lower one.
    pub version: u64,
    /// The current write public key: 33 bytes, type byte `0x05`.
    pub write_public_key: [u8; WRITE_PUBLIC_KEY_BYTES],
    /// `XEdDSA` signature by the mailbox key over the registration message.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl fmt::Debug for RegistrationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRecord")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl RegistrationRecord {
    pub(super) fn to_wire(self) -> wire::RegistrationRecord {
        wire::RegistrationRecord {
            mailbox_public_key: self.mailbox_public_key.to_vec(),
            version: self.version,
            write_public_key: self.write_public_key.to_vec(),
            signature: self.signature.to_vec(),
        }
    }

    pub(super) fn from_wire(message: &wire::RegistrationRecord) -> Result<Self, MailboxV1Error> {
        Ok(Self {
            mailbox_public_key: curve_key(
                &message.mailbox_public_key,
                MailboxField::MailboxPublicKey,
            )?,
            version: message.version,
            write_public_key: curve_key(&message.write_public_key, MailboxField::WritePublicKey)?,
            signature: exact(&message.signature, MailboxField::Signature)?,
        })
    }

    /// The canonical protobuf encoding of the record, for replication and for
    /// the node's registry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.to_wire().encode_to_vec()
    }

    /// Decodes untrusted bytes in ADR 0021 §2.3 order: the size cap, protobuf
    /// and exact field lengths, then the canonical re-encode check.
    ///
    /// # Errors
    /// [`MailboxV1Error::TooLarge`] over [`MAX_REGISTRATION_RECORD_BYTES`],
    /// [`MailboxV1Error::Malformed`], a length or key type error, or
    /// [`MailboxV1Error::NotCanonical`] when the bytes are not the one
    /// encoding of the values.
    pub fn decode(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        decode_canonical(
            bytes,
            MAX_REGISTRATION_RECORD_BYTES,
            |bytes| {
                let message = wire::RegistrationRecord::decode(bytes)
                    .map_err(|_| MailboxV1Error::Malformed)?;
                Self::from_wire(&message)
            },
            |record| Ok(record.encode()),
        )
    }
}
