// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox identifier, shared by the crates that name a mailbox.
//!
//! This module also holds the public paths of its length, [`MAILBOX_ID_BYTES`],
//! and of the [`ProtoError`] of a wrong length. The retired protocol
//! `/pigeon/mailbox/0` left no types here (PS-585, ADR 0021 §2.12); the size
//! limits of `/pigeon/mailbox/1` are in [`crate::mailbox_v1::limits`].
//! [`crate::challenge`] uses these items without importing a protocol module.

use std::fmt;

pub use crate::{error::ProtoError, limits::MAILBOX_ID_BYTES};

/// A random 256-bit mailbox identifier.
///
/// Not a secret (reading needs a proof), but also not logged in full: `Debug`
/// shows only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MailboxId([u8; MAILBOX_ID_BYTES]);

impl MailboxId {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; MAILBOX_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Checks the length of a slice from the wire.
    ///
    /// # Errors
    /// [`ProtoError::InvalidMailboxId`] unless `bytes` is exactly 32 bytes long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtoError> {
        <[u8; MAILBOX_ID_BYTES]>::try_from(bytes)
            .map(Self)
            .map_err(|_| ProtoError::InvalidMailboxId(bytes.len()))
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MAILBOX_ID_BYTES] {
        &self.0
    }
}

impl fmt::Debug for MailboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MailboxId({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_id_debug_is_truncated() {
        let shown = format!("{:?}", MailboxId::new([0xAB; MAILBOX_ID_BYTES]));
        assert_eq!(shown, "MailboxId(abababab..)");
    }

    /// A slice one byte short or one byte long is refused with its length; a
    /// slice of exactly 32 bytes is wrapped as it is.
    #[test]
    fn from_slice_refuses_31_and_33_bytes_with_the_length_and_wraps_32() {
        let bytes: Vec<u8> = (1..=33).collect();
        for length in [MAILBOX_ID_BYTES - 1, MAILBOX_ID_BYTES + 1] {
            assert_eq!(
                MailboxId::from_slice(&bytes[..length]),
                Err(ProtoError::InvalidMailboxId(length)),
                "{length} bytes"
            );
        }
        let wrapped = MailboxId::from_slice(&bytes[..MAILBOX_ID_BYTES]).expect("32 bytes");
        assert_eq!(wrapped.as_bytes().as_slice(), &bytes[..MAILBOX_ID_BYTES]);
    }
}
