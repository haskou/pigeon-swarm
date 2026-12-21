// SPDX-License-Identifier: AGPL-3.0-only
//! The plaintext buffer that may hold a secret on its way into a session (ADR
//! 0021 section 2.2, "Secret exits"; ADR 0001 section 2.14, row of that name):
//! a write grant carries the private write key, and leaves the device only
//! inside a payload a libsignal session encrypts.
//!
//! [`SecretPayload`] is that payload: a zeroizing buffer of fixed capacity,
//! with no public way to read the bytes back and exactly two exits, both encrypting
//! and only on a send-ready session: [`SecretPayload::encrypt`] and
//! [`SecretPayload::seal_first_message`]. No `Debug`, `Display`, `Clone`,
//! `Serialize`, `Deref`, `AsRef` or bytes getter (compile-fail tests
//! `tests/ui/fail/secret_payload_*.rs`). The capacity is never exceeded, so the
//! buffer never reallocates or leaves an unwiped copy behind. Notes: ADR 0011
//! section 2.6.8, `secret_payload.rs`.

use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::session::binding::{BindingError, PendingBinding};
use crate::session::{MAX_PLAINTEXT_BYTES, Session};

/// Why a [`SecretPayload`] refused a write. It carries no payload byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SecretPayloadError {
    /// The requested capacity is above [`MAX_PLAINTEXT_BYTES`], the largest
    /// plaintext a session accepts.
    #[error("the payload capacity is above the largest session plaintext")]
    CapacityTooLarge,
    /// The write would pass the capacity the buffer was made with.
    #[error("the payload is full")]
    Full,
    /// The padded length asked for is below what the buffer already holds.
    #[error("the payload is already longer than the padded length")]
    PaddingBelowLength,
}

/// A plaintext payload under construction, wiped when dropped.
pub struct SecretPayload {
    bytes: Zeroizing<Vec<u8>>,
    capacity: usize,
}

impl ZeroizeOnDrop for SecretPayload {}

impl SecretPayload {
    /// An empty payload that can hold up to `capacity` bytes. The memory is
    /// allocated once, here.
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::CapacityTooLarge`] past [`MAX_PLAINTEXT_BYTES`].
    pub fn with_capacity(capacity: usize) -> Result<Self, SecretPayloadError> {
        if capacity > MAX_PLAINTEXT_BYTES {
            return Err(SecretPayloadError::CapacityTooLarge);
        }
        Ok(Self {
            bytes: Zeroizing::new(Vec::with_capacity(capacity)),
            capacity,
        })
    }

    /// Appends bytes that are not secret (the padding header, the envelope).
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::Full`] when the bytes do not fit; nothing is
    /// written then.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), SecretPayloadError> {
        self.ensure_room(bytes.len())?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends one byte.
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::Full`] when the payload is at its capacity.
    pub(crate) fn push(&mut self, byte: u8) -> Result<(), SecretPayloadError> {
        self.ensure_room(1)?;
        self.bytes.push(byte);
        Ok(())
    }

    /// Appends zero bytes until the payload is `total_length` long: the padding
    /// that follows the payload inside the encryption.
    ///
    /// # Errors
    ///
    /// [`SecretPayloadError::PaddingBelowLength`] when the payload is already
    /// longer; [`SecretPayloadError::Full`] when `total_length` passes the
    /// capacity.
    pub fn pad_with_zeros_to(&mut self, total_length: usize) -> Result<(), SecretPayloadError> {
        let missing = total_length
            .checked_sub(self.bytes.len())
            .ok_or(SecretPayloadError::PaddingBelowLength)?;
        self.ensure_room(missing)?;
        self.bytes.resize(total_length, 0);
        Ok(())
    }

    /// The number of bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether nothing is written yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The number of bytes that still fit.
    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.capacity - self.bytes.len()
    }

    /// The most bytes this payload can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Encrypts the payload for the remote device of `session` (exit one).
    ///
    /// The result is the framed ciphertext, as [`Session::encrypt`] returns it,
    /// including its absence of a session binding: a first message goes through
    /// [`Self::seal_first_message`].
    ///
    /// A secret goes only on a bound and send-ready session (ADR 0021 section
    /// 2.5; ADR 0011 section 2.6, R4), so a session that is not `0x02` is refused
    /// before anything is encrypted and its state does not move. This holds
    /// whatever the sdk does (defence in depth).
    ///
    /// # Errors
    ///
    /// [`CryptoError::SessionNotSendReady`] for a session that is not `0x02`, and
    /// the errors of [`Session::encrypt`].
    pub fn encrypt(&self, session: &mut Session) -> Result<Vec<u8>, CryptoError> {
        session.refuse_unless_send_ready()?;
        session.encrypt(&self.bytes)
    }

    /// Seals the payload as the first message of a session whose binding is
    /// signed (exit two), as [`PendingBinding::seal`] does.
    ///
    /// # Errors
    ///
    /// [`CryptoError::SessionNotSendReady`] for a session that is not `0x02` (a
    /// state started here always is: this is the second lock of that rule), and
    /// the errors of [`PendingBinding::seal`].
    pub fn seal_first_message(&self, pending: PendingBinding<'_>) -> Result<Vec<u8>, BindingError> {
        pending.refuse_unless_send_ready()?;
        pending.seal(&self.bytes)
    }

    /// The bytes, for the one content check of this crate: the seal of the
    /// refused linking reply reads its padded plaintext to refuse anything but
    /// the fixed body (`session::linking`, ADR 0025 section 9.7). The bytes
    /// never leave the crate.
    pub(crate) fn bytes_for_content_check(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes, for the tests of this crate only.
    #[cfg(test)]
    pub(crate) fn plaintext_for_tests(&self) -> &[u8] {
        &self.bytes
    }

    /// Refuses a write of `length` bytes that would pass the capacity. Every
    /// write goes through this check before it touches the buffer, so the
    /// buffer, allocated once with the capacity, never reallocates and leaves
    /// no unwiped copy of a secret behind (a release-mode check, not an
    /// assertion).
    fn ensure_room(&self, length: usize) -> Result<(), SecretPayloadError> {
        if length <= self.remaining() {
            Ok(())
        } else {
            Err(SecretPayloadError::Full)
        }
    }
}

#[cfg(test)]
mod tests;
