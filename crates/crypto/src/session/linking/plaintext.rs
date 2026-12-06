// SPDX-License-Identifier: AGPL-3.0-only
//! The padded provisioning plaintext (ADR 0025 §2.8.1, value LV8): written into
//! one `SecretPayload` of 258 048 bytes on the existing device, and checked
//! against the same layout on the new device.

use std::ops::Range;

use zeroize::ZeroizeOnDrop;

use super::error::ProvisioningError;
use crate::secret_payload::SecretPayload;
use crate::session::MAX_PLAINTEXT_BYTES;
use crate::write_grant::{ReceivedWriteGrant, WriteGrant};

/// The size of every provisioning plaintext: the largest padded size of
/// `pigeon-core`'s padding (`PADDED_PLAINTEXT_BYTES[3]`, 256 KiB minus the
/// 4 KiB ciphertext reserve, 258 048 bytes). ADR 0025 §2.8.1, value LV8: the
/// provisioning always fills the 256 KiB bucket, and this is also the floor of
/// its unpad, so any other size is refused.
pub const PROVISIONING_PLAINTEXT_BYTES: usize = MAX_PLAINTEXT_BYTES;

/// The padding header before the frame: the version byte and the frame length
/// as a big-endian `u32` (`pigeon-core` `padding::SESSION_START_HEADER_BYTES`:
/// a provisioning is a first message, padding version 1 with no fresh bytes).
pub const PROVISIONING_PADDING_HEADER_BYTES: usize = 5;

/// The largest frame a provisioning plaintext holds: the padded size minus the
/// padding header (ADR 0025 §2.8.2, "Room").
pub const MAX_PROVISIONING_FRAME_BYTES: usize =
    PROVISIONING_PLAINTEXT_BYTES - PROVISIONING_PADDING_HEADER_BYTES;

/// The session-starting padding version of `pigeon-core`'s padding (padding
/// version 1, ADR 0011 section 2.6).
const PADDING_VERSION: u8 = 1;

/// The padded plaintext of one provisioning, under construction: the padding
/// header, then the first-message frame with the provisioning payload (ADR
/// 0025 §2.8.1 and §2.8.2), then zero bytes up to
/// [`PROVISIONING_PLAINTEXT_BYTES`].
///
/// One [`SecretPayload`] of exactly 258 048 bytes holds all of it, so the seed
/// (`Seed::provision_into`) and the private write keys
/// ([`ProvisioningPlaintext::append_grant`]) are written once, into wiped
/// memory that never reallocates, and leave it only encrypted, through
/// [`PendingProvisioning::seal`](super::initiator::PendingProvisioning::seal). The frame
/// length is declared first because the header precedes it; every write is
/// refused once it would pass that length, and the seal refuses a frame
/// shorter than declared. No read-back, `Debug`, `Clone` or `Serialize`.
pub struct ProvisioningPlaintext {
    payload: SecretPayload,
    /// Where the frame ends: the header plus the declared frame length.
    frame_end: usize,
}

impl ZeroizeOnDrop for ProvisioningPlaintext {}

impl ProvisioningPlaintext {
    /// A plaintext whose frame will be exactly `frame_length` bytes, with the
    /// padding header written.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameTooLarge`] past
    /// [`MAX_PROVISIONING_FRAME_BYTES`].
    pub fn new(frame_length: usize) -> Result<Self, ProvisioningError> {
        if frame_length > MAX_PROVISIONING_FRAME_BYTES {
            return Err(ProvisioningError::FrameTooLarge);
        }
        let declared = u32::try_from(frame_length).map_err(|_| ProvisioningError::FrameTooLarge)?;
        let mut payload = SecretPayload::with_capacity(PROVISIONING_PLAINTEXT_BYTES)?;
        payload.extend_from_slice(&[PADDING_VERSION])?;
        payload.extend_from_slice(&declared.to_be_bytes())?;
        Ok(Self {
            payload,
            frame_end: PROVISIONING_PADDING_HEADER_BYTES + frame_length,
        })
    }

    /// Appends frame bytes that are not secret (the frame header, the binding,
    /// the records, the payload's version, nonce, counts and entry prefixes).
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameLengthMismatch`] when the bytes would pass
    /// the declared frame length; nothing is written then.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), ProvisioningError> {
        self.ensure_frame_room(bytes.len())?;
        Ok(self.payload.extend_from_slice(bytes)?)
    }

    /// Appends the write-grant record of `grant`, a key this device made, with
    /// its private write key (ADR 0021 §2.5, `WriteGrant::append_to`).
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameLengthMismatch`] when the record would pass
    /// the declared frame length; nothing is written then.
    pub fn append_grant(&mut self, grant: &WriteGrant) -> Result<(), ProvisioningError> {
        self.ensure_frame_room(grant.encoded_len())?;
        Ok(grant.append_to(&mut self.payload)?)
    }

    /// Appends the write-grant record of `grant`, a key this account received,
    /// with its private write key (ADR 0021 §2.5, `ReceivedWriteGrant::append_to`).
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameLengthMismatch`] when the record would pass
    /// the declared frame length; nothing is written then.
    pub fn append_received_grant(
        &mut self,
        grant: &ReceivedWriteGrant,
    ) -> Result<(), ProvisioningError> {
        self.ensure_frame_room(grant.encoded_len())?;
        Ok(grant.append_to(&mut self.payload)?)
    }

    /// Appends secret bytes: the seed's provisioning exit only
    /// (`Seed::provision_into`, ADR 0001 §2.5).
    pub(crate) fn append_secret(&mut self, bytes: &[u8]) -> Result<(), ProvisioningError> {
        self.ensure_frame_room(bytes.len())?;
        Ok(self.payload.extend_from_slice(bytes)?)
    }

    /// The frame bytes still to be written before the declared length is met.
    #[must_use]
    pub fn remaining_frame_bytes(&self) -> usize {
        self.frame_end - self.payload.len()
    }

    /// The finished plaintext: the frame is exactly the declared length, and
    /// zero bytes fill it up to [`PROVISIONING_PLAINTEXT_BYTES`].
    pub(super) fn into_padded(mut self) -> Result<SecretPayload, ProvisioningError> {
        if self.payload.len() != self.frame_end {
            return Err(ProvisioningError::FrameLengthMismatch);
        }
        self.payload
            .pad_with_zeros_to(PROVISIONING_PLAINTEXT_BYTES)?;
        Ok(self.payload)
    }

    /// Refuses a write of `length` bytes past the declared frame.
    fn ensure_frame_room(&self, length: usize) -> Result<(), ProvisioningError> {
        if length <= self.remaining_frame_bytes() {
            Ok(())
        } else {
            Err(ProvisioningError::FrameLengthMismatch)
        }
    }
}

/// Where the frame lies in a decrypted provisioning plaintext: the unpad with
/// its floor at the largest padded size (ADR 0025 §2.8.1, "New production code
/// on the receiving side"). With that floor the smallest-size rule of
/// `pigeon-core`'s padding allows only [`PROVISIONING_PLAINTEXT_BYTES`], so the
/// encoding is unique.
///
/// # Errors
///
/// [`ProvisioningError::WrongPlaintextSize`] for any other size, checked
/// first; [`ProvisioningError::UnknownPaddingVersion`];
/// [`ProvisioningError::PaddingLengthOutOfRange`] when the declared length
/// passes the end; [`ProvisioningError::NonZeroPadding`].
pub(super) fn frame_range(plaintext: &[u8]) -> Result<Range<usize>, ProvisioningError> {
    if plaintext.len() != PROVISIONING_PLAINTEXT_BYTES {
        return Err(ProvisioningError::WrongPlaintextSize);
    }
    let (header, rest) = plaintext.split_at(PROVISIONING_PADDING_HEADER_BYTES);
    let [version, length @ ..] = header else {
        return Err(ProvisioningError::WrongPlaintextSize);
    };
    if *version != PADDING_VERSION {
        return Err(ProvisioningError::UnknownPaddingVersion);
    }
    let declared =
        <[u8; 4]>::try_from(length).map_err(|_| ProvisioningError::WrongPlaintextSize)?;
    let frame_length = usize::try_from(u32::from_be_bytes(declared))
        .map_err(|_| ProvisioningError::PaddingLengthOutOfRange)?;
    let (_, padding) = rest
        .split_at_checked(frame_length)
        .ok_or(ProvisioningError::PaddingLengthOutOfRange)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(ProvisioningError::NonZeroPadding);
    }
    Ok(PROVISIONING_PADDING_HEADER_BYTES..PROVISIONING_PADDING_HEADER_BYTES + frame_length)
}

#[cfg(test)]
mod tests;
