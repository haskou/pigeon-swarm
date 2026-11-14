// SPDX-License-Identifier: AGPL-3.0-only
//! The first-message frame: what a session-starting message carries inside its
//! padded plaintext (ADR 0011 section 2.6, "The first-message frame"; cards
//! PS-477, PS-488, PS-482).
//!
//! Layout, version 1, every number big-endian:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 1 | [`FRAME_VERSION`] |
//! | 1 | 64 | the CB1 session binding, fixed length, no length prefix |
//! | 65 | 4 + n | the sender's `IdentityDoc`, length then wire form |
//! | 69 + n | 4 + m | the sender's `DeviceList`, length then wire form |
//! | 73 + n + m | rest | the message payload |
//!
//! There is one encoding: every field has a fixed place, the payload is
//! whatever follows the second record, and the reader refuses an unknown
//! version, a missing binding, an empty record and a record over
//! [`MAX_RECORD_BYTES`] before it slices anything (ADR 0012 AG1, AG3, AG8).
//! The frame is parsed only after libsignal authenticated and decrypted it,
//! and it is padded like any plaintext (`padding`), never below the 16 KiB
//! bucket.
//!
//! The module checks structure and size only. The records are verified by the
//! contact rules of the SDK, and the binding by `pigeon-crypto`.

use std::ops::Range;

use pigeon_crypto::{
    device_auth::SIGNATURE_LEN,
    session::binding::{BindingError, SessionBinding},
};
use pigeon_proto::identity_records::MAX_RECORD_BYTES;
use zeroize::Zeroizing;

use crate::padding::MAX_SESSION_START_PAYLOAD_BYTES;

/// Version of the frame layout; the first byte of every frame. A reader accepts
/// exactly this version (floor and newest are both 1, ADR 0012 AG3).
pub const FRAME_VERSION: u8 = 1;

/// Bytes of the length prefix of a record.
const LENGTH_PREFIX_BYTES: usize = 4;

/// Bytes before the first record: the version and the binding.
const BINDING_END: usize = 1 + SIGNATURE_LEN;

/// Bytes a frame adds around its two records and its payload: the version, the
/// binding and two length prefixes (73, the number in ADR 0011 section 2.6).
pub const FRAME_OVERHEAD_BYTES: usize = BINDING_END + 2 * LENGTH_PREFIX_BYTES;

/// The largest frame: the largest payload the session-starting padding
/// (padding version 1) accepts.
pub const MAX_FRAME_BYTES: usize = MAX_SESSION_START_PAYLOAD_BYTES;

/// Why a frame could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Shorter than its fields: no room for the version and the binding, a
    /// missing length prefix, or a record that runs past the end.
    #[error("the frame is truncated")]
    Truncated,
    /// The version byte is not [`FRAME_VERSION`].
    #[error("the frame has an unknown version")]
    UnknownVersion,
    /// A record is empty, which no signed record can be.
    #[error("the frame carries an empty record")]
    EmptyRecord,
    /// A record is longer than [`MAX_RECORD_BYTES`].
    #[error("a record of the frame is too large")]
    RecordTooLarge,
    /// The frame is longer than the largest payload the padding accepts.
    #[error("the frame is too large")]
    FrameTooLarge,
}

/// Where the fields of a checked frame sit, as offsets into the frame.
///
/// The offsets, not slices, so that a value that borrows the buffer the frame
/// is in can keep them (the unbound first message lends its plaintext only
/// while it is alive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameLayout {
    identity_doc: Range<usize>,
    device_list: Range<usize>,
    payload: Range<usize>,
}

impl FrameLayout {
    /// Checks the structure of `frame` and locates its fields.
    ///
    /// The total length is checked first, then the version, then each length
    /// against its limit before the record is sliced; the binding is a fixed
    /// field and is read with [`binding`].
    ///
    /// # Errors
    /// A [`FrameError`] naming the first rule the frame breaks.
    pub fn locate(frame: &[u8]) -> Result<Self, FrameError> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge);
        }
        let (version, rest) = frame.split_first().ok_or(FrameError::Truncated)?;
        if *version != FRAME_VERSION {
            return Err(FrameError::UnknownVersion);
        }
        if rest.len() < SIGNATURE_LEN {
            return Err(FrameError::Truncated);
        }
        let (identity_doc, after_doc) = record_range(frame, BINDING_END)?;
        let (device_list, after_list) = record_range(frame, after_doc)?;
        Ok(Self {
            identity_doc,
            device_list,
            payload: after_list..frame.len(),
        })
    }

    /// The `IdentityDoc` bytes, as the sender signed them.
    #[must_use]
    pub fn identity_doc<'f>(&self, frame: &'f [u8]) -> &'f [u8] {
        frame.get(self.identity_doc.clone()).unwrap_or_default()
    }

    /// The `DeviceList` bytes, as the sender signed them.
    #[must_use]
    pub fn device_list<'f>(&self, frame: &'f [u8]) -> &'f [u8] {
        frame.get(self.device_list.clone()).unwrap_or_default()
    }

    /// The message payload.
    #[must_use]
    pub fn payload<'f>(&self, frame: &'f [u8]) -> &'f [u8] {
        frame.get(self.payload.clone()).unwrap_or_default()
    }
}

/// The binding field of a frame that [`FrameLayout::locate`] accepted.
///
/// # Errors
/// [`BindingError::Invalid`] if `frame` is shorter than the version and the
/// binding, which a located frame never is.
pub fn binding(frame: &[u8]) -> Result<SessionBinding, BindingError> {
    frame
        .get(1..BINDING_END)
        .ok_or(BindingError::Invalid)
        .and_then(SessionBinding::from_bytes)
}

/// The record that starts at `at` with its length prefix, and the offset after
/// it.
fn record_range(frame: &[u8], at: usize) -> Result<(Range<usize>, usize), FrameError> {
    let prefix_end = at
        .checked_add(LENGTH_PREFIX_BYTES)
        .ok_or(FrameError::Truncated)?;
    let prefix = frame.get(at..prefix_end).ok_or(FrameError::Truncated)?;
    let declared = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
    let length = usize::try_from(declared).map_err(|_| FrameError::RecordTooLarge)?;
    if length == 0 {
        return Err(FrameError::EmptyRecord);
    }
    if length > MAX_RECORD_BYTES {
        return Err(FrameError::RecordTooLarge);
    }
    let end = prefix_end
        .checked_add(length)
        .ok_or(FrameError::Truncated)?;
    if end > frame.len() {
        return Err(FrameError::Truncated);
    }
    Ok((prefix_end..end, end))
}

/// Builds the frame of a session-starting message. The result holds the message
/// payload, so it is wiped on drop.
///
/// # Errors
/// [`FrameError::EmptyRecord`] or [`FrameError::RecordTooLarge`] for a record
/// the reader would refuse; [`FrameError::FrameTooLarge`] when the frame passes
/// the largest payload the padding accepts (the payload of a session-starting
/// message is smaller than the largest payload by the size of the records).
pub fn encode(
    binding: &SessionBinding,
    identity_doc: &[u8],
    device_list: &[u8],
    payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let total = frame_length(identity_doc, device_list, payload.len())?;
    let mut frame = Zeroizing::new(Vec::with_capacity(total));
    write_head(binding, identity_doc, device_list, &mut |bytes: &[u8]| {
        frame.extend_from_slice(bytes);
        Ok::<(), FrameError>(())
    })?;
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// The length of a frame with these records and a payload of `payload_length`
/// bytes.
///
/// # Errors
/// [`FrameError::EmptyRecord`] or [`FrameError::RecordTooLarge`] for a record
/// the reader would refuse; [`FrameError::FrameTooLarge`] past
/// [`MAX_FRAME_BYTES`].
pub fn frame_length(
    identity_doc: &[u8],
    device_list: &[u8],
    payload_length: usize,
) -> Result<usize, FrameError> {
    check_record(identity_doc)?;
    check_record(device_list)?;
    let total = FRAME_OVERHEAD_BYTES
        .saturating_add(identity_doc.len())
        .saturating_add(device_list.len())
        .saturating_add(payload_length);
    if total > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge);
    }
    Ok(total)
}

/// Writes the frame up to its payload, through `put`: the version, the binding
/// and the two records with their length prefixes. The one writer of that
/// layout: [`encode`] puts the bytes in a buffer of its own, the payload writer
/// of `crate::payload` in a `SecretPayload`. The payload follows, written by the
/// caller; the records were checked by [`frame_length`].
pub(crate) fn write_head<E: From<FrameError>>(
    binding: &SessionBinding,
    identity_doc: &[u8],
    device_list: &[u8],
    put: &mut impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    put(&[FRAME_VERSION])?;
    put(binding.as_bytes())?;
    for record in [identity_doc, device_list] {
        // Checked by `frame_length`: at most `MAX_RECORD_BYTES`, so it fits
        // four bytes.
        let length = u32::try_from(record.len()).map_err(|_| FrameError::RecordTooLarge)?;
        put(&length.to_be_bytes())?;
        put(record)?;
    }
    Ok(())
}

/// A record the reader would accept: not empty and within the limit.
pub(crate) fn check_record(record: &[u8]) -> Result<(), FrameError> {
    if record.is_empty() {
        return Err(FrameError::EmptyRecord);
    }
    if record.len() > MAX_RECORD_BYTES {
        return Err(FrameError::RecordTooLarge);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
