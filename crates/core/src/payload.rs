// SPDX-License-Identifier: AGPL-3.0-only
//! What a device-bound message carries: the payload envelope of
//! `pigeon_proto::payload_envelope` (spec section 8 seam 1, ADR 0012 row V21)
//! with a text entry, a write-grant entry (ADR 0021 section 2.5, kind `0x0C`)
//! or both, or the one entry of the own-device grant batch (spec section 3.8.11,
//! kind `0x0D`, `grant_batch`), written into a `SecretPayload` together with
//! its padding, and read back after the decryption.
//!
//! **Writing.** A write grant holds the private write key, so the plaintext of
//! every device-bound message is built inside one `SecretPayload` (ADR 0021
//! section 2.2, "Secret exits"): the padding header, the frame head of a
//! session-starting message, the envelope, the grant record through
//! `WriteGrant::append_to`, then the zero padding. The buffer has no bytes
//! getter and leaves only through its two encrypting exits, which refuse a
//! session that is not `0x02` send-ready. A text-only message is built the same
//! way, so there is one writer, not one for grants and one for text. The plan
//! of the entries is checked with `check_plan` before anything is written, so
//! the writer never builds what the reader refuses.
//!
//! **Reading.** `OpenedPayload::read` takes the unpadded payload (the
//! payload of the plain ratchet layout, or of the first-message frame) and
//! locates the envelope on that one slice, then reads every body from the same
//! slice: the text is copied into a wiped buffer and the grant body is parsed
//! with `WriteGrant::parse`, which takes exactly the body and refuses a byte
//! after the record. A payload that is not one canonical envelope, or whose
//! grant body is not one exact record, is refused whole with a typed error that
//! carries no byte of it. There is no fallback to a raw payload: a device-bound
//! conversation reads only envelopes (decision R3 of the holder note of this
//! card; the account-only conversation that read a raw payload is gone).
//!
//! **The kind rule** (spec section 3.8.11, "Kind"): a payload from a device of
//! the opening account is exactly one entry of kind `0x0D`, and a payload from
//! any other account has none. `OpenedPayload::read` checks it on the located
//! envelope, before any body is read, so a refused message has stored nothing.
//!
//! Whether a grant that was read may be stored (the session is `0x02`, the
//! sender is active in the held `DeviceList`, the networks match) is the SDK's
//! decision; this module only reads the record.
//!
//! **Size class.** The caller of every device-bound seal names the
//! [`SizeClass`] of the blob (decision D5 of the holder note of this card): the
//! padded size of a plain ratchet message is chosen here, at this one place,
//! from the class and the envelope length. A session-starting message keeps its
//! own floor (the 16 KiB bucket) whatever the class.

use pigeon_crypto::{
    secret_payload::SecretPayload,
    session::binding::SessionBinding,
    write_grant::{MAX_WRITE_GRANT_LEN, ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::payload_envelope::{
    ENVELOPE_VERSION, EnvelopeLayout, MAX_WRITE_GRANT_BODY_BYTES, PayloadKind, check_plan,
    entry_header,
};
use zeroize::Zeroizing;

use crate::{error::CoreError, frame, padding};

mod grant_batch;

pub(crate) use self::grant_batch::PayloadOrigin;
pub use self::grant_batch::{BATCH_VERSION, OutgoingOwnGrant, OwnGrantBatch, OwnGrantEntry};

// The envelope caps a grant body at one record of the crypto writer.
const _: () = assert!(MAX_WRITE_GRANT_BODY_BYTES == MAX_WRITE_GRANT_LEN);

/// The size class a device-bound blob is sealed for, chosen by the caller of
/// the seal (decision D5 of the holder note of this card). Each class sets the
/// smallest padded size of a plain ratchet message; a session-starting message
/// keeps its 16 KiB floor in every class.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeClass {
    /// A blob written to a mailbox with `Put`: the smallest padded size that
    /// holds the envelope, with no floor (a grant-only message is 1 KiB).
    MailboxPut,
    /// A blob left in the intro queue of a device: a plain ratchet message is
    /// padded to at least the 16 KiB bucket, like a first message (spec section
    /// 4.5.8, "Padding of intro blobs").
    IntroQueue,
}

/// Where a blob was read, which decides the padded size its plaintext must have
/// (see [`SizeClass`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobSource {
    /// The own mailbox: a plain ratchet message has the smallest padded size.
    Mailbox,
    /// The own intro queue: a plain ratchet message has at least the 16 KiB one.
    IntroQueue,
}

impl SizeClass {
    /// The padded size of a plain ratchet message of `envelope_length`
    /// envelope bytes in this class.
    fn ratchet_padded_size(self, envelope_length: usize) -> Result<usize, CoreError> {
        match self {
            Self::MailboxPut => Ok(padding::ratchet_padded_size(envelope_length)?),
            Self::IntroQueue => Ok(padding::ratchet_intro_padded_size(envelope_length)?),
        }
    }
}

/// What a device-bound message carries on its way out: a text, a write grant of
/// this device's own mailbox, or both. Borrows both; holds no copy of the key.
///
/// No `Debug`, `Clone` or `Serialize`: it borrows a secret.
pub struct OutgoingPayload<'a> {
    text: Option<&'a [u8]>,
    grant: Option<&'a WriteGrant>,
    own_grants: Option<&'a [OutgoingOwnGrant<'a>]>,
}

impl<'a> OutgoingPayload<'a> {
    /// A message of `text` alone. The text must have at least one byte (an
    /// envelope entry is never empty).
    #[must_use]
    pub const fn text(text: &'a [u8]) -> Self {
        Self {
            text: Some(text),
            grant: None,
            own_grants: None,
        }
    }

    /// A grant-only control message: `grant` and nothing else (ADR 0021
    /// section 2.5, way 2). It never reaches a history or a user interface.
    #[must_use]
    pub const fn grant_only(grant: &'a WriteGrant) -> Self {
        Self {
            text: None,
            grant: Some(grant),
            own_grants: None,
        }
    }

    /// The own-device grant batch of `entries` and nothing else (spec section
    /// 3.8.11): the one payload a device sends to another device of its own
    /// account. The entries must be strictly ascending and at least one; the
    /// plan refuses anything else before a byte is written.
    #[must_use]
    pub const fn own_grant_batch(entries: &'a [OutgoingOwnGrant<'a>]) -> Self {
        Self {
            text: None,
            grant: None,
            own_grants: Some(entries),
        }
    }

    /// This payload with `grant` beside its text (ADR 0021 section 2.5, way
    /// 1).
    #[must_use]
    pub const fn with_grant(self, grant: &'a WriteGrant) -> Self {
        Self {
            text: self.text,
            grant: Some(grant),
            own_grants: self.own_grants,
        }
    }

    /// The length of the envelope: the version byte, then each entry header
    /// and body, as `check_plan` counts them.
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] for an empty text, a payload with no
    /// entry, an empty or unordered batch, or a body over the cap of its kind.
    pub fn envelope_length(&self) -> Result<usize, CoreError> {
        let mut plan = Vec::with_capacity(PayloadKind::ALL.len());
        if let Some(text) = self.text {
            plan.push((PayloadKind::Text, text.len()));
        }
        if let Some(grant) = self.grant {
            plan.push((PayloadKind::WriteGrant, grant.encoded_len()));
        }
        if let Some(entries) = self.own_grants {
            plan.push((
                PayloadKind::OwnGrantBatch,
                grant_batch::planned_length(entries)?,
            ));
        }
        Ok(check_plan(&plan)?)
    }

    /// The padded plaintext of a plain ratchet message (padding version 2)
    /// carrying this payload, in the padded size `class` gives it.
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] as [`OutgoingPayload::envelope_length`];
    /// [`CoreError::Padding`] past the largest padded size;
    /// [`CoreError::SecretPayload`] if the buffer refuses a write, which a
    /// payload of the planned size never makes it do.
    pub(crate) fn ratchet_plaintext(&self, class: SizeClass) -> Result<SecretPayload, CoreError> {
        let envelope_length = self.envelope_length()?;
        let size = class.ratchet_padded_size(envelope_length)?;
        let mut plaintext = SecretPayload::with_capacity(size)?;
        plaintext.extend_from_slice(&padding::ratchet_header(envelope_length)?)?;
        self.write_envelope(&mut plaintext)?;
        plaintext.pad_with_zeros_to(size)?;
        Ok(plaintext)
    }

    /// The padded plaintext of a session-starting message (padding version 1):
    /// the frame with `binding` and the sender's two records, then this payload
    /// as the frame payload, in the smallest padded size that holds it and is
    /// at least the 16 KiB bucket (ADR 0011 section 2.6).
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] as [`OutgoingPayload::envelope_length`];
    /// [`CoreError::Frame`] for a record the reader would refuse or a frame
    /// over the largest payload; [`CoreError::Padding`];
    /// [`CoreError::SecretPayload`] as [`OutgoingPayload::ratchet_plaintext`].
    pub(crate) fn session_start_plaintext(
        &self,
        binding: &SessionBinding,
        identity_doc: &[u8],
        device_list: &[u8],
    ) -> Result<SecretPayload, CoreError> {
        let envelope_length = self.envelope_length()?;
        let frame_length = frame::frame_length(identity_doc, device_list, envelope_length)?;
        let size = padding::session_start_padded_size(frame_length)?;
        let mut plaintext = SecretPayload::with_capacity(size)?;
        plaintext.extend_from_slice(&padding::session_start_header(frame_length)?)?;
        frame::write_head(binding, identity_doc, device_list, &mut |bytes: &[u8]| {
            plaintext.extend_from_slice(bytes).map_err(CoreError::from)
        })?;
        self.write_envelope(&mut plaintext)?;
        plaintext.pad_with_zeros_to(size)?;
        Ok(plaintext)
    }

    /// Writes the envelope: the version byte, the text entry, the grant entry,
    /// then the batch entry, in the ascending kind order the reader requires.
    fn write_envelope(&self, out: &mut SecretPayload) -> Result<(), CoreError> {
        out.extend_from_slice(&[ENVELOPE_VERSION])?;
        if let Some(text) = self.text {
            out.extend_from_slice(&entry_header(PayloadKind::Text, text.len())?)?;
            out.extend_from_slice(text)?;
        }
        if let Some(grant) = self.grant {
            out.extend_from_slice(&entry_header(PayloadKind::WriteGrant, grant.encoded_len())?)?;
            grant.append_to(out)?;
        }
        if let Some(entries) = self.own_grants {
            let length = grant_batch::planned_length(entries)?;
            out.extend_from_slice(&entry_header(PayloadKind::OwnGrantBatch, length)?)?;
            grant_batch::write(entries, out)?;
        }
        Ok(())
    }
}

/// What a device-bound message carried, read from its decrypted and unpadded
/// payload: the text, if any, the write grant, if any, and the own-device
/// grant batch, if any.
///
/// No `Debug`, `Clone` or `Serialize`: it holds message content and may hold a
/// write key.
pub(crate) struct OpenedPayload {
    text: Option<Zeroizing<Vec<u8>>>,
    grant: Option<ReceivedWriteGrant>,
    own_batch: Option<OwnGrantBatch>,
}

/// The parts of an [`OpenedPayload`], for the caller that decides what may be
/// kept of each. No `Debug`, `Clone` or `Serialize`.
pub(crate) struct PayloadParts {
    pub(crate) text: Option<Zeroizing<Vec<u8>>>,
    pub(crate) grant: Option<ReceivedWriteGrant>,
    pub(crate) own_batch: Option<OwnGrantBatch>,
}

impl OpenedPayload {
    /// Reads `payload`, the unpadded payload of a device-bound message from
    /// `origin`, as one canonical envelope. The kind rule is checked on the
    /// located envelope before any body is read; every body is then taken from
    /// this one slice.
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] for bytes that are not one canonical
    /// envelope (no raw payload is accepted), for a payload that breaks the
    /// kind rule of `origin`, or for a batch that is not canonical;
    /// [`CoreError::WriteGrant`] for a grant body that is not exactly one
    /// record or a batch entry with a bad record. None carries a byte of the
    /// payload.
    pub(crate) fn read(payload: &[u8], origin: PayloadOrigin) -> Result<Self, CoreError> {
        let layout = EnvelopeLayout::locate(payload)?;
        origin.check(&layout)?;
        let grant = layout
            .body(PayloadKind::WriteGrant, payload)
            .map(WriteGrant::parse)
            .transpose()?;
        let text = layout
            .body(PayloadKind::Text, payload)
            .map(|text| Zeroizing::new(text.to_vec()));
        let own_batch = layout
            .body(PayloadKind::OwnGrantBatch, payload)
            .map(OwnGrantBatch::read)
            .transpose()?;
        Ok(Self {
            text,
            grant,
            own_batch,
        })
    }

    /// The text of the message, or `None` for a control message.
    #[cfg(test)]
    fn text(&self) -> Option<&[u8]> {
        self.text.as_ref().map(|text| text.as_slice())
    }

    /// Whether the message carried a write grant.
    #[cfg(test)]
    const fn carries_grant(&self) -> bool {
        self.grant.is_some()
    }

    /// The text, the write grant and the batch, for the caller that decides
    /// what may be kept of each.
    pub(crate) fn into_parts(self) -> PayloadParts {
        PayloadParts {
            text: self.text,
            grant: self.grant,
            own_batch: self.own_batch,
        }
    }
}

#[cfg(test)]
mod tests;
