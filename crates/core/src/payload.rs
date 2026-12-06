// SPDX-License-Identifier: AGPL-3.0-only
//! What a device-bound message carries: the payload envelope of `pigeon_proto::payload_envelope`
//! (ADR 0012 section 10.2 row V21) with a text entry and its message id (kind `0x0E`), a
//! write-grant entry (ADR 0021 section 2.5, kind `0x0C`) or both, a delivery acknowledgement (kind
//! `0x0F`, ADR 0021 section 2.6.2), or the one own-device grant batch entry (spec section 3.8.11,
//! kind `0x0D`, `grant_batch`), written into a `SecretPayload` with its padding and read back.
//!
//! Writing: a write grant holds the private write key, so every device-bound plaintext is built
//! inside one `SecretPayload` (ADR 0021 section 2.2, "Secret exits"), which has no bytes getter
//! and leaves only through its two encrypting exits, which refuse a session that is not `0x02`
//! send-ready. `check_plan` refuses what the reader would refuse before anything is written.
//! Reading: `OpenedPayload::read` locates the envelope once and reads every body from that slice;
//! a payload that is not one canonical envelope, or whose text body is not one valid text (version
//! byte, strict UTF-8) or whose grant body is not one exact record, is refused whole with a typed
//! error that carries no byte, with no raw fallback. The kind rule (spec section 3.8.11, "Kind") and
//! the envelope rule (`check_entry_rule`) are checked before any body is read. Whether a grant may
//! be stored is the SDK's decision. The caller
//! names the [`SizeClass`]; a session-starting message keeps the 16 KiB floor. Notes: ADR 0021
//! section 2.5.3, `payload.rs`.

use pigeon_crypto::{
    secret_payload::SecretPayload,
    session::binding::SessionBinding,
    write_grant::{MAX_WRITE_GRANT_LEN, ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::payload_envelope::{
    DELIVERY_ACK_BODY_BYTES, ENVELOPE_VERSION, EnvelopeLayout, MAX_WRITE_GRANT_BODY_BYTES,
    MESSAGE_ID_BODY_BYTES, PayloadEnvelopeError, PayloadKind, TEXT_BODY_VERSION, check_plan,
    entry_header, read_text_body, text_body_length,
};
use zeroize::Zeroizing;

use crate::{
    error::CoreError,
    frame,
    outbox::{MESSAGE_ID_LEN, MessageId},
    padding,
};

mod grant_batch;

pub(crate) use self::grant_batch::PayloadOrigin;
pub use self::grant_batch::{BATCH_VERSION, OutgoingOwnGrant, OwnGrantBatch, OwnGrantEntry};

// The envelope caps a grant body at one record of the crypto writer.
const _: () = assert!(MAX_WRITE_GRANT_BODY_BYTES == MAX_WRITE_GRANT_LEN);
// The id entry and the acknowledgement carry one outbox message id each.
const _: () = assert!(MESSAGE_ID_BODY_BYTES == MESSAGE_ID_LEN);
const _: () = assert!(DELIVERY_ACK_BODY_BYTES == MESSAGE_ID_LEN);

/// The envelope rule of ADR 0021 section 2.6.2, for every origin: a text entry
/// comes with exactly one message id entry and an id entry with a text; a
/// delivery acknowledgement is alone or beside a text and its id. Kinds never
/// repeat (the layout refuses it), so a present entry is exactly one.
///
/// # Errors
/// [`PayloadEnvelopeError::TextWithoutMessageId`],
/// [`PayloadEnvelopeError::MessageIdWithoutText`] and
/// [`PayloadEnvelopeError::AckBesideControl`].
pub(crate) fn check_entry_rule(layout: &EnvelopeLayout) -> Result<(), PayloadEnvelopeError> {
    let has = |kind| layout.range(kind).is_some();
    let text = has(PayloadKind::Text);
    let message_id = has(PayloadKind::MessageId);
    if text && !message_id {
        return Err(PayloadEnvelopeError::TextWithoutMessageId);
    }
    if message_id && !text {
        return Err(PayloadEnvelopeError::MessageIdWithoutText);
    }
    if has(PayloadKind::DeliveryAck)
        && PayloadKind::ALL
            .into_iter()
            .any(|kind| has(kind) && !goes_beside_an_ack(kind))
    {
        return Err(PayloadEnvelopeError::AckBesideControl);
    }
    Ok(())
}

/// Whether an entry of `kind` may share an envelope with an acknowledgement:
/// only a text and its id, never a grant or the own-device grant batch.
#[deny(clippy::wildcard_enum_match_arm)]
const fn goes_beside_an_ack(kind: PayloadKind) -> bool {
    match kind {
        PayloadKind::Text | PayloadKind::MessageId | PayloadKind::DeliveryAck => true,
        PayloadKind::WriteGrant | PayloadKind::OwnGrantBatch => false,
    }
}

/// The size class a device-bound blob is sealed for, chosen by the caller of
/// the seal. Each class sets the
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

/// What a device-bound message carries on its way out: a text with its message
/// id, a write grant of this device's own mailbox, or both; a delivery
/// acknowledgement; or an own-device grant batch. Borrows every part; holds no
/// copy of the key. A text never leaves without its id: no constructor takes
/// one without the other (the envelope rule, `check_entry_rule`).
///
/// No `Debug`, `Clone` or `Serialize`: it borrows a secret.
pub struct OutgoingPayload<'a> {
    text: Option<(&'a [u8], &'a MessageId)>,
    grant: Option<&'a WriteGrant>,
    own_grants: Option<&'a [OutgoingOwnGrant<'a>]>,
    delivery_ack: Option<&'a MessageId>,
}

impl<'a> OutgoingPayload<'a> {
    /// A message of `text` alone, the copy `id`: strict UTF-8 of 1 to
    /// [`pigeon_proto::payload_envelope::MAX_TEXT_BYTES`] bytes; the plan
    /// refuses anything else before a byte is written.
    #[must_use]
    pub const fn text(text: &'a [u8], id: &'a MessageId) -> Self {
        Self {
            text: Some((text, id)),
            grant: None,
            own_grants: None,
            delivery_ack: None,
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
            delivery_ack: None,
        }
    }

    /// The acknowledgement of the received copy `acked` and nothing else (ADR
    /// 0021 section 2.6.2): a control message that no history or user
    /// interface shows.
    #[must_use]
    pub const fn delivery_ack(acked: &'a MessageId) -> Self {
        Self {
            text: None,
            grant: None,
            own_grants: None,
            delivery_ack: Some(acked),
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
            delivery_ack: None,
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
            delivery_ack: self.delivery_ack,
        }
    }

    /// The length of the envelope: the version byte, then each entry header
    /// and body, as `check_plan` counts them.
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] for a text that is empty, over the text
    /// room or not UTF-8, a payload with no entry, an empty or unordered batch,
    /// or a body over the cap of its kind.
    pub fn envelope_length(&self) -> Result<usize, CoreError> {
        let mut plan = Vec::with_capacity(PayloadKind::ALL.len());
        if let Some((text, _)) = self.text {
            let body_length = text_body_length(text).map_err(PayloadEnvelopeError::from)?;
            plan.push((PayloadKind::Text, body_length));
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
        if self.text.is_some() {
            plan.push((PayloadKind::MessageId, MESSAGE_ID_LEN));
        }
        if self.delivery_ack.is_some() {
            plan.push((PayloadKind::DeliveryAck, MESSAGE_ID_LEN));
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
    /// the batch entry, the message id entry, then the acknowledgement entry,
    /// in the ascending kind order the reader requires. The plan has checked
    /// every body, the text included.
    fn write_envelope(&self, out: &mut SecretPayload) -> Result<(), CoreError> {
        out.extend_from_slice(&[ENVELOPE_VERSION])?;
        if let Some((text, _)) = self.text {
            let body_length = text_body_length(text).map_err(PayloadEnvelopeError::from)?;
            out.extend_from_slice(&entry_header(PayloadKind::Text, body_length)?)?;
            out.extend_from_slice(&[TEXT_BODY_VERSION])?;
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
        if let Some((_, id)) = self.text {
            out.extend_from_slice(&entry_header(PayloadKind::MessageId, MESSAGE_ID_LEN)?)?;
            out.extend_from_slice(id.as_bytes())?;
        }
        if let Some(acked) = self.delivery_ack {
            out.extend_from_slice(&entry_header(PayloadKind::DeliveryAck, MESSAGE_ID_LEN)?)?;
            out.extend_from_slice(acked.as_bytes())?;
        }
        Ok(())
    }
}

/// What a device-bound message carried, read from its decrypted and unpadded
/// payload: the text with its message id, if any, the write grant, if any, the
/// own-device grant batch, if any, and the acknowledgement, if any.
///
/// No `Debug`, `Clone` or `Serialize`: it holds message content and may hold a
/// write key.
pub(crate) struct OpenedPayload {
    text: Option<Zeroizing<Vec<u8>>>,
    message_id: Option<MessageId>,
    grant: Option<ReceivedWriteGrant>,
    own_batch: Option<OwnGrantBatch>,
    delivery_ack: Option<MessageId>,
}

/// The parts of an [`OpenedPayload`], for the caller that decides what may be
/// kept of each. No `Debug`, `Clone` or `Serialize`.
pub(crate) struct PayloadParts {
    pub(crate) text: Option<Zeroizing<Vec<u8>>>,
    pub(crate) message_id: Option<MessageId>,
    pub(crate) grant: Option<ReceivedWriteGrant>,
    pub(crate) own_batch: Option<OwnGrantBatch>,
    pub(crate) delivery_ack: Option<MessageId>,
}

impl OpenedPayload {
    /// Reads `payload`, the unpadded payload of a device-bound message from
    /// `origin`, as one canonical envelope. The kind rule and the envelope rule
    /// are checked on the located envelope before any body is read; every body
    /// is then taken from this one slice. Every 16-byte id body is canonical.
    ///
    /// # Errors
    /// [`CoreError::PayloadEnvelope`] for bytes that are not one canonical
    /// envelope (no raw payload is accepted), for a text body that is not a
    /// version byte and strict UTF-8 text, for a payload that breaks the kind
    /// rule of `origin` or the envelope rule, or for a batch that is not
    /// canonical;
    /// [`CoreError::WriteGrant`] for a grant body that is not exactly one
    /// record or a batch entry with a bad record. None carries a byte of the
    /// payload.
    pub(crate) fn read(payload: &[u8], origin: PayloadOrigin) -> Result<Self, CoreError> {
        let layout = EnvelopeLayout::locate(payload)?;
        origin.check(&layout)?;
        check_entry_rule(&layout)?;
        let text = layout
            .body(PayloadKind::Text, payload)
            .map(read_text_body)
            .transpose()?
            .map(|text| Zeroizing::new(text.as_bytes().to_vec()));
        let grant = layout
            .body(PayloadKind::WriteGrant, payload)
            .map(WriteGrant::parse)
            .transpose()?;
        let own_batch = layout
            .body(PayloadKind::OwnGrantBatch, payload)
            .map(OwnGrantBatch::read)
            .transpose()?;
        Ok(Self {
            text,
            message_id: read_id(&layout, PayloadKind::MessageId, payload)?,
            grant,
            own_batch,
            delivery_ack: read_id(&layout, PayloadKind::DeliveryAck, payload)?,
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

    /// The message id of the text, or `None` for a control message.
    #[cfg(test)]
    const fn message_id(&self) -> Option<&MessageId> {
        self.message_id.as_ref()
    }

    /// The id the acknowledgement names, or `None` for a message with none.
    #[cfg(test)]
    const fn delivery_ack(&self) -> Option<&MessageId> {
        self.delivery_ack.as_ref()
    }

    /// The text, its id, the write grant, the batch and the acknowledgement,
    /// for the caller that decides what may be kept of each.
    pub(crate) fn into_parts(self) -> PayloadParts {
        PayloadParts {
            text: self.text,
            message_id: self.message_id,
            grant: self.grant,
            own_batch: self.own_batch,
            delivery_ack: self.delivery_ack,
        }
    }
}

/// The 16-byte id body of `kind` in `payload`, located by `layout`; the layout
/// refused every other length, so a body that is not 16 bytes is never here.
fn read_id(
    layout: &EnvelopeLayout,
    kind: PayloadKind,
    payload: &[u8],
) -> Result<Option<MessageId>, PayloadEnvelopeError> {
    layout
        .body(kind, payload)
        .map(|body| {
            <[u8; MESSAGE_ID_LEN]>::try_from(body)
                .map(MessageId::from_bytes)
                .map_err(|_| PayloadEnvelopeError::BodyLengthNotFixed)
        })
        .transpose()
}

#[cfg(test)]
mod tests;
