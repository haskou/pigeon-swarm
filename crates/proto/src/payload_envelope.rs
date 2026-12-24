// SPDX-License-Identifier: AGPL-3.0-only
//! The versioned payload envelope (ADR 0012 section 10.2 row V21):
//! inside the session-authenticated plaintext, the list of entries a message
//! carries, each with its own kind (ADR 0021 section 2.5, way 1). Version 1:
//! [`ENVELOPE_VERSION`], then per entry a [`PayloadKind`], a `u32` BE length,
//! the body. One value has one encoding: at least one entry, the last body ends
//! at the last byte, kinds strictly ascending, no empty body, fixed-width
//! lengths; nothing is signed here. Only the kinds in [`PayloadKind`] decode; a
//! reserved ([`RESERVED_PAYLOAD_KINDS`]) or unassigned value is
//! [`PayloadEnvelopeError::UnknownKind`], refused before its length is read
//! (ADR 0011 section 2.1, rule 2), and `0x00` is never a kind. A kind with a
//! fixed body length refuses any other length before its body is read.
//! [`EnvelopeLayout::locate`] checks [`MAX_ENVELOPE_BYTES`] first, never
//! allocates by input length, returns ranges, and decides for both carriers;
//! senders use [`check_plan`], [`entry_header`]. The text body (`text.rs`) is
//! [`TEXT_BODY_VERSION`], then UTF-8 text. Notes: ADR 0021 section 2.5.3,
//! `payload_envelope.rs`.

use std::ops::Range;

use thiserror::Error;

mod text;

pub use self::text::{
    MAX_TEXT_BYTES, TEXT_BODY_VERSION, TextError, read_text_body, text_body_length,
};

/// The version byte at offset 0 (ADR 0012 row V21). The floor and the newest
/// version are both 1: a reader accepts exactly this one and refuses every
/// other byte, `0x00` included, as [`PayloadEnvelopeError::UnknownVersion`].
pub const ENVELOPE_VERSION: u8 = 0x01;

/// The most bytes of an envelope: the largest plaintext of spec §4.5, 258 048
/// bytes (256 KiB minus the 4 KiB ciphertext overhead, `MAX_PLAINTEXT_BYTES`
/// in `pigeon-crypto`), minus the 16 bytes of the plain ratchet header (the
/// version, the 4-byte length and the 11 fresh bytes,
/// `RATCHET_HEADER_BYTES` in `pigeon-core`). `pigeon-core` pins the equality
/// with `padding::MAX_RATCHET_PAYLOAD_BYTES`, because this crate sits below
/// both and cannot name them (ADR 0004).
pub const MAX_ENVELOPE_BYTES: usize = 258_032;

/// Bytes of an entry header: the kind and the 4-byte body length.
pub const ENTRY_HEADER_BYTES: usize = 5;

/// The most bytes of a write grant body: one grant record of ADR 0021 §2.5,
/// 1 + 1 + 255 + 32 + 32 + 8 + 1 + 255. The equality with the record writer of
/// `pigeon-crypto` is tested where the grant kind is built, not here.
pub const MAX_WRITE_GRANT_BODY_BYTES: usize = 585;

/// The most bytes of a text body: the longest text ([`MAX_TEXT_BYTES`]) and its version byte. The
/// rule of the text is [`read_text_body`].
pub const MAX_TEXT_BODY_BYTES: usize = text::TEXT_VERSION_BYTES + MAX_TEXT_BYTES;

/// The bytes of the envelope of the longest text with every entry that may go beside it: the
/// message id and the sender time that every text carries, and the largest write grant (ADR 0021
/// section 2.5.3). `pigeon-core` holds it to the room of every kind of message.
pub const MAX_TEXT_ENVELOPE_BYTES: usize = VERSION_BYTES
    + ENTRY_HEADER_BYTES
    + MAX_TEXT_BODY_BYTES
    + ENTRY_HEADER_BYTES
    + MAX_WRITE_GRANT_BODY_BYTES
    + ENTRY_HEADER_BYTES
    + MESSAGE_ID_BODY_BYTES
    + ENTRY_HEADER_BYTES
    + SENDER_TIME_BODY_BYTES;

// The largest envelope has room for the longest text and all that goes beside it.
const _: () = assert!(MAX_TEXT_ENVELOPE_BYTES <= MAX_ENVELOPE_BYTES);

/// The most bytes of an own-device grant batch body: the whole room of the
/// envelope after the version byte and one entry header (spec §3.8.11). The
/// layout of the batch, and its own limits, are checked where the batch is
/// read, in `pigeon-core`.
pub const MAX_OWN_GRANT_BATCH_BODY_BYTES: usize =
    MAX_ENVELOPE_BYTES - VERSION_BYTES - ENTRY_HEADER_BYTES;

/// The exact bytes of a message id body, kind `0x0E`: the 16-byte id of the
/// copy (ADR 0013 row 35, ADR 0021 section 2.6.2). No version byte: a new
/// layout is a new kind. Every 16-byte value is canonical.
pub const MESSAGE_ID_BODY_BYTES: usize = 16;

/// The exact bytes of a delivery acknowledgement body, kind `0x0F`: the
/// message id of the copy it acknowledges (ADR 0021 section 2.6.2). No version
/// byte: a new layout is a new kind. Every 16-byte value is canonical.
pub const DELIVERY_ACK_BODY_BYTES: usize = 16;

/// The exact bytes of a sender time body, kind `0x10`: the milliseconds since
/// 1970 UTC at which the sender sent the text, as a `u64` in big-endian (ADR
/// 0021 section 2.6.2). No version byte: a new layout is a new kind. Every
/// 8-byte value is canonical here; the range of a value is a rule of
/// `pigeon-core`.
pub const SENDER_TIME_BODY_BYTES: usize = 8;

/// Bytes of the version at the start of an envelope.
const VERSION_BYTES: usize = 1;

/// The kind values held for later kinds (ADR 0012 section 10.2 row V21, ADR
/// 0021 §2.5 and ADR 0025 §2.8.6). They never decode today and are never reused
/// for another meaning: `0x02` reply, `0x03` edit, `0x04` delete, `0x05`
/// reaction, `0x06` receipt, `0x07` typing, `0x08` attachment descriptor,
/// `0x09` sticker reference, `0x0A` call signal, `0x0B` poll. `0x00` is never a
/// kind and `0x11` to `0xFF` are unassigned. A kind that decodes has left this
/// list and is never reused for another meaning (row V21): `0x0D`, `0x0E`,
/// `0x0F` and `0x10`, held first in row V21, are now
/// [`PayloadKind::OwnGrantBatch`], [`PayloadKind::MessageId`],
/// [`PayloadKind::DeliveryAck`] and [`PayloadKind::SenderTime`].
pub const RESERVED_PAYLOAD_KINDS: [u8; 10] =
    [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B];

/// What an entry of the envelope carries: the closed list of the kinds that
/// decode today. The value is the kind byte on the wire and never changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadKind {
    /// User text: the text version byte, then UTF-8 text ([`read_text_body`]).
    Text = 0x01,
    /// A write grant, one grant record as `pigeon-crypto` writes it (ADR 0021
    /// §2.5).
    WriteGrant = 0x0C,
    /// The write grants one device of an account hands to another device of
    /// the same account (spec §3.8.11, "Kind"). Only the own-device rule of
    /// `pigeon-core` lets a payload carry it.
    OwnGrantBatch = 0x0D,
    /// The 16-byte id of the copy that carries a text
    /// ([`MESSAGE_ID_BODY_BYTES`]); the envelope rule of `pigeon-core` ties it
    /// to the text entry (ADR 0021 section 2.6.2).
    MessageId = 0x0E,
    /// The acknowledgement of one received copy: its 16-byte message id
    /// ([`DELIVERY_ACK_BODY_BYTES`], ADR 0021 section 2.6.2).
    DeliveryAck = 0x0F,
    /// The time the sender sent the text, in milliseconds
    /// ([`SENDER_TIME_BODY_BYTES`]); every copy of one send carries the same
    /// value, and the envelope rule of `pigeon-core` ties it to the text entry
    /// (ADR 0021 section 2.6.2).
    SenderTime = 0x10,
}

impl PayloadKind {
    /// Every kind that decodes, in ascending wire order.
    pub const ALL: [Self; 6] = [
        Self::Text,
        Self::WriteGrant,
        Self::OwnGrantBatch,
        Self::MessageId,
        Self::DeliveryAck,
        Self::SenderTime,
    ];

    /// The kind with this wire byte, or `None` for a reserved, unassigned or
    /// zero byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Text),
            0x0C => Some(Self::WriteGrant),
            0x0D => Some(Self::OwnGrantBatch),
            0x0E => Some(Self::MessageId),
            0x0F => Some(Self::DeliveryAck),
            0x10 => Some(Self::SenderTime),
            _ => None,
        }
    }

    /// The wire byte of this kind.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    /// The most body bytes an entry of this kind may carry.
    #[must_use]
    pub const fn max_body_bytes(self) -> usize {
        match self {
            Self::Text => MAX_TEXT_BODY_BYTES,
            Self::WriteGrant => MAX_WRITE_GRANT_BODY_BYTES,
            Self::OwnGrantBatch => MAX_OWN_GRANT_BATCH_BODY_BYTES,
            Self::MessageId => MESSAGE_ID_BODY_BYTES,
            Self::DeliveryAck => DELIVERY_ACK_BODY_BYTES,
            Self::SenderTime => SENDER_TIME_BODY_BYTES,
        }
    }

    /// The one body length an entry of this kind has, or `None` for a kind
    /// whose body length varies up to [`PayloadKind::max_body_bytes`].
    #[must_use]
    pub const fn fixed_body_bytes(self) -> Option<usize> {
        match self {
            Self::Text | Self::WriteGrant | Self::OwnGrantBatch => None,
            Self::MessageId => Some(MESSAGE_ID_BODY_BYTES),
            Self::DeliveryAck => Some(DELIVERY_ACK_BODY_BYTES),
            Self::SenderTime => Some(SENDER_TIME_BODY_BYTES),
        }
    }
}

/// Why bytes are not one canonical envelope. Carries no content byte, so it
/// is safe to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PayloadEnvelopeError {
    /// More than [`MAX_ENVELOPE_BYTES`] bytes; refused before any byte is read.
    #[error("the payload envelope is larger than the limit")]
    TooLarge,
    /// The version byte is not [`ENVELOPE_VERSION`].
    #[error("the payload envelope version is not supported")]
    UnknownVersion,
    /// The envelope has no entry.
    #[error("the payload envelope has no entry")]
    Empty,
    /// The bytes end inside an entry header or a body, or bytes too few for
    /// an entry header follow the last entry.
    #[error("the payload envelope ends inside an entry")]
    Truncated,
    /// An entry kind that is not in the closed list of [`PayloadKind`].
    #[error("the payload envelope has an unknown entry kind")]
    UnknownKind,
    /// A kind repeats or is not above the kind before it.
    #[error("the payload envelope entries are not in ascending kind order")]
    KindOutOfOrder,
    /// An entry with a body of zero bytes.
    #[error("the payload envelope has an entry with an empty body")]
    EmptyBody,
    /// A body longer than the cap of its kind.
    #[error("the payload envelope has an entry body over the cap of its kind")]
    BodyTooLarge,
    /// A body of a kind with one fixed length ([`PayloadKind::fixed_body_bytes`])
    /// that has another length; refused before the body is read.
    #[error("the payload envelope has an entry body that is not the fixed length of its kind")]
    BodyLengthNotFixed,
    /// A text body whose version byte is not [`TEXT_BODY_VERSION`].
    #[error("the text body version is not supported")]
    UnknownTextVersion,
    /// A text body with no text.
    #[error("the text body has no text")]
    EmptyText,
    /// A text longer than [`MAX_TEXT_BYTES`]; refused before the UTF-8 scan.
    #[error("the text is longer than the limit")]
    TextTooLarge,
    /// A text that is not strict UTF-8.
    #[error("the text is not valid UTF-8")]
    NotUtf8,
    /// A payload from a device of the opening account that is not exactly one
    /// entry of kind `0x0D` (spec §3.8.11, "Kind": the kind rule).
    #[error("a payload from an own device is not one own-device grant batch")]
    OwnPayloadNotGrantBatch,
    /// An entry of kind `0x0D` in a payload from another account (spec
    /// §3.8.11, "Kind": the kind rule).
    #[error("an own-device grant batch came from another account")]
    GrantBatchFromAnotherAccount,
    /// The `batch_version` byte of an own-device grant batch is not `0x01`.
    #[error("the own-device grant batch version is not supported")]
    GrantBatchVersion,
    /// An own-device grant batch with a count of zero.
    #[error("the own-device grant batch has no entry")]
    GrantBatchEmpty,
    /// An own-device grant batch that ends before its count of entries or
    /// inside the header of an entry.
    #[error("the own-device grant batch ends inside an entry")]
    GrantBatchTruncated,
    /// An own-device grant batch with a byte after its last counted entry.
    #[error("the own-device grant batch has bytes after its last entry")]
    GrantBatchTrailingBytes,
    /// Two entries of an own-device grant batch that are equal or not in
    /// strictly ascending order.
    #[error("the own-device grant batch entries are not strictly ascending")]
    GrantBatchNotAscending,
    /// A text entry with no message id entry beside it (ADR 0021 section
    /// 2.6.2, the envelope rule).
    #[error("a text entry has no message id entry")]
    TextWithoutMessageId,
    /// A message id entry with no text entry beside it (the envelope rule).
    #[error("a message id entry has no text entry")]
    MessageIdWithoutText,
    /// A text entry with no sender time entry beside it (the envelope rule).
    #[error("a text entry has no sender time entry")]
    TextWithoutSenderTime,
    /// A sender time entry with no text entry beside it (the envelope rule).
    #[error("a sender time entry has no text entry")]
    SenderTimeWithoutText,
    /// A delivery acknowledgement that is neither alone nor beside a text and
    /// its message id (the envelope rule).
    #[error("a delivery acknowledgement is neither alone nor beside a text")]
    AckBesideControl,
}

/// Where the bodies of one checked envelope are, as ranges into the bytes it
/// was located in. Holds no body: `Debug` prints ranges only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeLayout {
    text: Option<Range<usize>>,
    write_grant: Option<Range<usize>>,
    own_grant_batch: Option<Range<usize>>,
    message_id: Option<Range<usize>>,
    delivery_ack: Option<Range<usize>>,
    sender_time: Option<Range<usize>>,
}

impl EnvelopeLayout {
    /// Checks that `bytes` are one canonical envelope and finds its bodies.
    /// The size is checked first, the version next, then each entry header;
    /// nothing is allocated by a length from the bytes, and no body is read.
    ///
    /// # Errors
    /// [`PayloadEnvelopeError::TooLarge`] past [`MAX_ENVELOPE_BYTES`];
    /// [`PayloadEnvelopeError::Truncated`] for no bytes at all, an entry cut
    /// short, or a leftover too short for an entry header (a trailing byte);
    /// [`PayloadEnvelopeError::UnknownVersion`];
    /// [`PayloadEnvelopeError::Empty`] for a version byte alone;
    /// [`PayloadEnvelopeError::UnknownKind`] (before the length is read);
    /// [`PayloadEnvelopeError::KindOutOfOrder`];
    /// [`PayloadEnvelopeError::BodyLengthNotFixed`] and
    /// [`PayloadEnvelopeError::EmptyBody`];
    /// [`PayloadEnvelopeError::BodyTooLarge`] (before the bytes are checked).
    pub fn locate(bytes: &[u8]) -> Result<Self, PayloadEnvelopeError> {
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(PayloadEnvelopeError::TooLarge);
        }
        let version = bytes.first().ok_or(PayloadEnvelopeError::Truncated)?;
        if *version != ENVELOPE_VERSION {
            return Err(PayloadEnvelopeError::UnknownVersion);
        }
        if bytes.len() == VERSION_BYTES {
            return Err(PayloadEnvelopeError::Empty);
        }
        let mut layout = Self::default();
        let mut previous: Option<PayloadKind> = None;
        let mut position = VERSION_BYTES;
        while position < bytes.len() {
            let (kind, body) = read_entry(bytes, position, previous)?;
            position = body.end;
            layout.set(kind, body);
            previous = Some(kind);
        }
        Ok(layout)
    }

    /// The range of the body of `kind` in the located bytes, if the envelope
    /// has an entry of that kind.
    #[must_use]
    pub const fn range(&self, kind: PayloadKind) -> Option<&Range<usize>> {
        match kind {
            PayloadKind::Text => self.text.as_ref(),
            PayloadKind::WriteGrant => self.write_grant.as_ref(),
            PayloadKind::OwnGrantBatch => self.own_grant_batch.as_ref(),
            PayloadKind::MessageId => self.message_id.as_ref(),
            PayloadKind::DeliveryAck => self.delivery_ack.as_ref(),
            PayloadKind::SenderTime => self.sender_time.as_ref(),
        }
    }

    /// Whether the envelope has an entry of `kind` and no entry of any other
    /// kind. The kind rule of the own-device batch asks it (spec §3.8.11); it
    /// counts the entries, so a kind added later cannot slip in beside it.
    #[must_use]
    pub fn is_only(&self, kind: PayloadKind) -> bool {
        PayloadKind::ALL
            .iter()
            .all(|&other| self.range(other).is_some() == (other == kind))
    }

    /// The body of `kind` inside `bytes`, which must be the bytes this layout
    /// was located in; `None` when there is no such entry.
    #[must_use]
    pub fn body<'a>(&self, kind: PayloadKind, bytes: &'a [u8]) -> Option<&'a [u8]> {
        self.range(kind).and_then(|range| bytes.get(range.clone()))
    }

    fn set(&mut self, kind: PayloadKind, body: Range<usize>) {
        match kind {
            PayloadKind::Text => self.text = Some(body),
            PayloadKind::WriteGrant => self.write_grant = Some(body),
            PayloadKind::OwnGrantBatch => self.own_grant_batch = Some(body),
            PayloadKind::MessageId => self.message_id = Some(body),
            PayloadKind::DeliveryAck => self.delivery_ack = Some(body),
            PayloadKind::SenderTime => self.sender_time = Some(body),
        }
    }
}

/// Reads the entry that starts at `at`: its kind, then its body range. The
/// kind is checked before the length is read, and the length rule of the kind
/// before the bytes the body would need.
fn read_entry(
    bytes: &[u8],
    at: usize,
    previous: Option<PayloadKind>,
) -> Result<(PayloadKind, Range<usize>), PayloadEnvelopeError> {
    let header = at
        .checked_add(ENTRY_HEADER_BYTES)
        .and_then(|end| bytes.get(at..end))
        .ok_or(PayloadEnvelopeError::Truncated)?;
    let (&kind_byte, length_bytes) = header
        .split_first()
        .ok_or(PayloadEnvelopeError::Truncated)?;
    let kind = PayloadKind::from_byte(kind_byte).ok_or(PayloadEnvelopeError::UnknownKind)?;
    if previous.is_some_and(|before| kind_byte <= before.as_byte()) {
        return Err(PayloadEnvelopeError::KindOutOfOrder);
    }
    let length = body_length(length_bytes)?;
    check_body_length(kind, length)?;
    let start = at + ENTRY_HEADER_BYTES;
    let end = start
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or(PayloadEnvelopeError::Truncated)?;
    Ok((kind, start..end))
}

/// The one length rule of an entry body, for the reader and the sender: a
/// fixed length first, then no empty body, then the cap of the kind.
const fn check_body_length(kind: PayloadKind, length: usize) -> Result<(), PayloadEnvelopeError> {
    if let Some(fixed) = kind.fixed_body_bytes()
        && length != fixed
    {
        return Err(PayloadEnvelopeError::BodyLengthNotFixed);
    }
    if length == 0 {
        return Err(PayloadEnvelopeError::EmptyBody);
    }
    if length > kind.max_body_bytes() {
        return Err(PayloadEnvelopeError::BodyTooLarge);
    }
    Ok(())
}

/// The body length of the 4 big-endian bytes of an entry header.
fn body_length(length_bytes: &[u8]) -> Result<usize, PayloadEnvelopeError> {
    let length = <[u8; 4]>::try_from(length_bytes).map_err(|_| PayloadEnvelopeError::Truncated)?;
    usize::try_from(u32::from_be_bytes(length)).map_err(|_| PayloadEnvelopeError::BodyTooLarge)
}

/// Checks the entries a sender plans to write, as pairs of kind and body
/// length in the order they would be written, and returns the total size of
/// the envelope: the version byte, then each header and body.
///
/// # Errors
/// [`PayloadEnvelopeError::Empty`] for no entry;
/// [`PayloadEnvelopeError::KindOutOfOrder`] for a repeated or descending
/// kind; [`PayloadEnvelopeError::BodyLengthNotFixed`],
/// [`PayloadEnvelopeError::EmptyBody`] and
/// [`PayloadEnvelopeError::BodyTooLarge`] as [`entry_header`];
/// [`PayloadEnvelopeError::TooLarge`] when the total passes
/// [`MAX_ENVELOPE_BYTES`], so the caller never builds what [`EnvelopeLayout::locate`]
/// refuses.
pub fn check_plan(entries: &[(PayloadKind, usize)]) -> Result<usize, PayloadEnvelopeError> {
    if entries.is_empty() {
        return Err(PayloadEnvelopeError::Empty);
    }
    let mut total = VERSION_BYTES;
    let mut previous: Option<PayloadKind> = None;
    for &(kind, body_length) in entries {
        entry_header(kind, body_length)?;
        if previous.is_some_and(|before| kind.as_byte() <= before.as_byte()) {
            return Err(PayloadEnvelopeError::KindOutOfOrder);
        }
        total = total
            .checked_add(ENTRY_HEADER_BYTES)
            .and_then(|sum| sum.checked_add(body_length))
            .filter(|sum| *sum <= MAX_ENVELOPE_BYTES)
            .ok_or(PayloadEnvelopeError::TooLarge)?;
        previous = Some(kind);
    }
    Ok(total)
}

/// The header of an entry of `kind` whose body has `body_length` bytes: the
/// kind byte and the length, 4 bytes big-endian.
///
/// # Errors
/// [`PayloadEnvelopeError::BodyLengthNotFixed`] for a kind of one fixed length
/// and any other length; [`PayloadEnvelopeError::EmptyBody`] for a length of
/// zero; [`PayloadEnvelopeError::BodyTooLarge`] over the cap of the kind.
pub fn entry_header(
    kind: PayloadKind,
    body_length: usize,
) -> Result<[u8; ENTRY_HEADER_BYTES], PayloadEnvelopeError> {
    check_body_length(kind, body_length)?;
    let length = u32::try_from(body_length).map_err(|_| PayloadEnvelopeError::BodyTooLarge)?;
    let [first, second, third, fourth] = length.to_be_bytes();
    Ok([kind.as_byte(), first, second, third, fourth])
}

#[cfg(test)]
mod tests;
