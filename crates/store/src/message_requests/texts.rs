// SPDX-License-Identifier: AGPL-3.0-only
//! The texts of a message request (ADR 0021 section 2.7, ADR 0028 section 2.10): what a stranger
//! wrote waits here, with its request, until the user accepts or deletes the request. It is no row
//! of the chat history: a stranger would spend its bound, and a page of it would show a contact.
//!
//! `message-request.v1.t.<account hex>.<index hex>` is one text. Its value is the format byte
//! `0x01`, the local time it was opened at in milliseconds (`u64`, big endian), the 32 bytes of the
//! hash of the key of the sender device, the device id (1 to 127) and the text under the text rule
//! of `pigeon_proto::payload_envelope`. The index has no counter: the names of an account are
//! exactly `0..n` and the next text takes `n`, so any other set of names is
//! [`MessageRequestError::RequestMalformed`], never "no text". Only the delete of the whole request
//! reads none of it, so it is the way out of a damaged one.
//!
//! The rows of one request are bounded by `pigeon_core::message_requests::request_text_fits`. A
//! text over the bound is not stored and the head of the request says so
//! ([`RequestHead::text_not_kept`]).

use pigeon_core::history::charge::Usage;
use pigeon_core::message_requests::{AccountBytes, request_text_fits};
use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_proto::payload_envelope::{MAX_TEXT_BYTES, text_body_length};
use zeroize::Zeroizing;

#[cfg(doc)]
use super::RequestHead;
use super::{head_in, names};
use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::{MessageRequestError, StoreError};

/// The format byte of a text.
const FORMAT: u8 = 0x01;

/// The bytes before the text: the format, the time, the key hash and the device id.
pub(super) const HEADER_LEN: usize = 1 + 8 + DEVICE_ADDRESS_HASH_LEN + 1;

// A request that holds no text yet has room for the longest text, so the first text to a person
// who does not know the sender can be kept.
const _: () = assert!(request_text_fits(
    Usage::new(0, 0),
    (HEADER_LEN + MAX_TEXT_BYTES) as u64
));

/// One text of a request: when this device opened it (display only, never an order), the device
/// whose session it opened on and the text, wiped on drop. No `Debug`, `Display`, `Clone` or
/// `Serialize`: it holds message content.
pub struct RequestText {
    time_ms: u64,
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    device_id: DeviceId,
    text: Zeroizing<Vec<u8>>,
}

impl RequestText {
    /// The local time the text was opened at, in milliseconds since 1970.
    #[must_use]
    pub const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The hash of the key of the device that sent the text.
    #[must_use]
    pub const fn device_key_hash(&self) -> &[u8; DEVICE_ADDRESS_HASH_LEN] {
        &self.device_key_hash
    }

    /// The id of the device that sent the text.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The text: strict UTF-8 of at least one byte.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }

    /// The text, in the buffer it was read into.
    #[must_use]
    pub fn into_text(self) -> Zeroizing<Vec<u8>> {
        self.text
    }

    /// Reads a text back. The text stays in the buffer it was read into: the header is taken off
    /// its front.
    pub(super) fn decode(mut value: Zeroizing<Vec<u8>>) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(&value, FORMAT).map_err(layout)?;
        let time_ms = reader.u64().map_err(layout)?;
        let device_key_hash = reader.array().map_err(layout)?;
        let device_id = DeviceId::new(reader.u8().map_err(layout)?).map_err(|_| malformed())?;
        text_body_length(reader.rest()).map_err(|_| malformed())?;
        value.drain(..HEADER_LEN);
        Ok(Self {
            time_ms,
            device_key_hash,
            device_id,
            text: value,
        })
    }
}

/// A text that was just opened, for [`keep_text_in`]: it borrows the text, so no second copy of it
/// is made outside the stored value. No `Debug`: it holds message content.
pub struct ArrivedText<'a> {
    /// The local time of the open, in milliseconds since 1970.
    pub time_ms: u64,
    /// The hash of the key of the device whose session opened it.
    pub device_key_hash: &'a [u8; DEVICE_ADDRESS_HASH_LEN],
    /// The id of that device.
    pub device_id: DeviceId,
    /// The text.
    pub text: &'a [u8],
}

impl ArrivedText<'_> {
    /// The stored form, built in one zeroizing buffer of its exact size, so no regrowth leaves a
    /// copy of the text behind.
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        text_body_length(self.text).map_err(|_| malformed())?;
        let mut value = Zeroizing::new(Vec::with_capacity(HEADER_LEN + self.text.len()));
        value.push(FORMAT);
        value.extend_from_slice(&self.time_ms.to_be_bytes());
        value.extend_from_slice(self.device_key_hash);
        value.push(self.device_id.get());
        value.extend_from_slice(self.text);
        Ok(value)
    }
}

/// The texts of one request, oldest first, and whether one was not kept. No `Debug`: it holds
/// message content.
pub struct RequestTexts {
    texts: Vec<RequestText>,
    not_kept: bool,
}

impl RequestTexts {
    /// The texts, moved out, oldest first.
    #[must_use]
    pub fn into_texts(self) -> Vec<RequestText> {
        self.texts
    }

    /// Whether at least one text of the request was not kept, because the request was at its bound.
    #[must_use]
    pub const fn not_kept(&self) -> bool {
        self.not_kept
    }
}

const fn malformed() -> StoreError {
    StoreError::MessageRequest(MessageRequestError::RequestMalformed)
}

/// Every layout refusal is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// Keeps `arrived` as the newest text of the request of `account`, inside `transaction`: `true`
/// when it is stored. At the bound of the request it is not: the head then says that a text was
/// not kept, the older texts stay and the answer is `false`.
///
/// # Errors
///
/// [`MessageRequestError::NotARequest`] for an account with no head;
/// [`MessageRequestError::RequestMalformed`] for a head or a set of names that this store does not
/// write, and for a text that is not one valid text; [`StoreError::BackendFault`] and the
/// authentication errors of a row.
pub fn keep_text_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
    arrived: &ArrivedText<'_>,
) -> Result<bool, StoreError> {
    let head = head_in(transaction, account)?.ok_or(not_a_request())?;
    let value = arrived.encode()?;
    let prefix = names::text_prefix(account);
    let index = next_index(account, &transaction.names_with_prefix(&prefix)?)?;
    let (first, end) = range_of_prefix(&prefix);
    let usage = Usage::new(index, transaction.sum_value_lengths(&first, &end)?);
    if request_text_fits(usage, value.len() as u64) {
        RawRecords::put(transaction, &names::text(account, index), &value)?;
        return Ok(true);
    }
    if !head.text_not_kept() {
        let head = head.with_text_not_kept();
        RawRecords::put(transaction, &names::head(account), &head.encode())?;
    }
    Ok(false)
}

/// The texts of the request of `account`, oldest first, and whether one was not kept, read in one
/// transaction.
///
/// # Errors
///
/// [`MessageRequestError::NotARequest`] for an account with no head;
/// [`MessageRequestError::RequestMalformed`] when a record of the request is not what this store
/// writes: no text is given then; [`StoreError::BackendFault`] and the authentication errors of a
/// row.
pub fn texts(database: &Database, account: &AccountBytes) -> Result<RequestTexts, StoreError> {
    database.transaction(|transaction| {
        let head = head_in(transaction, account)?.ok_or(not_a_request())?;
        Ok(RequestTexts {
            texts: texts_in(transaction, account)?,
            not_kept: head.text_not_kept(),
        })
    })
}

/// The texts stored for `account`, oldest first; none for an account that has none.
pub(super) fn texts_in(
    reader: &impl RawRecords,
    account: &AccountBytes,
) -> Result<Vec<RequestText>, StoreError> {
    let (first, end) = range_of_prefix(&names::text_prefix(account));
    let (names, values): (Vec<String>, Vec<_>) =
        reader.read_name_range(&first, &end)?.into_iter().unzip();
    next_index(account, &names)?;
    values.into_iter().map(RequestText::decode).collect()
}

/// Whether a text of `account` is stored, whatever its value.
pub(crate) fn has_texts_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<bool, StoreError> {
    let names = transaction.names_with_prefix(&names::text_prefix(account))?;
    Ok(!names.is_empty())
}

/// Removes every text of `account` by its names, without reading one, so a damaged text goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub(crate) fn remove_texts_in(
    transaction: &Transaction<'_>,
    account: &AccountBytes,
) -> Result<(), StoreError> {
    let (first, end) = range_of_prefix(&names::text_prefix(account));
    transaction.delete_name_range(&first, &end).map(drop)
}

/// The index of the next text of `account`, whose stored names, in order, are `found`.
fn next_index(account: &AccountBytes, found: &[String]) -> Result<u64, StoreError> {
    let whole = (0..)
        .zip(found)
        .all(|(index, name)| names::text(account, index) == *name);
    if whole {
        Ok(found.len() as u64)
    } else {
        Err(malformed())
    }
}

const fn not_a_request() -> StoreError {
    StoreError::MessageRequest(MessageRequestError::NotARequest)
}
