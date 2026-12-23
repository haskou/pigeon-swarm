// SPDX-License-Identifier: AGPL-3.0-only
//! The pointer record of a sent row: `history.v1.i.<id hex>` names the row by its lasting id
//! and lists the copies of its send, so the delivery state of a message is read by the id of
//! its row and never by its place or its text (ADR 0021 section 2.6.2, "The id of a sent
//! message").
//!
//! The value is the format byte `0x01`, the account (32 bytes), the index of the row (`u64` big
//! endian), `D`, the number of devices the send reaches (1 to 127), `n`, the number of copies
//! listed so far (1 to `D`) and `n` pairs of a device id (1 to 127) and the 16 bytes of the id of
//! its copy, the devices strictly ascending: `43 + 17 n` bytes. The first copy of a send writes
//! it with its row, in one transaction; each later copy adds its pair in its own transaction;
//! a reroute and a re-seal add none, because a copy keeps its id. A pointer that lists a device
//! twice, more than `D` copies or an id of a copy twice is damage, never overwritten.
//!
//! The row itself holds the same id, so a pointer is believed only while the row at its place
//! holds the id that names it: a pointer that outlives its row, or that a delete missed, answers
//! for nothing.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::{MESSAGE_ID_LEN, MessageId};
use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::account::ACCOUNT_ID_LEN;

use super::counter::{layout, malformed};
use super::{names, record};
use crate::database::RawRecords;
use crate::error::{HistoryError, StoreError};

/// The only format byte of a pointer.
const FORMAT: u8 = 0x01;

/// The bytes of one copy in a pointer: its device and its id.
const ENTRY_LEN: usize = 1 + MESSAGE_ID_LEN;

/// The bytes before the pairs: the format, the account, the index, `D` and `n`.
const FIXED_LEN: usize = 1 + ACCOUNT_ID_LEN + 8 + 1 + 1;

/// The largest device id of a send.
const MAX_DEVICE: u8 = 127;

/// The error of a pointer that cannot take a copy: the store never writes one like it.
const fn damaged() -> StoreError {
    StoreError::History(HistoryError::HistoryDamaged)
}

/// Whether `device` is a device id: 1 to 127.
const fn is_device(device: u8) -> bool {
    device >= 1 && device <= MAX_DEVICE
}

/// Whether one copy id is listed for two devices.
fn repeats_a_copy(copies: &[(u8, MessageId)]) -> bool {
    copies
        .iter()
        .enumerate()
        .any(|(at, (_, copy))| copies[..at].iter().any(|(_, earlier)| earlier == copy))
}

/// What the pointer of one sent row holds: the place of the row, the devices of the send and the
/// copies listed so far. Built only by [`Pointer::new`] and
/// [`Pointer::decode`], so the invariants of the layout hold for every value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pointer {
    account: [u8; ACCOUNT_ID_LEN],
    index: u64,
    devices: u8,
    copies: Vec<(u8, MessageId)>,
}

impl Pointer {
    /// The pointer of the row at `index` of the conversation with `account`, for a send to
    /// `devices` devices that lists `copies`.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for `devices` outside 1 to 127, for no copy or more
    /// copies than devices, for a device that is not 1 to 127 or not above the one before it, and
    /// for a copy id listed twice.
    pub(crate) fn new(
        account: &[u8; ACCOUNT_ID_LEN],
        index: u64,
        devices: u8,
        copies: Vec<(u8, MessageId)>,
    ) -> Result<Self, StoreError> {
        let ascending = copies.windows(2).all(|pair| pair[0].0 < pair[1].0);
        let in_range = copies.iter().all(|(device, _)| is_device(*device));
        if !is_device(devices)
            || copies.is_empty()
            || copies.len() > usize::from(devices)
            || !ascending
            || !in_range
            || repeats_a_copy(&copies)
        {
            return Err(malformed());
        }
        Ok(Self {
            account: *account,
            index,
            devices,
            copies,
        })
    }

    /// The account of the conversation of the row.
    pub(crate) const fn account(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account
    }

    /// The index of the row in its conversation.
    pub(crate) const fn index(&self) -> u64 {
        self.index
    }

    /// The number of devices the send reaches.
    pub(crate) const fn devices(&self) -> u8 {
        self.devices
    }

    /// The copies listed, by ascending device.
    pub(crate) fn copies(&self) -> &[(u8, MessageId)] {
        &self.copies
    }

    /// The pointer with the copy `copy` of `device` added.
    ///
    /// # Errors
    /// [`HistoryError::HistoryDamaged`] when `device` is not 1 to 127, is listed already, `copy`
    /// is listed already, or every device of the send is listed.
    pub(crate) fn with_copy(&self, device: u8, copy: MessageId) -> Result<Self, StoreError> {
        // The copies are ascending by device, so the search gives either the place a device
        // listed already holds or the place a new one takes.
        let Err(place) = self.copies.binary_search_by_key(&device, |(held, _)| *held) else {
            return Err(damaged());
        };
        let mut copies = self.copies.clone();
        copies.insert(place, (device, copy));
        if !is_device(device) || copies.len() > usize::from(self.devices) || repeats_a_copy(&copies)
        {
            return Err(damaged());
        }
        Ok(Self {
            account: self.account,
            index: self.index,
            devices: self.devices,
            copies,
        })
    }

    /// The value of the pointer.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut value = RecordWriter::new(FORMAT);
        value.put(&self.account);
        value.put_u64(self.index);
        value.put_u8(self.devices);
        // At most 127 copies: the count fits a byte, as the constructors check.
        value.put_u8(u8::try_from(self.copies.len()).unwrap_or(u8::MAX));
        for (device, copy) in &self.copies {
            value.put_u8(*device);
            value.put(copy.as_bytes());
        }
        value.finish()
    }

    /// The pointer a stored value holds.
    ///
    /// # Errors
    /// [`HistoryError::HistoryMalformed`] for any value the writer would not write: another
    /// format or length, `D` or a device outside 1 to 127, `n` above `D` or not the count of
    /// pairs, devices not strictly ascending.
    pub(crate) fn decode(value: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(value, FORMAT).map_err(layout)?;
        let account: [u8; ACCOUNT_ID_LEN] = reader.array().map_err(layout)?;
        let index = reader.u64().map_err(layout)?;
        let devices = reader.u8().map_err(layout)?;
        let count = usize::from(reader.u8().map_err(layout)?);
        if value.len() != FIXED_LEN + count * ENTRY_LEN {
            return Err(malformed());
        }
        let mut copies = Vec::with_capacity(count);
        for _ in 0..count {
            let device = reader.u8().map_err(layout)?;
            let copy = MessageId::from_bytes(reader.array().map_err(layout)?);
            copies.push((device, copy));
        }
        reader.finish().map_err(layout)?;
        Self::new(&account, index, devices, copies)
    }
}

/// The pointer of the row `id`, or `None` when no pointer has that name.
///
/// # Errors
/// [`HistoryError::HistoryMalformed`] for a pointer the writer would not write;
/// [`StoreError::BackendFault`] and the authentication errors of a row read.
pub(super) fn read(reader: &impl RawRecords, id: &RowId) -> Result<Option<Pointer>, StoreError> {
    reader
        .get(&names::pointer_name(id))?
        .map(|stored| Pointer::decode(&stored))
        .transpose()
}

/// Writes the pointer of the new row `id`; an id that has a pointer already is
/// [`HistoryError::HistoryDamaged`], and nothing is overwritten.
///
/// # Errors
/// [`HistoryError::HistoryDamaged`]; [`StoreError::BackendFault`].
pub(super) fn write_new(
    writer: &impl RawRecords,
    id: &RowId,
    pointer: &Pointer,
) -> Result<(), StoreError> {
    if RawRecords::put_if_absent(writer, &names::pointer_name(id), &pointer.encode())? {
        Ok(())
    } else {
        Err(damaged())
    }
}

/// Lists the copy `copy` of `device` in the pointer of the row `id`, in the caller's
/// transaction: the commit of a later copy of a send.
///
/// # Errors
/// [`HistoryError::HistoryDamaged`] when the row has no pointer, the pointer names another
/// place than `account` and `index`, the row at that place does not hold `id`, the device or the
/// copy is listed already or every device is;
/// [`HistoryError::HistoryMalformed`] for a stored pointer the writer would not write.
pub(super) fn add_copy(
    writer: &impl RawRecords,
    id: &RowId,
    place: (&[u8; ACCOUNT_ID_LEN], u64),
    device: u8,
    copy: MessageId,
) -> Result<(), StoreError> {
    let name = names::pointer_name(id);
    let Some(stored) = writer.get(&name)? else {
        return Err(damaged());
    };
    let held = Pointer::decode(&stored)?;
    if held.account() != place.0 || held.index() != place.1 {
        return Err(damaged());
    }
    // The second barrier: the pointer is believed only while the row at its place holds `id`.
    let row = writer.get(&names::message_name_of(place.0, place.1))?;
    if row.as_ref().and_then(|value| record::sent_id(value)) != Some(*id) {
        return Err(damaged());
    }
    let next = held.with_copy(device, copy)?;
    if writer.replace_if(&name, &stored, &next.encode())? {
        Ok(())
    } else {
        Err(damaged())
    }
}

/// Removes the pointer of the row `id`; a missing one is no error.
///
/// # Errors
/// [`StoreError::BackendFault`].
pub(super) fn remove(writer: &impl RawRecords, id: &RowId) -> Result<(), StoreError> {
    writer.delete(&names::pointer_name(id)).map(drop)
}

#[cfg(test)]
mod tests;
