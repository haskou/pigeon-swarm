// SPDX-License-Identifier: AGPL-3.0-only
//! The strict codec of the record `own.rotation_mark.v1` (ADR 0021 section
//! 2.6, "When the rotation runs"; ADR 0027 section 2.8): the layout and the
//! canonical encoding of the schedules of `pigeon_core::rotation::rounds`.
//!
//! Big endian: format 1, the mailbox count (1..=`MAX_NETWORKS`), and per
//! mailbox, with network ids strictly ascending, the rotated-for keys and the
//! rounds (`written_at`, `deadline`, `sealed`, `linked` with
//! `rotated_version`, the keys). The decoder refuses everything the encoder
//! would not have written, so one schedule has one encoding: the exact length,
//! every count checked against its cap before the bytes it counts are read,
//! canonical keys strictly ascending, and every schedule built through
//! `MailboxSchedule::from_parts`, the one home of its invariants. A record is
//! at most about 3.5 MiB, checked before it is read; every value is public
//! data. The full list of refusals: ADR 0021 section 2.6.3, `record.rs`.

use std::{collections::BTreeMap, num::NonZeroU16};

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_core::rotation::rounds::{KEY_LEN, KeySet, MailboxSchedule, RoundParts};
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORKS, NetworkId};

use crate::error::{OwnDeviceError, StoreError};

/// The only format byte this module writes and reads.
const FORMAT: u8 = 1;

/// The schedule of the rotation of the mailbox write keys, per own mailbox
/// (one per network). Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RotationMark {
    mailboxes: BTreeMap<NetworkId, MailboxSchedule>,
}

impl RotationMark {
    /// The schedule of the mailbox in `network`, if it has one.
    #[must_use]
    pub fn mailbox(&self, network: &NetworkId) -> Option<&MailboxSchedule> {
        self.mailboxes.get(network)
    }

    /// The networks that have a schedule, in ascending byte order.
    pub fn networks(&self) -> impl Iterator<Item = &NetworkId> {
        self.mailboxes.keys()
    }

    /// The schedule of every network, as the rules read it.
    pub(super) fn into_schedules(self) -> BTreeMap<NetworkId, MailboxSchedule> {
        self.mailboxes
    }

    /// Gives `network` the schedule `schedule`, replacing the one it held.
    pub(super) fn put(&mut self, network: NetworkId, schedule: MailboxSchedule) {
        self.mailboxes.insert(network, schedule);
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        // At most `MAX_NETWORKS` (checked by the rules before every write),
        // which fits.
        out.put_u8(u8::try_from(self.mailboxes.len()).unwrap_or(u8::MAX));
        for (network, schedule) in &self.mailboxes {
            // At most `MAX_NETWORK_ID_BYTES`, a bound of `NetworkId`.
            out.put_u8(u8::try_from(network.as_bytes().len()).unwrap_or(u8::MAX));
            out.put(network.as_bytes());
            encode_schedule(schedule, &mut out);
        }
        out.finish()
    }

    /// The mark `record` holds.
    ///
    /// # Errors
    ///
    /// [`OwnDeviceError::RotationMarkMalformed`] for anything the encoder would
    /// not have written.
    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let count = usize::from(reader.u8().map_err(layout)?);
        if count == 0 || count > MAX_NETWORKS {
            return Err(malformed());
        }
        let mut mailboxes = BTreeMap::new();
        for _ in 0..count {
            // The length is one byte, so at most 255 bytes are read, and
            // `NetworkId::new` refuses an empty id or one over its own cap.
            let network = reader.prefixed_u8().map_err(layout)?;
            let network = NetworkId::new(network.to_vec()).map_err(|_| malformed())?;
            if mailboxes
                .last_key_value()
                .is_some_and(|(last, _)| *last >= network)
            {
                return Err(malformed());
            }
            mailboxes.insert(network, read_schedule(&mut reader)?);
        }
        reader.finish().map_err(layout)?;
        Ok(Self { mailboxes })
    }
}

fn encode_schedule(schedule: &MailboxSchedule, out: &mut RecordWriter) {
    // Both counts are at most `MAX_DEVICE_ENTRIES`, which fits.
    out.put_u16(u16::try_from(schedule.rotated_for().count()).unwrap_or(u16::MAX));
    write_keys(out, schedule.rotated_for());
    out.put_u16(u16::try_from(schedule.rounds().len()).unwrap_or(u16::MAX));
    for round in schedule.rounds() {
        out.put_u64(round.written_at());
        out.put_u64(round.deadline());
        out.put_u8(u8::from(round.is_sealed()));
        match round.rotated_version() {
            None => out.put_u8(0),
            Some(version) => {
                out.put_u8(1);
                out.put_u64(version);
            }
        }
        out.put_u16(u16::try_from(round.keys().count()).unwrap_or(u16::MAX));
        write_keys(out, round.keys());
    }
}

fn write_keys<'key>(out: &mut RecordWriter, keys: impl Iterator<Item = &'key DeviceAuthPublicKey>) {
    for key in keys {
        out.put(&key.serialize());
    }
}

/// One schedule: the counts are read against the room that
/// `MAX_DEVICE_ENTRIES` leaves, before the bytes they count, and the
/// invariants are those of `MailboxSchedule::from_parts`.
fn read_schedule(reader: &mut RecordReader<'_>) -> Result<MailboxSchedule, StoreError> {
    let rotated_count = usize::from(reader.u16().map_err(layout)?);
    let mut room = MAX_DEVICE_ENTRIES
        .checked_sub(rotated_count)
        .ok_or_else(malformed)?;
    let rotated_for = read_keys(reader, rotated_count)?;
    // Every round takes at least one key from `room`, so the round after the
    // room is used up is refused: that is the bound of the round count, and
    // no byte is read beyond it.
    let round_count = usize::from(reader.u16().map_err(layout)?);
    let mut rounds = Vec::new();
    for _ in 0..round_count {
        rounds.push(read_round(reader, &mut room)?);
    }
    MailboxSchedule::from_parts(rotated_for, rounds).map_err(|_| malformed())
}

/// One round; `room` is how many keys the mailbox can still take, and it goes
/// down by the keys of this round.
fn read_round(reader: &mut RecordReader<'_>, room: &mut usize) -> Result<RoundParts, StoreError> {
    let written_at = reader.u64().map_err(layout)?;
    let deadline = reader.u64().map_err(layout)?;
    let sealed = read_flag(reader)?;
    let rotated_version = if read_flag(reader)? {
        Some(reader.u64().map_err(layout)?)
    } else {
        None
    };
    let count = NonZeroU16::new(reader.u16().map_err(layout)?).ok_or_else(malformed)?;
    let count = usize::from(count.get());
    *room = room.checked_sub(count).ok_or_else(malformed)?;
    Ok(RoundParts {
        written_at,
        deadline,
        sealed,
        rotated_version,
        keys: read_keys(reader, count)?,
    })
}

/// A byte that is exactly 0 or 1.
fn read_flag(reader: &mut RecordReader<'_>) -> Result<bool, StoreError> {
    match reader.u8().map_err(layout)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(malformed()),
    }
}

/// `count` keys: canonical and strictly ascending. `count` is within its cap,
/// so the read is bounded.
fn read_keys(reader: &mut RecordReader<'_>, count: usize) -> Result<KeySet, StoreError> {
    let mut keys = KeySet::new();
    for _ in 0..count {
        let bytes = reader.array::<KEY_LEN>().map_err(layout)?;
        if keys
            .last_key_value()
            .is_some_and(|(last, _)| *last >= bytes)
        {
            return Err(malformed());
        }
        let key = DeviceAuthPublicKey::from_serialized(&bytes).map_err(|_| malformed())?;
        keys.insert(bytes, key);
    }
    Ok(keys)
}

const fn malformed() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed)
}

/// Every layout refusal of the record is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}
