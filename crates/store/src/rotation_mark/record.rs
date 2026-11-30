// SPDX-License-Identifier: AGPL-3.0-only
//! The strict codec of the record `own.rotation_mark.v1` (ADR 0021 section 2.6, "When the rotation
//! runs"; ADR 0027 section 2.8): the layout and the canonical encoding of the schedules of
//! `pigeon_core::rotation::rounds`.
//!
//! Big endian: format 1, the mailbox count (1..=`MAX_NETWORKS`), and per mailbox, with network ids
//! strictly ascending, the rotated-for keys and the rounds (`written_at`, `deadline`, `sealed`,
//! `linked` with `rotated_version`, the keys). The decoder refuses everything the encoder would
//! not have written, so one schedule has one encoding: the exact length, every count checked
//! against its cap before the bytes it counts are read, canonical keys strictly ascending, and
//! every schedule built through `MailboxSchedule::from_parts`, the one home of its invariants. A
//! record is at most about 3.5 MiB, checked before it is read; every value is public data.
//! The full list of refusals: ADR 0027 section 10.1, `record.rs`.

use std::{collections::BTreeMap, num::NonZeroU16};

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
        let mut out = vec![FORMAT];
        // At most `MAX_NETWORKS` (checked by the rules before every write), which fits.
        out.push(u8::try_from(self.mailboxes.len()).unwrap_or(u8::MAX));
        for (network, schedule) in &self.mailboxes {
            // At most `MAX_NETWORK_ID_BYTES`, a bound of `NetworkId`.
            out.push(u8::try_from(network.as_bytes().len()).unwrap_or(u8::MAX));
            out.extend_from_slice(network.as_bytes());
            encode_schedule(schedule, &mut out);
        }
        out
    }

    /// The mark `record` holds.
    ///
    /// # Errors
    ///
    /// [`OwnDeviceError::RotationMarkMalformed`] for anything the encoder would
    /// not have written.
    pub(super) fn decode(record: &[u8]) -> Result<Self, StoreError> {
        Self::read(&mut Reader(record))
            .ok_or(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        if reader.byte()? != FORMAT {
            return None;
        }
        let count = usize::from(reader.byte()?);
        if count == 0 || count > MAX_NETWORKS {
            return None;
        }
        let mut mailboxes = BTreeMap::new();
        for _ in 0..count {
            // The length is one byte, so `take` reads at most 255 bytes, and
            // `NetworkId::new` refuses an empty id or one over its own cap.
            let length = usize::from(reader.byte()?);
            let network = NetworkId::new(reader.take(length)?.to_vec()).ok()?;
            if mailboxes
                .last_key_value()
                .is_some_and(|(last, _)| *last >= network)
            {
                return None;
            }
            mailboxes.insert(network, read_schedule(reader)?);
        }
        reader.is_empty().then_some(Self { mailboxes })
    }
}

fn encode_schedule(schedule: &MailboxSchedule, out: &mut Vec<u8>) {
    // Both counts are at most `MAX_DEVICE_ENTRIES`, which fits.
    out.extend_from_slice(
        &u16::try_from(schedule.rotated_for().count())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    write_keys(out, schedule.rotated_for());
    out.extend_from_slice(
        &u16::try_from(schedule.rounds().len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    for round in schedule.rounds() {
        out.extend_from_slice(&round.written_at().to_be_bytes());
        out.extend_from_slice(&round.deadline().to_be_bytes());
        out.push(u8::from(round.is_sealed()));
        match round.rotated_version() {
            None => out.push(0),
            Some(version) => {
                out.push(1);
                out.extend_from_slice(&version.to_be_bytes());
            }
        }
        out.extend_from_slice(
            &u16::try_from(round.keys().count())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        write_keys(out, round.keys());
    }
}

fn write_keys<'key>(out: &mut Vec<u8>, keys: impl Iterator<Item = &'key DeviceAuthPublicKey>) {
    for key in keys {
        out.extend_from_slice(&key.serialize());
    }
}

/// One schedule: the counts are read against the room that `MAX_DEVICE_ENTRIES`
/// leaves, before the bytes they count, and the invariants are those of
/// `MailboxSchedule::from_parts`.
fn read_schedule(reader: &mut Reader<'_>) -> Option<MailboxSchedule> {
    let rotated_count = usize::from(reader.u16()?);
    let mut room = MAX_DEVICE_ENTRIES.checked_sub(rotated_count)?;
    let rotated_for = read_keys(reader, rotated_count)?;
    // Every round takes at least one key from `room`, so the round after the
    // room is used up is refused: that is the bound of the round count, and no
    // byte is read beyond it.
    let round_count = usize::from(reader.u16()?);
    let mut rounds = Vec::new();
    for _ in 0..round_count {
        rounds.push(read_round(reader, &mut room)?);
    }
    MailboxSchedule::from_parts(rotated_for, rounds).ok()
}

/// One round; `room` is how many keys the mailbox can still take, and it goes
/// down by the keys of this round.
fn read_round(reader: &mut Reader<'_>, room: &mut usize) -> Option<RoundParts> {
    let written_at = reader.u64()?;
    let deadline = reader.u64()?;
    let sealed = read_flag(reader)?;
    let rotated_version = if read_flag(reader)? {
        Some(reader.u64()?)
    } else {
        None
    };
    let count = usize::from(NonZeroU16::new(reader.u16()?)?.get());
    *room = room.checked_sub(count)?;
    Some(RoundParts {
        written_at,
        deadline,
        sealed,
        rotated_version,
        keys: read_keys(reader, count)?,
    })
}

/// A byte that is exactly 0 or 1.
fn read_flag(reader: &mut Reader<'_>) -> Option<bool> {
    match reader.byte()? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// `count` keys: canonical and strictly ascending. `count` is within its cap, so
/// the read is bounded.
fn read_keys(reader: &mut Reader<'_>, count: usize) -> Option<KeySet> {
    let mut keys = KeySet::new();
    for _ in 0..count {
        let bytes = reader.array::<KEY_LEN>()?;
        if keys
            .last_key_value()
            .is_some_and(|(last, _)| *last >= bytes)
        {
            return None;
        }
        keys.insert(bytes, DeviceAuthPublicKey::from_serialized(&bytes).ok()?);
    }
    Some(keys)
}

/// A cursor over the bytes of a record: every read says whether the bytes were
/// there.
struct Reader<'bytes>(&'bytes [u8]);

impl<'bytes> Reader<'bytes> {
    fn take(&mut self, length: usize) -> Option<&'bytes [u8]> {
        let (head, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
