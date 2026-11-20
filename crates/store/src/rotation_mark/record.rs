// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of the rotation schedule: its types and the strict codec of
//! the record `own.rotation_mark.v1` (ADR 0021 section 2.6, "When the rotation
//! runs"; ADR 0027 section 2.8).
//!
//! All integers are big endian:
//!
//! ```text
//! format (1) = 1 | mailbox_count (1)   1..=MAX_NETWORKS
//! per mailbox, network ids strictly ascending in byte order:
//!   net_len (1) 1..=MAX_NETWORK_ID_BYTES | net id
//!   | rotated_count (2) | rotated_count * key (33)
//!   | round_count (2)
//!   | per round: written_at (8) | deadline (8) | sealed (1)
//!       | linked (1) 0 or 1 | when linked: rotated_version (8)
//!       | key_count (2) >= 1 | key_count * key (33)
//! ```
//!
//! **The round link** (`rotated_version`, spec section 4.5.7 and row W5 of
//! section 3.2.1): once the rotation of a sealed round made its new write key,
//! the round names the registration version that key reached, so a restart
//! resumes the round at that version and never makes a second key for it. It is
//! written once. `linked` is 0 or 1; a round is linked only when it is sealed;
//! the version is at least 2 (the first registration is version 1, a rotation
//! reaches a later one).
//!
//! The decoder refuses everything the encoder would not have written, so one
//! schedule has one encoding: the exact length; every count checked against
//! its cap before the bytes it counts are read; each key canonical
//! ([`DeviceAuthPublicKey::from_serialized`]) and strictly ascending inside
//! its set; the rotated-for set and all rounds of a mailbox pairwise disjoint;
//! at most `MAX_DEVICE_ENTRIES` keys in a mailbox (a `DeviceList` names no
//! more, ADR 0014 section 2.4); `written_at < deadline`; `sealed` 0 or 1, and
//! only the last round of a mailbox unsealed; `linked` 0 or 1, a version only
//! after 1, a link only on a sealed round and never below 2; rounds in the
//! order they were written (`written_at` never goes down); no mailbox without a round and
//! without a rotated-for key. The only caps are `MAX_DEVICE_ENTRIES` and
//! `MAX_NETWORKS`, so a record is at most about 3.5 MiB, and that is checked
//! before it is read. Every value is public data.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORKS, NetworkId};

use super::rounds::MIN_LINKED_VERSION;
use crate::error::{OwnDeviceError, StoreError};

/// The only format byte this module writes and reads.
const FORMAT: u8 = 1;
/// Width of a serialized device authentication public key (type byte `0x05`
/// and the 32-byte coordinate; `DeviceAuthPublicKey::serialize`).
pub(super) const KEY_LEN: usize = 33;

/// A set of device keys, ordered by their serialized bytes.
pub(super) type KeySet = BTreeMap<[u8; KEY_LEN], DeviceAuthPublicKey>;

/// The schedule of the rotation of the mailbox write keys, per own mailbox
/// (one per network): which keys a rotation was done for, and the rounds that
/// wait for their deadline. Public data.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RotationMark {
    pub(super) mailboxes: BTreeMap<NetworkId, MailboxSchedule>,
}

/// The schedule of one own mailbox.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MailboxSchedule {
    /// The keys a rotation has been done for.
    pub(super) rotated_for: KeySet,
    /// The rounds not completed yet, in the order they were written.
    pub(super) rounds: Vec<Round>,
}

/// One round: the keys a rotation is pending for, with the deadline drawn when
/// the round was written.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Round {
    /// The wall-clock time the round was written at, in whole seconds.
    pub(super) written_at: u64,
    /// The time the rotation of this round is due, in whole seconds.
    pub(super) deadline: u64,
    /// Whether the rotation of this round has started: a sealed round never
    /// takes another key.
    pub(super) sealed: bool,
    /// The registration version the rotation of this round reached, once it
    /// made its new write key (see the format above).
    pub(super) rotated_version: Option<u64>,
    pub(super) keys: KeySet,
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

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        // At most `MAX_NETWORKS` (checked before every write), which fits.
        out.push(u8::try_from(self.mailboxes.len()).unwrap_or(u8::MAX));
        for (network, schedule) in &self.mailboxes {
            // At most `MAX_NETWORK_ID_BYTES`, a bound of `NetworkId`.
            out.push(u8::try_from(network.as_bytes().len()).unwrap_or(u8::MAX));
            out.extend_from_slice(network.as_bytes());
            schedule.encode_into(&mut out);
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
            mailboxes.insert(network, MailboxSchedule::read(reader)?);
        }
        reader.is_empty().then_some(Self { mailboxes })
    }
}

impl MailboxSchedule {
    /// The keys a rotation has been done for, in ascending byte order.
    pub fn rotated_for(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.rotated_for.values()
    }

    /// Whether a rotation has been done for `key`.
    #[must_use]
    pub fn is_rotated_for(&self, key: &DeviceAuthPublicKey) -> bool {
        self.rotated_for.contains_key(&key.serialize())
    }

    /// The rounds that are not completed, in the order they were written.
    #[must_use]
    pub fn rounds(&self) -> &[Round] {
        &self.rounds
    }

    /// How many keys the mailbox holds, in its rounds and as rotated for.
    pub(super) fn key_count(&self) -> usize {
        self.rotated_for.len()
            + self
                .rounds
                .iter()
                .map(|round| round.keys.len())
                .sum::<usize>()
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        // Both counts are at most `MAX_DEVICE_ENTRIES`, which fits.
        out.extend_from_slice(
            &u16::try_from(self.rotated_for.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        write_keys(out, &self.rotated_for);
        out.extend_from_slice(
            &u16::try_from(self.rounds.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for round in &self.rounds {
            out.extend_from_slice(&round.written_at.to_be_bytes());
            out.extend_from_slice(&round.deadline.to_be_bytes());
            out.push(u8::from(round.sealed));
            match round.rotated_version {
                None => out.push(0),
                Some(version) => {
                    out.push(1);
                    out.extend_from_slice(&version.to_be_bytes());
                }
            }
            out.extend_from_slice(
                &u16::try_from(round.keys.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            write_keys(out, &round.keys);
        }
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let mut seen = BTreeSet::new();
        let rotated_count = usize::from(reader.u16()?);
        if rotated_count > MAX_DEVICE_ENTRIES {
            return None;
        }
        let rotated_for = read_keys(reader, rotated_count, &mut seen)?;
        let round_count = usize::from(reader.u16()?);
        if round_count == 0 && rotated_count == 0 {
            return None;
        }
        // Every round holds a key and takes it from `room`, so `Round::read`
        // refuses the round after the room is used up: that is the bound of
        // `round_count`, and no byte is read beyond it.
        let mut room = MAX_DEVICE_ENTRIES - rotated_count;
        let mut rounds: Vec<Round> = Vec::new();
        for _ in 0..round_count {
            let round = Round::read(reader, &mut room, &mut seen)?;
            let in_order = rounds
                .last()
                .is_none_or(|last| last.sealed && last.written_at <= round.written_at);
            if !in_order {
                return None;
            }
            rounds.push(round);
        }
        Some(Self {
            rotated_for,
            rounds,
        })
    }
}

impl Round {
    /// The wall-clock time the round was written at, in whole seconds.
    #[must_use]
    pub const fn written_at(&self) -> u64 {
        self.written_at
    }

    /// The time the rotation of the round is due, in whole seconds.
    #[must_use]
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Whether the rotation of the round has started.
    #[must_use]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// The registration version the rotation of the round reached, `None` while
    /// it has not made its key. Written once, only on a sealed round, at least 2
    /// (see the format above).
    #[must_use]
    pub const fn rotated_version(&self) -> Option<u64> {
        self.rotated_version
    }

    /// The keys the round covers, in ascending byte order.
    pub fn keys(&self) -> impl Iterator<Item = &DeviceAuthPublicKey> {
        self.keys.values()
    }

    /// One round; `room` is how many keys the mailbox can still take, and it
    /// goes down by the keys of this round.
    fn read(
        reader: &mut Reader<'_>,
        room: &mut usize,
        seen: &mut BTreeSet<[u8; KEY_LEN]>,
    ) -> Option<Self> {
        let written_at = reader.u64()?;
        let deadline = reader.u64()?;
        let sealed = match reader.byte()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let rotated_version = match reader.byte()? {
            0 => None,
            1 => Some(reader.u64()?),
            _ => return None,
        };
        let lawful_link =
            rotated_version.is_none_or(|version| sealed && version >= MIN_LINKED_VERSION);
        if !lawful_link {
            return None;
        }
        let count = usize::from(reader.u16()?);
        if written_at >= deadline || count == 0 || count > *room {
            return None;
        }
        *room -= count;
        let keys = read_keys(reader, count, seen)?;
        Some(Self {
            written_at,
            deadline,
            sealed,
            rotated_version,
            keys,
        })
    }
}

fn write_keys(out: &mut Vec<u8>, keys: &KeySet) {
    for bytes in keys.keys() {
        out.extend_from_slice(bytes);
    }
}

/// `count` keys: canonical, strictly ascending, and none of them in `seen`
/// already (which makes the sets of a mailbox pairwise disjoint). `count` is
/// within its cap, so the read is bounded.
fn read_keys(
    reader: &mut Reader<'_>,
    count: usize,
    seen: &mut BTreeSet<[u8; KEY_LEN]>,
) -> Option<KeySet> {
    let mut keys = KeySet::new();
    for _ in 0..count {
        let bytes = reader.array::<KEY_LEN>()?;
        if keys
            .last_key_value()
            .is_some_and(|(last, _)| *last >= bytes)
            || !seen.insert(bytes)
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
