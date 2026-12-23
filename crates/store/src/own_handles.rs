// SPDX-License-Identifier: AGPL-3.0-only
//! The username this device last published in one network (spec 3.6.4 and 3.6.5): the name, the
//! choice of the person and the keys a node may still hold it under, the `published_at` of the
//! entry that introduced the name (the rename limit reads it), the highest `version` this device
//! signed there with the `published_at` of the last record a node held (a later record is never
//! signed with a lower one), the oldest `published_at` among the entries a node holds now (a
//! renewal reads it), and the step that is not yet confirmed under every key: one signed record for
//! each key that is left, kept as signed so a resend never signs the version again for that key.
//!
//! One record per network, `own.handle.v1.<network id in lower-case hex>`, format 2. [`load`]
//! refuses anything the encoder would not write: a name that is not canonical, an unknown row or
//! format (also format 1), a step that does not belong to its row (an entry under a key the person
//! does not want, a withdrawal under one the person wants, a key that no node may hold), records
//! that are not one step ([`PendingStep::new`]) and trailing bytes. The record holds no secret (a
//! username is public) and is never logged. [`replace`] is a compare-and-swap on `expected`: the
//! version never goes down, and at an equal version only the pending step may change, to nothing or
//! to fewer records, each with the same bytes (the `published_at` of the last record a node held
//! may rise with that progress, never fall); only when it does, the name, its row, its time and the
//! oldest entry time (`entries_from`) may change too (the node's answers moved them). The store
//! verifies no signature; the signing device derived the version from what it signed.

use std::cmp::Ordering;

use pigeon_core::handle_publication::{HeldName, IndexKeys, PublicationState};
use pigeon_core::record::{RecordReader, RecordWriter};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::hex;
use pigeon_proto::handle_entry::{HandleIndexKind, HandleKind, SignedHandleEntry};
use pigeon_proto::identity_records::NetworkId;

use crate::database::Database;
use crate::error::{OwnRecordError, StoreError};
use crate::own_records::{layout, malformed};
use crate::record_hex::unhex;

/// The prefix of the record name; the network id in lower-case hex follows.
const NAME_PREFIX: &str = "own.handle.v1.";
/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 2;

const FULL: IndexKeys = PublicationState::FullHandleOnly.keys();
const BOTH: IndexKeys = PublicationState::FindableByName.keys();
const NAME: IndexKeys = BOTH.without(FULL);

/// The choice of the person and the keys a node may hold: the row byte of the record is the
/// index here. These are the eight pairs a [`HeldName`] can be.
const ROWS: [(PublicationState, IndexKeys); 8] = [
    (PublicationState::NotPublished, IndexKeys::NONE),
    (PublicationState::FullHandleOnly, FULL),
    (PublicationState::FindableByName, BOTH),
    (PublicationState::FindableByName, NAME),
    (PublicationState::NotPublished, FULL),
    (PublicationState::NotPublished, NAME),
    (PublicationState::NotPublished, BOTH),
    (PublicationState::FullHandleOnly, BOTH),
];

/// The step that was being published: one signed record for each key it still has to reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingStep {
    kind: HandleKind,
    published_at: u64,
    /// The record for the full-handle key, `None` once it is sent.
    full_handle_record: Option<Vec<u8>>,
    /// The record for the name key, `None` once it is sent.
    name_record: Option<Vec<u8>>,
    published_before: Option<u64>,
    renewal: bool,
}

impl PendingStep {
    /// The step of `records`, one signed record for each key it still has to reach, full-handle
    /// first: the kind, the keys and the time are read from them. `published_before` is the time
    /// of the current name before the step, which a refused entry puts back. Public data.
    ///
    /// # Errors
    ///
    /// [`OwnRecordError::OwnRecordsMalformed`] for no record or more than two, for a record that is
    /// not one canonical `SignedHandleEntry`, and for two that are not one step: they are the
    /// full-handle and the name record, in that order, and differ in no other signed field.
    pub fn new(records: Vec<Vec<u8>>, published_before: Option<u64>) -> Result<Self, StoreError> {
        let mut decoded = Vec::with_capacity(records.len());
        for record in records {
            let signed = SignedHandleEntry::decode(&record).map_err(|_| malformed())?;
            decoded.push((signed.fields, record));
        }
        let mut decoded = decoded.into_iter();
        let (fields, full_handle_record, name_record) =
            match (decoded.next(), decoded.next(), decoded.next()) {
                (Some((fields, record)), None, _) => match fields.index {
                    HandleIndexKind::FullHandle => (fields, Some(record), None),
                    HandleIndexKind::Name => (fields, None, Some(record)),
                },
                (Some((full, full_record)), Some((mut by_name, record)), None)
                    if by_name.index == HandleIndexKind::Name =>
                {
                    by_name.index = HandleIndexKind::FullHandle;
                    if by_name != full {
                        return Err(malformed());
                    }
                    (full, Some(full_record), Some(record))
                }
                _ => return Err(malformed()),
            };
        Ok(Self {
            kind: fields.kind,
            published_at: fields.published_at,
            full_handle_record,
            name_record,
            published_before,
            renewal: false,
        })
    }

    /// The same step marked as a renewal: an entry that republishes every wanted key the name
    /// already holds, so a key the node refuses at a check (`Refused`) is still held under the
    /// older entry.
    ///
    /// # Errors
    ///
    /// [`OwnRecordError::OwnRecordsMalformed`] for a withdrawal.
    pub fn renewing(self) -> Result<Self, StoreError> {
        if self.kind != HandleKind::Entry {
            return Err(malformed());
        }
        Ok(Self {
            renewal: true,
            ..self
        })
    }

    /// Whether the step is a renewal ([`PendingStep::renewing`]).
    #[must_use]
    pub const fn is_renewal(&self) -> bool {
        self.renewal
    }

    /// Whether the step is an entry or a withdrawal.
    #[must_use]
    pub const fn kind(&self) -> HandleKind {
        self.kind
    }

    /// The same step with fewer keys left, or `None` when `sent` was all of them.
    ///
    /// The records are those of a step that was accepted and at least one is left, so the result
    /// needs no second check.
    #[must_use]
    pub fn without(&self, sent: IndexKeys) -> Option<Self> {
        let mut left = self.clone();
        if sent.full_handle {
            left.full_handle_record = None;
        }
        if sent.name {
            left.name_record = None;
        }
        (!left.unsent().is_empty()).then_some(left)
    }

    /// The time of the current name before the step.
    #[must_use]
    pub const fn published_before(&self) -> Option<u64> {
        self.published_before
    }

    /// The keys the step has not reached yet: the ones it still has a record for.
    #[must_use]
    pub const fn unsent(&self) -> IndexKeys {
        IndexKeys {
            full_handle: self.full_handle_record.is_some(),
            name: self.name_record.is_some(),
        }
    }

    /// The records that are left, each with the index it is for, full-handle first.
    fn records(&self) -> impl Iterator<Item = (IndexKind, &[u8])> {
        [
            (IndexKind::FullHandle, &self.full_handle_record),
            (IndexKind::Name, &self.name_record),
        ]
        .into_iter()
        .filter_map(|(kind, record)| Some((kind, record.as_deref()?)))
    }

    /// The next record to send as signed, with the index it goes to.
    #[must_use]
    pub fn next_unsent(&self) -> Option<(IndexKind, &[u8])> {
        self.records().next()
    }

    /// The `published_at` of the signed records, as read when the step was built.
    #[must_use]
    pub const fn published_at(&self) -> u64 {
        self.published_at
    }

    /// Whether the step can be kept over `current`: an entry goes under wanted keys only, and a
    /// withdrawal under keys that a node may hold and the person does not want.
    fn belongs_to(&self, current: Option<&HeldName>) -> bool {
        let keys = current.map_or(IndexKeys::NONE, |held| match self.kind {
            HandleKind::Entry => held.wanted(),
            HandleKind::Withdrawal => held.unwanted(),
        });
        self.unsent().without(keys).is_empty()
    }

    /// Whether `self` is `earlier` or what is left of it after some keys were sent: every record
    /// that is left has the same bytes as before.
    fn follows(&self, earlier: &Self) -> bool {
        self.published_before == earlier.published_before
            && self.renewal == earlier.renewal
            && self
                .records()
                .all(|left| earlier.records().any(|before| before == left))
    }
}

/// What this device published in one network. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnHandle {
    current: Option<HeldName>,
    name_published_at: Option<u64>,
    last_version: u64,
    last_published_at: u64,
    entries_from: Option<u64>,
    pending: Option<PendingStep>,
}

impl OwnHandle {
    /// The state of a network after the step of `last_version`.
    ///
    /// `current` is the last name used, with the choice of the person and the keys a node may
    /// hold it under (`None` before the first), `name_published_at` the `published_at` of the
    /// entry that introduced it.
    #[must_use]
    pub fn new(
        current: Option<HeldName>,
        name_published_at: Option<u64>,
        last_version: u64,
        pending: Option<PendingStep>,
    ) -> Self {
        Self {
            current,
            name_published_at,
            last_version,
            last_published_at: 0,
            entries_from: None,
            pending,
        }
    }

    /// The same state with `last_published_at` as the `published_at` of the last record a node
    /// held (0 before the first).
    #[must_use]
    pub fn with_last_published_at(mut self, last_published_at: u64) -> Self {
        self.last_published_at = last_published_at;
        self
    }

    /// The same state with `entries_from` as the oldest `published_at` among the entries a node
    /// holds now (`None` when none is held).
    #[must_use]
    pub fn with_entries_from(mut self, entries_from: Option<u64>) -> Self {
        self.entries_from = entries_from;
        self
    }

    /// The last name used, with the choice of the person and the keys a node may hold it under.
    #[must_use]
    pub const fn current(&self) -> Option<&HeldName> {
        self.current.as_ref()
    }

    /// The `published_at` of the entry that introduced the current name.
    #[must_use]
    pub const fn name_published_at(&self) -> Option<u64> {
        self.name_published_at
    }

    /// The highest version this device signed in the network.
    #[must_use]
    pub const fn last_version(&self) -> u64 {
        self.last_version
    }

    /// The `published_at` of the last record a node held in the network, 0 before the first: the
    /// next record carries the later of the clock and this value, so a clock that went back
    /// within the skew does not sign a record that expires before the one it replaces. The sdk
    /// follows a value only while it is not later than its clock plus the skew; a later one
    /// counts as 0 and is written as 0 at the next version, so a higher version may carry a
    /// lower time. The node's check of a lower `published_at` keeps the safety property
    /// (spec 3.6.4). A record that every node refused does not count.
    #[must_use]
    pub const fn last_published_at(&self) -> u64 {
        self.last_published_at
    }

    /// The oldest `published_at` among the entries a node may hold that the person wants, or
    /// `None` when there is none. Never later than the true oldest: it is the time a renewal reads,
    /// and a later value would renew too late. After a withdrawal it may stay at the older value
    /// (a renewal then comes early, never late). A kept renewal counts from its own time before
    /// a node holds it: it is sent before anything else, so no renewal is read on that value.
    #[must_use]
    pub const fn entries_from(&self) -> Option<u64> {
        self.entries_from
    }

    /// The step still to be sent, if any.
    #[must_use]
    pub const fn pending(&self) -> Option<&PendingStep> {
        self.pending.as_ref()
    }

    /// Whether replacing `self` by `newer` goes forward: a higher version, or the same version
    /// with a pending step that only progressed. At the same version the time of the last record
    /// a node held may rise, together with that progress, and never falls.
    fn is_followed_by(&self, newer: &Self) -> bool {
        match newer.last_version.cmp(&self.last_version) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
        let progressed = match (&self.pending, &newer.pending) {
            (_, None) => true,
            (Some(held), Some(next)) => next.follows(held),
            (None, Some(_)) => false,
        };
        let moved = match (&self.pending, &newer.pending) {
            (Some(held), Some(next)) => next.unsent() != held.unsent(),
            (Some(_), None) => true,
            (None, _) => false,
        };
        let floor_follows = match newer.last_published_at.cmp(&self.last_published_at) {
            Ordering::Equal => true,
            Ordering::Greater => moved,
            Ordering::Less => false,
        };
        progressed
            && floor_follows
            && (moved
                || (self.current == newer.current
                    && self.name_published_at == newer.name_published_at
                    && self.entries_from == newer.entries_from))
    }

    /// The record of format 2; integers are big endian and a flag byte is 0 or 1.
    ///
    /// | Field | Bytes |
    /// | --- | --- |
    /// | format | 1: `0x02` |
    /// | current name | flag; if 1: row (0 to 7, the choice and the held keys: 0 not published, none; 1 full handle only, full; 2 findable by name, both; 3 findable by name, name; 4 not published, full; 5 not published, name; 6 not published, both; 7 full handle only, both), name length `u8` (1 to 24), canonical name |
    /// | `name_published_at` | flag; if 1: `u64` |
    /// | `last_version` | `u64` |
    /// | `last_published_at` | `u64` |
    /// | `entries_from` | flag; if 1: `u64` |
    /// | pending step | flag; if 1: renewal (0 or 1; 1 only for an entry), `published_before` as flag and `u64`, count (1 or 2), then per record: length `u16`, signed record; full-handle first |
    ///
    /// A pending step holds one canonical `SignedHandleEntry` (at most
    /// `MAX_HANDLE_ENTRY_ENCODED` bytes) for each key left; its kind, its keys and its
    /// `published_at` are those inside the records and are not stored apart. The keys of an entry
    /// are held and in the choice; the keys of a withdrawal are held and not in the choice.
    fn encode(&self) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        match &self.current {
            None => out.put_u8(0),
            Some(held) => {
                out.put_u8(1);
                out.put_u8(row_code(held));
                // A canonical name is at most 24 bytes.
                out.put_u8(u8::try_from(held.name().as_bytes().len()).unwrap_or(u8::MAX));
                out.put(held.name().as_bytes());
            }
        }
        match self.name_published_at {
            None => out.put_u8(0),
            Some(at) => {
                out.put_u8(1);
                out.put_u64(at);
            }
        }
        out.put_u64(self.last_version);
        out.put_u64(self.last_published_at);
        match self.entries_from {
            None => out.put_u8(0),
            Some(at) => {
                out.put_u8(1);
                out.put_u64(at);
            }
        }
        match &self.pending {
            None => out.put_u8(0),
            Some(step) => {
                out.put_u8(1);
                out.put_u8(u8::from(step.renewal));
                match step.published_before {
                    None => out.put_u8(0),
                    Some(at) => {
                        out.put_u8(1);
                        out.put_u64(at);
                    }
                }
                out.put_u8(if step.unsent() == BOTH { 2 } else { 1 });
                for (_, record) in step.records() {
                    // At most `MAX_HANDLE_ENTRY_ENCODED`, which fits a `u16`.
                    out.put_u16(u16::try_from(record.len()).unwrap_or(u16::MAX));
                    out.put(record);
                }
            }
        }
        out.finish()
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(record, FORMAT).map_err(layout)?;
        let current = match reader.u8().map_err(layout)? {
            0 => None,
            1 => {
                let (choice, held) = row_of(reader.u8().map_err(layout)?)?;
                let name = HandleName::from_canonical(reader.prefixed_u8().map_err(layout)?)
                    .map_err(|_| malformed())?;
                Some(HeldName::new(name, choice, held).ok_or_else(malformed)?)
            }
            _ => return Err(malformed()),
        };
        let name_published_at = match reader.u8().map_err(layout)? {
            0 => None,
            1 => Some(reader.u64().map_err(layout)?),
            _ => return Err(malformed()),
        };
        let last_version = reader.u64().map_err(layout)?;
        let last_published_at = reader.u64().map_err(layout)?;
        let entries_from = match reader.u8().map_err(layout)? {
            0 => None,
            1 => Some(reader.u64().map_err(layout)?),
            _ => return Err(malformed()),
        };
        let pending = match reader.u8().map_err(layout)? {
            0 => None,
            1 => {
                let renewal = match reader.u8().map_err(layout)? {
                    0 => false,
                    1 => true,
                    _ => return Err(malformed()),
                };
                let published_before = match reader.u8().map_err(layout)? {
                    0 => None,
                    1 => Some(reader.u64().map_err(layout)?),
                    _ => return Err(malformed()),
                };
                let records = (0..reader.u8().map_err(layout)?)
                    .map(|_| reader.prefixed_u16().map(<[u8]>::to_vec).map_err(layout))
                    .collect::<Result<Vec<_>, _>>()?;
                let step = PendingStep::new(records, published_before)?;
                let step = if renewal { step.renewing()? } else { step };
                if !step.belongs_to(current.as_ref()) {
                    return Err(malformed());
                }
                Some(step)
            }
            _ => return Err(malformed()),
        };
        reader.finish().map_err(layout)?;
        Ok(Self::new(current, name_published_at, last_version, pending)
            .with_last_published_at(last_published_at)
            .with_entries_from(entries_from))
    }
}

/// The record of `network`, or `None` when this device never published there.
///
/// # Errors
///
/// [`OwnRecordError::OwnRecordsMalformed`] for a value that is not exactly what this module
/// writes (nothing is rewritten over it), [`StoreError::BackendFault`].
pub fn load(database: &Database, network: &NetworkId) -> Result<Option<OwnHandle>, StoreError> {
    database
        .get(&record_name(network))?
        .map(|record| OwnHandle::decode(&record))
        .transpose()
}

/// Writes `new` as the record of `network`, if the stored one is still `expected` (`None`: still
/// none), in one statement.
///
/// # Errors
///
/// [`OwnRecordError::OwnRecordsNotNewer`] when the version of `new` is below the stored one, or
/// equal with another name, state, time, oldest entry time or signed record (a second signature
/// of one version for one key, which receivers report as a fork);
/// [`OwnRecordError::OwnRecordsChanged`] when the stored value is no longer `expected` (read again
/// and decide again; nothing was written); [`StoreError::BackendFault`].
pub fn replace(
    database: &Database,
    network: &NetworkId,
    expected: Option<&OwnHandle>,
    new: &OwnHandle,
) -> Result<(), StoreError> {
    let name = record_name(network);
    let written = match expected {
        None => database.put_if_absent(&name, &new.encode())?,
        Some(expected) => {
            if !expected.is_followed_by(new) {
                return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer));
            }
            database.replace_if(&name, &expected.encode(), &new.encode())?
        }
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    }
}

/// The name of the record of `network`: the lower-case hex of its id. Public so that a test of a
/// caller that plants or reads a record by name uses this layout and does not copy it.
#[must_use]
pub fn record_name(network: &NetworkId) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(network.as_bytes()))
}

/// The network a record name is for, or `None` for any other name (upper case, odd length and a
/// network id of the wrong size are refused).
#[must_use]
pub fn network_of(name: &str) -> Option<NetworkId> {
    let hex_part = name.strip_prefix(NAME_PREFIX)?;
    NetworkId::new(unhex(hex_part)?).ok()
}

/// The row byte of `held`. Every [`HeldName`] is one of [`ROWS`].
fn row_code(held: &HeldName) -> u8 {
    ROWS.iter()
        .position(|row| *row == (held.choice(), held.held()))
        .and_then(|row| u8::try_from(row).ok())
        .unwrap_or(u8::MAX)
}

fn row_of(code: u8) -> Result<(PublicationState, IndexKeys), StoreError> {
    ROWS.get(usize::from(code)).copied().ok_or_else(malformed)
}
