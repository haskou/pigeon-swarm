// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time prekeys a replaced batch left behind (exits O1 and O2 of ADR
//! 0014 section 8, "Re-sign window and publication exits: values", and section
//! 2.9), kept 30 days after the new batch is published and then wiped by the
//! two rules of ADR 0014 section 2.6.1.
//!
//! - **Stamp 0 is "not yet published".** An id enters at stamp 0 when its batch
//!   is replaced and is stamped with the time of the finish; it is never due at
//!   stamp 0. A merge keeps earlier ids and stamps.
//! - **A subset of the held set.** Every change is pruned to the caller's held
//!   set, so the list never exceeds [`MAX_HELD_ONE_TIME_PREKEYS`] ids.
//! - **Due** is [`KEEP_SECONDS`] after the stamp ([`window_has_passed`]).
//! - **Layout** `publication.retired.v1`: `u8 format (1) || u16 BE count ||
//!   count x (u32 BE id || u64 BE stamp)`, ids strictly increasing in
//!   `1..=MAX_PREKEY_ID`, count in `1..=MAX_HELD_ONE_TIME_PREKEYS`. Any other
//!   shape, or a record that does not re-encode to its bytes, is a
//!   [`RetiredError`].

use pigeon_crypto::prekeys::{
    MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID, RETIRED_STATIC_PREKEY_GRACE,
};

use super::window::window_has_passed;
use crate::record::{LayoutError, RecordReader, RecordWriter, require_canonical};

/// The layout version byte.
const FORMAT: u8 = 1;

/// The stamp of an id whose successor batch is not yet published.
pub const NOT_YET_PUBLISHED: u64 = 0;

/// How long the private half of a retired one-time prekey is kept after the
/// batch that replaced it was published: the 30 days that also bound a retired
/// static pair (ADR 0014 section 8, decision row "Re-sign window and
/// publication exits: values", exit O1, and section 2.6.1).
pub const KEEP_SECONDS: u64 = RETIRED_STATIC_PREKEY_GRACE.as_secs();

/// Why a retired list is not a record. No variant carries record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RetiredError {
    /// The bytes break the layout (format byte, count, length).
    #[error("the retired list record breaks its layout")]
    Layout(#[from] LayoutError),
    /// An id is 0 or above the largest prekey id.
    #[error("a retired prekey id is outside its range")]
    IdOutOfRange,
    /// The ids are not strictly increasing.
    #[error("the retired prekey ids are not strictly increasing")]
    IdsNotIncreasing,
    /// The list holds more ids than the cap of held one-time prekeys.
    #[error("the retired list holds more ids than the held cap")]
    TooManyEntries,
}

/// One retired one-time prekey: its id and the stamp of its retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retired {
    /// The id of the one-time prekey.
    pub id: u32,
    /// The Unix seconds at which the batch that replaced it was published, or
    /// [`NOT_YET_PUBLISHED`].
    pub stamp: u64,
}

impl Retired {
    /// Whether the time of this key is up at `now`: it is stamped and
    /// [`KEEP_SECONDS`] have passed since.
    fn is_due_at(self, now: u64) -> bool {
        self.stamp != NOT_YET_PUBLISHED && window_has_passed(self.stamp, now, KEEP_SECONDS)
    }
}

/// The retired one-time prekeys, by increasing id. Public data: ids and times.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetiredList {
    entries: Vec<Retired>,
}

impl RetiredList {
    /// `held` without the ids of this list: the keys a node may still hold and
    /// the ledger may name.
    #[must_use]
    pub fn unretired(&self, held: Vec<u32>) -> Vec<u32> {
        held.into_iter()
            .filter(|id| !self.entries.iter().any(|entry| entry.id == *id))
            .collect()
    }

    /// The entries, by increasing id.
    #[must_use]
    pub fn entries(&self) -> &[Retired] {
        &self.entries
    }

    /// This list with `ids` added at [`NOT_YET_PUBLISHED`], keeping every
    /// earlier entry and its stamp, and only the ids of `held`.
    #[must_use]
    pub fn with_added(&self, ids: &[u32], held: &[u32]) -> Self {
        self.with_new_ids_at(ids, NOT_YET_PUBLISHED, held)
    }

    /// This list with `ids` added stamped `now` (they left their node at or
    /// before it), keeping every earlier entry and its stamp, and only the ids
    /// of `held`.
    #[must_use]
    pub fn with_stamped(&self, ids: &[u32], now: u64, held: &[u32]) -> Self {
        self.with_new_ids_at(ids, now, held)
    }

    /// This list with every entry at [`NOT_YET_PUBLISHED`] stamped `now`, and
    /// only the ids of `held`.
    #[must_use]
    pub fn stamped(&self, now: u64, held: &[u32]) -> Self {
        let entries = self
            .entries
            .iter()
            .map(|entry| Retired {
                id: entry.id,
                stamp: if entry.stamp == NOT_YET_PUBLISHED {
                    now
                } else {
                    entry.stamp
                },
            })
            .collect();
        Self { entries }.held_only(held)
    }

    /// This list with every stamp that is later than `now` set to `now`; the
    /// same list when none is. A key at [`NOT_YET_PUBLISHED`] never gets a time.
    #[must_use]
    pub fn with_no_stamp_after(&self, now: u64) -> Self {
        let entries = self.entries.iter().map(|entry| Retired {
            id: entry.id,
            stamp: entry.stamp.min(now),
        });
        Self {
            entries: entries.collect(),
        }
    }

    /// The ids whose time is up at `now`.
    #[must_use]
    pub fn due_at(&self, now: u64) -> Vec<u32> {
        self.entries
            .iter()
            .filter(|entry| entry.is_due_at(now))
            .map(|entry| entry.id)
            .collect()
    }

    /// The earliest Unix second from which a stamped key may be wiped: once the
    /// queues of the device were read to the end after it, or by the late rule
    /// 30 days later. `None` when no key is stamped.
    #[must_use]
    pub fn next_wipe_at(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter(|entry| entry.stamp != NOT_YET_PUBLISHED)
            .map(|entry| entry.stamp.saturating_add(KEEP_SECONDS))
            .min()
    }

    /// Whether the list holds no id.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries whose id `held` holds.
    #[must_use]
    pub fn held_only(mut self, held: &[u32]) -> Self {
        self.entries.retain(|entry| held.contains(&entry.id));
        self
    }

    /// The ids of `ids` that this list does not hold yet, each added at
    /// `stamp`, with the earlier entries and their stamps kept, sorted by id
    /// and pruned to `held`.
    fn with_new_ids_at(&self, ids: &[u32], stamp: u64, held: &[u32]) -> Self {
        let mut entries = self.entries.clone();
        for &id in ids {
            if !entries.iter().any(|entry| entry.id == id) {
                entries.push(Retired { id, stamp });
            }
        }
        entries.sort_unstable_by_key(|entry| entry.id);
        Self { entries }.held_only(held)
    }

    /// The record of this list in its layout (module documentation).
    ///
    /// # Errors
    /// [`RetiredError::TooManyEntries`] for a list over the cap: a
    /// record written here is one that is read back.
    pub fn encode(&self) -> Result<Vec<u8>, RetiredError> {
        let count = u16::try_from(self.entries.len())
            .ok()
            .filter(|_| self.entries.len() <= MAX_HELD_ONE_TIME_PREKEYS)
            .ok_or(RetiredError::TooManyEntries)?;
        let mut record = RecordWriter::new(FORMAT);
        record.put_u16(count);
        for entry in &self.entries {
            record.put_u32(entry.id);
            record.put_u64(entry.stamp);
        }
        Ok(record.finish())
    }

    /// Reads a stored record (the layout of the module documentation): the
    /// structure, the range and order of the ids, then the canonical gate.
    ///
    /// # Errors
    /// [`RetiredError`] for any record the writer would not produce.
    pub fn decode(record: &[u8]) -> Result<Self, RetiredError> {
        let list = Self::parse(record)?;
        list.check_ids()?;
        require_canonical(record, &list.encode()?)?;
        Ok(list)
    }

    /// The structure: the format byte, a count of 1 to the cap, and that many
    /// entries, to the end of the record.
    fn parse(record: &[u8]) -> Result<Self, LayoutError> {
        let mut reader = RecordReader::open(record, FORMAT)?;
        let count = usize::from(reader.u16()?);
        if count == 0 || count > MAX_HELD_ONE_TIME_PREKEYS {
            return Err(LayoutError::WrongLength);
        }
        let mut entries: Vec<Retired> = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(Retired {
                id: reader.u32()?,
                stamp: reader.u64()?,
            });
        }
        reader.finish()?;
        Ok(Self { entries })
    }

    /// Whether each id is in `1..=MAX_PREKEY_ID` and the ids are strictly
    /// increasing.
    fn check_ids(&self) -> Result<(), RetiredError> {
        if !self
            .entries
            .iter()
            .all(|entry| (1..=MAX_PREKEY_ID).contains(&entry.id))
        {
            return Err(RetiredError::IdOutOfRange);
        }
        if !self.entries.windows(2).all(|pair| pair[0].id < pair[1].id) {
            return Err(RetiredError::IdsNotIncreasing);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
