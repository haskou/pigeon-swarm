// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time prekeys a batch left behind when the publication moved to
//! another node (exit O1) or was signed again after a `STALE` answer (exit
//! O2), kept 30 days after the new batch is published and then wiped (spec
//! section 1, decision row "Re-sign window and publication exits", and the
//! row "O2 re-sign retires the replaced batch keys"; ADR 0014 section 2.9).
//!
//! The public halves of such a batch may have been served before it was
//! replaced, so a sender may still open a session with one of them: the private
//! halves stay held until the 30 days have passed, then they leave the sealed
//! set. Only one-time keys are retired: the signed prekey and the Kyber prekey
//! of the kept bundle stay.
//!
//! # Rules
//!
//! - **Stamp 0 is "not yet published".** An id is added at stamp 0 in the
//!   transaction that replaces its batch, and every stamp-0 id is stamped with
//!   the time of the finish (the node took the new batch), never at signing.
//!   An id at stamp 0 is never wiped. A merge keeps earlier ids and their
//!   stamps.
//! - **A subset of the held set.** Every write is pruned to the held set read
//!   for that write: a spent id has no private half left, and
//!   `prekey.used.v1` keeps it out of every draw. So the list never holds more
//!   than [`MAX_HELD_ONE_TIME_PREKEYS`] ids, however many moves follow each other.
//! - **The wipe** runs at the step after an open's mailbox and intro reads and
//!   refills (`Profile::settle_prekey_custody`; every held id was made a used id
//!   when the profile opened): an id stamped at `s` leaves the sealed set and
//!   the list, in one transaction, at the first such step at or after `s + 30
//!   days`. A clock earlier than that wipes nothing, and a clock that gives no
//!   time wipes nothing.
//!
//! # Layout
//!
//! `publication.retired.v1` is `u8 format (1) || u16 BE count || count x (u32
//! BE id || u64 BE stamp)`, the ids strictly increasing in `1..=MAX_PREKEY_ID`
//! and the count at most [`MAX_HELD_ONE_TIME_PREKEYS`]. An empty list is no
//! record. Any other shape, and any record that does not re-encode to exactly
//! its bytes, is [`ProfileError::RetiredPrekeysMalformed`], never read as "no
//! record".

use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    local_protection::RootKey,
    prekeys::{MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID},
    registration_id::RegistrationId,
};
use pigeon_store::{
    database::{Database, Transaction},
    error::{PrekeyError, StoreError},
    private_prekeys,
};
use zeroize::Zeroizing;

use super::exits::publication_changed;
use crate::profile::{ProfileError, wall_clock::unix_seconds};

/// The name of the record in the database.
pub(super) const RETIRED_RECORD_NAME: &str = "publication.retired.v1";

/// The layout version byte.
const FORMAT: u8 = 1;

/// The bytes of one entry: a `u32` id and a `u64` stamp.
const ENTRY_BYTES: usize = 12;

/// The stamp of an id whose successor batch is not yet published.
pub(super) const NOT_YET_PUBLISHED: u64 = 0;

/// How long the private half of a retired one-time prekey is kept after the
/// batch that replaced it was published: 30 days (spec section 1, decision row
/// "Re-sign window and publication exits", exit O1).
pub(super) const KEEP_SECONDS: u64 = 2_592_000;

/// One retired one-time prekey: its id and the stamp of its retirement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Retired {
    /// The id of the one-time prekey.
    pub(super) id: u32,
    /// The Unix seconds at which the batch that replaced it was published, or
    /// [`NOT_YET_PUBLISHED`].
    pub(super) stamp: u64,
}

impl Retired {
    /// Whether the time of this key is up at `now`: it is stamped and 30 days
    /// have passed since. A `now` before the stamp (a clock set back) is not.
    fn is_due_at(self, now: u64) -> bool {
        self.stamp != NOT_YET_PUBLISHED
            && now
                .checked_sub(self.stamp)
                .is_some_and(|elapsed| elapsed >= KEEP_SECONDS)
    }
}

/// The retired one-time prekeys, by increasing id. Public data: ids and times.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RetiredList {
    entries: Vec<Retired>,
}

impl RetiredList {
    /// `held` without the ids of this list: the keys a node may still hold and
    /// the ledger may name.
    pub(super) fn unretired(&self, held: Vec<u32>) -> Vec<u32> {
        held.into_iter()
            .filter(|id| !self.entries.iter().any(|entry| entry.id == *id))
            .collect()
    }

    /// The entries, by increasing id.
    pub(super) fn entries(&self) -> &[Retired] {
        &self.entries
    }

    /// This list with `ids` added at [`NOT_YET_PUBLISHED`], keeping every
    /// earlier entry and its stamp, and only the ids of `held`.
    pub(super) fn with_added(&self, ids: &[u32], held: &[u32]) -> Self {
        let mut entries = self.entries.clone();
        for &id in ids {
            if !entries.iter().any(|entry| entry.id == id) {
                entries.push(Retired {
                    id,
                    stamp: NOT_YET_PUBLISHED,
                });
            }
        }
        entries.sort_unstable_by_key(|entry| entry.id);
        Self { entries }.held_only(held)
    }

    /// This list with `ids` added stamped `now` (they left their node at or
    /// before it), keeping every earlier entry and its stamp, and only the ids
    /// of `held`.
    pub(super) fn with_stamped(&self, ids: &[u32], now: u64, held: &[u32]) -> Self {
        let mut entries = self.entries.clone();
        for &id in ids {
            if !entries.iter().any(|entry| entry.id == id) {
                entries.push(Retired { id, stamp: now });
            }
        }
        entries.sort_unstable_by_key(|entry| entry.id);
        Self { entries }.held_only(held)
    }

    /// This list with every entry at [`NOT_YET_PUBLISHED`] stamped `now`, and
    /// only the ids of `held`.
    pub(super) fn stamped(&self, now: u64, held: &[u32]) -> Self {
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

    /// The ids whose time is up at `now`.
    pub(super) fn due_at(&self, now: u64) -> Vec<u32> {
        self.entries
            .iter()
            .filter(|entry| entry.is_due_at(now))
            .map(|entry| entry.id)
            .collect()
    }

    /// The earliest Unix second at which a stamped key is wiped (at the first
    /// open at or after it), or `None` when no key is stamped.
    pub(super) fn next_wipe_at(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter(|entry| entry.stamp != NOT_YET_PUBLISHED)
            .map(|entry| entry.stamp.saturating_add(KEEP_SECONDS))
            .min()
    }

    /// Whether the list holds no id.
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries whose id `held` holds.
    pub(super) fn held_only(mut self, held: &[u32]) -> Self {
        self.entries.retain(|entry| held.contains(&entry.id));
        self
    }

    fn encode(&self) -> Result<Vec<u8>, ProfileError> {
        let count = u16::try_from(self.entries.len())
            .ok()
            .filter(|_| self.entries.len() <= MAX_HELD_ONE_TIME_PREKEYS)
            .ok_or(ProfileError::RetiredPrekeysMalformed)?;
        let mut record = Vec::with_capacity(3 + self.entries.len() * ENTRY_BYTES);
        record.push(FORMAT);
        record.extend_from_slice(&count.to_be_bytes());
        for entry in &self.entries {
            record.extend_from_slice(&entry.id.to_be_bytes());
            record.extend_from_slice(&entry.stamp.to_be_bytes());
        }
        Ok(record)
    }

    /// Reads a stored record (the layout of the module documentation): the
    /// structure first, then the canonical gate.
    pub(super) fn decode(record: &[u8]) -> Result<Self, ProfileError> {
        let list = Self::parse(record)?;
        if list.encode()? == record {
            Ok(list)
        } else {
            Err(ProfileError::RetiredPrekeysMalformed)
        }
    }

    fn parse(record: &[u8]) -> Result<Self, ProfileError> {
        let malformed = || ProfileError::RetiredPrekeysMalformed;
        let (&format, rest) = record.split_first().ok_or_else(malformed)?;
        let (count, mut rest) = rest.split_first_chunk::<2>().ok_or_else(malformed)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if format != FORMAT || count == 0 || count > MAX_HELD_ONE_TIME_PREKEYS {
            return Err(malformed());
        }
        let mut entries: Vec<Retired> = Vec::with_capacity(count);
        for _ in 0..count {
            let (id, after_id) = rest.split_first_chunk::<4>().ok_or_else(malformed)?;
            let (stamp, after_stamp) = after_id.split_first_chunk::<8>().ok_or_else(malformed)?;
            let entry = Retired {
                id: u32::from_be_bytes(*id),
                stamp: u64::from_be_bytes(*stamp),
            };
            let increasing = entries.last().is_none_or(|last| entry.id > last.id);
            if !(1..=MAX_PREKEY_ID).contains(&entry.id) || !increasing {
                return Err(malformed());
            }
            entries.push(entry);
            rest = after_stamp;
        }
        if !rest.is_empty() {
            return Err(malformed());
        }
        Ok(Self { entries })
    }
}

/// The list as it stands in the profile, with the exact bytes it was read from,
/// so that a write is a compare-and-swap of those bytes.
pub(super) struct StoredRetired {
    /// The stored bytes, or `None` when the profile holds no record.
    expected: Option<Zeroizing<Vec<u8>>>,
    /// The list in force: the record, or an empty list when there is none.
    pub(super) list: RetiredList,
}

impl StoredRetired {
    /// Reads the list of `database`. A profile without the record retired
    /// nothing.
    ///
    /// # Errors
    /// [`ProfileError::RetiredPrekeysMalformed`] for a record that is not
    /// exactly what the SDK writes; [`ProfileError::Store`].
    pub(super) fn read(database: &Database) -> Result<Self, ProfileError> {
        let expected = database.get(RETIRED_RECORD_NAME)?;
        let list = match &expected {
            Some(record) => RetiredList::decode(record)?,
            None => RetiredList::default(),
        };
        Ok(Self { expected, list })
    }

    /// The bytes `new` is written as, or `None` for an empty list (no record).
    /// Encoded before the transaction, so a list that cannot be written is the
    /// typed error and not a store error.
    ///
    /// # Errors
    /// [`ProfileError::RetiredPrekeysMalformed`] for a list over the cap.
    pub(super) fn encoded(new: &RetiredList) -> Result<Option<Vec<u8>>, ProfileError> {
        if new.is_empty() {
            Ok(None)
        } else {
            new.encode().map(Some)
        }
    }

    /// Writes `new` (as [`Self::encoded`] gave it) inside `transaction`, only
    /// if the stored bytes are still those that were read: an empty list
    /// deletes the record.
    ///
    /// # Errors
    /// [`PrekeyError::PrivatePrekeysChanged`] when the stored bytes changed (the
    /// caller maps it to [`ProfileError::PublicationChanged`]);
    /// [`StoreError::Sqlite`].
    pub(super) fn write_in(
        &self,
        transaction: &Transaction<'_>,
        new: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let written = match (&self.expected, new) {
            (None, None) => transaction.get(RETIRED_RECORD_NAME)?.is_none(),
            (None, Some(new)) => transaction.put_if_absent(RETIRED_RECORD_NAME, new)?,
            (Some(old), Some(new)) => transaction.replace_if(RETIRED_RECORD_NAME, old, new)?,
            (Some(old), None) => {
                // The transaction holds the write lock, so the record read here
                // is the one the delete removes.
                transaction
                    .get(RETIRED_RECORD_NAME)?
                    .is_some_and(|stored| stored.as_slice() == old.as_slice())
                    && transaction.delete(RETIRED_RECORD_NAME)?
            }
        };
        if written {
            Ok(())
        } else {
            Err(StoreError::Prekey(PrekeyError::PrivatePrekeysChanged))
        }
    }
}

/// The device a wipe works on: the keys and ids its sealed set is bound to.
pub(super) struct WipedDevice<'a> {
    /// The root key the set is sealed under.
    pub(super) root_key: &'a RootKey,
    /// The registration id of the device.
    pub(super) registration_id: RegistrationId,
    /// The device id of the device.
    pub(super) device_id: DeviceId,
}

/// Wipes every retired one-time prekey whose 30 days have passed at the time
/// of `clock`: its private half leaves the sealed set and its id leaves the
/// list, in one transaction. Called by `Profile::settle_prekey_custody`, after
/// every held id was made a used id, so a wiped id is never drawn again.
///
/// A clock that gives no time (before 1970), or one before every due time
/// (1970 itself included: no stamp is due at 0 s), wipes nothing and keeps the
/// list.
///
/// # Errors
/// [`ProfileError::RetiredPrekeysMalformed`] for a damaged list (nothing is
/// wiped); [`ProfileError::PublicationChanged`] when the set
/// or the list changed between the read and the write; the errors of opening
/// and writing the sealed set.
pub(super) fn wipe_due(
    database: &Database,
    device: &WipedDevice<'_>,
    clock: &dyn Clock,
) -> Result<(), ProfileError> {
    let stored = StoredRetired::read(database)?;
    let Ok(now) = unix_seconds(clock) else {
        return Ok(());
    };
    let due = stored.list.due_at(now);
    if due.is_empty() {
        return Ok(());
    }
    let Some(held) = private_prekeys::load_with_seal(
        database,
        device.root_key,
        device.registration_id,
        device.device_id,
    )?
    else {
        // No set holds any of them: the list goes.
        return write_list(database, &stored, &RetiredList::default());
    };
    let mut prekeys = held.prekeys;
    for id in &due {
        prekeys.remove_one_time_prekey(*id);
    }
    let left = stored
        .list
        .clone()
        .held_only(&prekeys.one_time_prekey_ids());
    let record = StoredRetired::encoded(&left)?;
    database
        .transaction(|transaction| {
            private_prekeys::replace_in(
                transaction,
                device.root_key,
                device.registration_id,
                device.device_id,
                &held.sealed,
                &prekeys,
            )?;
            stored.write_in(transaction, record.as_deref())
        })
        .map_err(publication_changed)
}

fn write_list(
    database: &Database,
    stored: &StoredRetired,
    new: &RetiredList,
) -> Result<(), ProfileError> {
    let record = StoredRetired::encoded(new)?;
    database
        .transaction(|transaction| stored.write_in(transaction, record.as_deref()))
        .map_err(publication_changed)
}

#[cfg(test)]
mod tests;
