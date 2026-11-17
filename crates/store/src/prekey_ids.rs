// SPDX-License-Identifier: AGPL-3.0-only
//! The one-time prekey ids this device has used (ADR 0014 section 2.6 rule 4,
//! PS-411): every id it published, which it either still holds or has served.
//!
//! The node ignores an id already in its pool and hands out each key once, so
//! an id that comes back after it was served would make a second sender share
//! a key with the first. The device therefore never draws an id twice: the
//! `is_used` predicate of `pigeon_crypto::prekey_batch::generate_one_time_prekeys`
//! answers from [`UsedPrekeyIds::contains`] and claims every id it lets
//! through with [`UsedPrekeyIds::claim`].
//!
//! One record per id, `prekey.used.v1.<id as 6 lowercase hex digits>`, with an
//! empty value. A set of one record per id is written with
//! [`Database::put_if_absent`] and never rewritten, so two handles that add
//! ids at the same time cannot lose each other's ids (a single record holding
//! the whole set would be read, changed and replaced). An id is public once
//! published; the record sits inside the `SQLCipher` page encryption like every
//! other. Ids are recorded **before** the batch that carries them is sent: an
//! id recorded and never sent costs one of 2^24 values, an id sent and not
//! recorded could come back.
//!
//! Recording is also the claim (PS-417): [`UsedPrekeyIds::claim`] reports
//! whether this call inserted the id. A second process that drew the same id
//! gets `false` and draws another, so two live processes on one profile never
//! publish the same id even though each loaded its set before the other wrote.
//!
//! [`UsedPrekeyIds::load`] refuses a record whose name is not canonical (wrong
//! length, upper-case or non-hex digits, an id outside `1..=MAX_PREKEY_ID`):
//! one id has one name, and nothing is ignored silently.

use std::collections::HashSet;

use pigeon_crypto::prekeys::MAX_PREKEY_ID;

use crate::database::Database;
use crate::error::{PrekeyError, StoreError};

/// Name prefix of every record of the set.
const NAME_PREFIX: &str = "prekey.used.v1.";
/// Hexadecimal digits of an id in a record name: 24 bits.
const ID_DIGITS: usize = 6;

/// The ids this device has used, as stored in its profile.
#[derive(Debug, Default)]
pub struct UsedPrekeyIds {
    ids: HashSet<u32>,
}

impl UsedPrekeyIds {
    /// Reads the set from `database`; empty for a profile that published
    /// nothing yet.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::PrekeyIdsMalformed`] for a record name that is not the
    /// canonical form of an id in range, [`StoreError::Sqlite`].
    pub fn load(database: &Database) -> Result<Self, StoreError> {
        let ids = database
            .names_with_prefix(NAME_PREFIX)?
            .iter()
            .map(|name| parse_name(name))
            .collect::<Result<_, _>>()?;
        Ok(Self { ids })
    }

    /// Whether `id` was used: the `is_used` predicate of
    /// `generate_one_time_prekeys`.
    #[must_use]
    pub fn contains(&self, id: u32) -> bool {
        self.ids.contains(&id)
    }

    /// How many ids are recorded.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether no id is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Claims `id` for this device: records it in `database` and in this set
    /// when no one has recorded it yet.
    ///
    /// Returns `true` when this call recorded the id, so the caller owns it,
    /// and `false` when it was already recorded (by this set's own earlier
    /// claim, or by another handle or process on the same file since this set
    /// was loaded). A `false` id is added to this set and the caller must draw
    /// another: it was, or is about to be, published by someone else. The
    /// check and the insert are one statement ([`Database::put_if_absent`]),
    /// so of two processes that claim the same id exactly one gets `true`.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::PrekeyIdOutOfRange`] for an id outside `1..=MAX_PREKEY_ID`,
    /// [`StoreError::Sqlite`].
    pub fn claim(&mut self, database: &Database, id: u32) -> Result<bool, StoreError> {
        if !(1..=MAX_PREKEY_ID).contains(&id) {
            return Err(StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
        }
        let recorded_now = database.put_if_absent(&name_of(id), &[])?;
        self.ids.insert(id);
        Ok(recorded_now)
    }

    /// Records `ids` in `database` and in this set, and returns the ones that
    /// were already recorded (in the order given), which the caller must not
    /// publish. An id already recorded is left as it is.
    ///
    /// All ids are checked before the first is written, so an id out of range
    /// records nothing. A database failure part-way leaves a subset recorded,
    /// which is safe: a recorded id is only ever one that is not drawn again.
    ///
    /// # Errors
    ///
    /// [`PrekeyError::PrekeyIdOutOfRange`] for an id outside `1..=MAX_PREKEY_ID`,
    /// [`StoreError::Sqlite`].
    pub fn record(
        &mut self,
        database: &Database,
        ids: impl IntoIterator<Item = u32>,
    ) -> Result<Vec<u32>, StoreError> {
        let ids: Vec<u32> = ids.into_iter().collect();
        if ids.iter().any(|id| !(1..=MAX_PREKEY_ID).contains(id)) {
            return Err(StoreError::Prekey(PrekeyError::PrekeyIdOutOfRange));
        }
        let mut already_recorded = Vec::new();
        for id in ids {
            if !self.claim(database, id)? {
                already_recorded.push(id);
            }
        }
        Ok(already_recorded)
    }
}

/// The record name of `id`.
fn name_of(id: u32) -> String {
    format!("{NAME_PREFIX}{id:0ID_DIGITS$x}")
}

/// The id named by `name`, which must be the canonical name of an id in range.
fn parse_name(name: &str) -> Result<u32, StoreError> {
    let digits = name
        .strip_prefix(NAME_PREFIX)
        .ok_or(StoreError::Prekey(PrekeyError::PrekeyIdsMalformed))?;
    let id = u32::from_str_radix(digits, 16)
        .map_err(|_| StoreError::Prekey(PrekeyError::PrekeyIdsMalformed))?;
    // `from_str_radix` accepts a sign, upper case and a short form; the name
    // of an id is exactly one string.
    if (1..=MAX_PREKEY_ID).contains(&id) && name_of(id) == name {
        Ok(id)
    } else {
        Err(StoreError::Prekey(PrekeyError::PrekeyIdsMalformed))
    }
}
