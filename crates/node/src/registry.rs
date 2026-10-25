// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox registry: which signed registration record a node holds for a
//! mailbox id, and the version floor that outlives it (ADR 0021 section 2.3).
//!
//! Spec §4.5: a mailbox is registered with a record signed by its own mailbox
//! key. The registry holds the record (mailbox key, write key, version,
//! signature) of every registered mailbox, and for a mailbox whose registration
//! was removed a *tombstone*: the highest version it ever had. Without the
//! tombstone a replayed older record would register the mailbox again with an
//! older write key, for example the one rotated away from a blocked contact.
//!
//! The rules of a record (keys canonical, version above the floor, equal
//! version only with identical bytes, signature) are `pigeon-crypto`'s
//! [`MailboxRegistration::verify`]; `decide` adds the node owner's admission
//! policy and the mailbox quota. Every adapter calls `decide` inside its
//! atomic step, so the rules exist once and the check, the quota count and the
//! write cannot be split by a concurrent caller.
//!
//! [`SqliteMailboxStore`](crate::store::SqliteMailboxStore) is the node's
//! registry; [`MemoryMailboxRegistry`] is for unit tests.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use pigeon_crypto::{
    error::MailboxRegistrationError,
    mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor},
};
use pigeon_proto::mailbox::MailboxId;

use crate::{registration::AdmissionPolicy, store::StoreError};

/// What the registry holds for a mailbox id, owned (the borrowed form is
/// [`VersionFloor`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredFloor {
    /// No registration and no tombstone.
    Unset,
    /// The registration was removed; only the highest version it had remains.
    Tombstone {
        /// The highest version the mailbox had.
        highest_version: u64,
    },
    /// The registered record.
    Held(MailboxRegistration),
}

impl StoredFloor {
    /// The floor in the form `pigeon-crypto` checks a record against.
    #[must_use]
    pub const fn as_floor(&self) -> VersionFloor<'_> {
        match self {
            Self::Unset => VersionFloor::Unset,
            Self::Tombstone { highest_version } => VersionFloor::Tombstone {
                highest_version: *highest_version,
            },
            Self::Held(held) => VersionFloor::Held(held),
        }
    }
}

/// Why a record was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterRefusal {
    /// The mailbox is new here and the owner does not admit new mailboxes.
    Closed,
    /// The mailbox is new here and the registry already holds the most
    /// mailboxes allowed; nothing was removed to make room.
    QuotaExceeded,
    /// The record breaks a rule of ADR 0021 section 2.3 (version floor, equal
    /// version with other bytes, signature).
    Record(MailboxRegistrationError),
}

/// Result of registering a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The mailbox is new here (or only a tombstone was held) and the record
    /// is now stored.
    Registered,
    /// A higher version replaced the held record.
    Updated,
    /// The registry held exactly this record; nothing changed.
    AlreadyRegistered,
    /// Nothing changed.
    Refused(RegisterRefusal),
}

/// What [`decide`] says the adapter must do, inside its atomic step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Store the record for an id the registry did not hold (a tombstone, if
    /// any, goes away: the record's version is above it).
    Insert,
    /// Replace the held record by this higher version.
    Replace,
    /// Keep what is held: the same record again.
    Keep,
    /// Change nothing.
    Refuse(RegisterRefusal),
}

/// The accept rule of a registry, shared by every adapter: the record against
/// the floor and the signature, then admission for an id that is not held.
///
/// `count_registered` returns the number of mailboxes held right now. It is
/// called at most once, and only when the record is valid, is a new version,
/// is for an id that is not held, and the owner admits new mailboxes: every
/// refusal before that point (bad signature, floor, repeat, closed node) and a
/// new version of a held record cost no count, so no refusal has a term that
/// grows with the number of mailboxes (ADR 0021 section 2.14). A record for an
/// id that is held is never counted against the quota or the admission switch;
/// a record for an id with only a tombstone is a new mailbox again.
///
/// # Errors
/// The error of `count_registered`, when it is called and fails.
pub(crate) fn decide(
    record: &MailboxRegistration,
    floor: &StoredFloor,
    count_registered: impl FnOnce() -> Result<u64, StoreError>,
    admission: AdmissionPolicy,
) -> Result<Decision, StoreError> {
    Ok(match verify_with_constant_work(record, floor) {
        Err(error) => Decision::Refuse(RegisterRefusal::Record(error)),
        Ok(RegistrationOutcome::Repeat) => Decision::Keep,
        Ok(RegistrationOutcome::Newer) => match floor {
            StoredFloor::Held(_) => Decision::Replace,
            StoredFloor::Unset | StoredFloor::Tombstone { .. } => {
                admit_new(count_registered, admission)?
            }
        },
    })
}

/// [`MailboxRegistration::verify`] with the signature work of an accepted
/// record in every case.
///
/// `pigeon-crypto` checks the version before the signature, so a record
/// refused for the version floor, for a tombstone or for the held version with
/// other bytes would return before any signature work, and a prober that knows
/// only a mailbox public key could tell by the response time that the node
/// holds or held that mailbox (ADR 0021 section 2.3). After such a refusal the
/// signature is verified anyway against no floor and the result is dropped, so
/// every refusal of a record costs one signature check, like an accepted one.
/// The answer does not change: the refusal stays the version refusal.
fn verify_with_constant_work(
    record: &MailboxRegistration,
    floor: &StoredFloor,
) -> Result<RegistrationOutcome, MailboxRegistrationError> {
    let verdict = record.verify(&floor.as_floor());
    // `InvalidSignature` is left out: `verify` reports it only after the
    // signature check ran, so that refusal already cost the signature work.
    if verdict.is_err_and(|error| error != MailboxRegistrationError::InvalidSignature) {
        // `black_box` keeps the discarded check from being optimised away.
        std::hint::black_box(record.verify(&VersionFloor::Unset)).ok();
    }
    verdict
}

fn admit_new(
    count_registered: impl FnOnce() -> Result<u64, StoreError>,
    admission: AdmissionPolicy,
) -> Result<Decision, StoreError> {
    Ok(match admission {
        AdmissionPolicy::Closed => Decision::Refuse(RegisterRefusal::Closed),
        AdmissionPolicy::Open { max_mailboxes } => {
            if count_registered()? >= max_mailboxes.get() {
                Decision::Refuse(RegisterRefusal::QuotaExceeded)
            } else {
                Decision::Insert
            }
        }
    })
}

/// What `decide` means for the caller of the port.
pub(crate) const fn outcome_of(decision: Decision) -> RegisterOutcome {
    match decision {
        Decision::Insert => RegisterOutcome::Registered,
        Decision::Replace => RegisterOutcome::Updated,
        Decision::Keep => RegisterOutcome::AlreadyRegistered,
        Decision::Refuse(refusal) => RegisterOutcome::Refused(refusal),
    }
}

/// Port: the registration record of each mailbox and the floor behind it.
pub trait MailboxRegistry: Send + Sync {
    /// Applies the accept rule of ADR 0021 section 2.3 to `record` and stores
    /// it when it passes. The floor lookup, the signature check, the quota count
    /// and the write are one atomic step, so concurrent callers cannot store
    /// two records of one version or overshoot the quota.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails; nothing was changed.
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError>;

    /// The registered record of the mailbox; `None` for an unknown mailbox or
    /// one that only has a tombstone.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails or holds a record that is not in
    /// canonical form (a corrupt database must not read as "no registration").
    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError>;

    /// Removes the registration of the mailbox and keeps a tombstone with its
    /// highest version, so the floor outlives the registration (ADR 0021
    /// section 2.3; the garbage collection of O3 is the caller). Returns
    /// whether a registration was removed; the blobs of the mailbox belong to
    /// the [`MailboxStore`](crate::store::MailboxStore) and are not touched.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails; nothing was changed.
    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError>;

    /// The floor the registry holds for the mailbox: its record, its
    /// tombstone, or nothing.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails or holds a record that is not in
    /// canonical form.
    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError>;

    /// How many mailboxes are registered (tombstones are not counted). It is
    /// the number the quota of [`MailboxRegistry::register`] compares against,
    /// so the node status can report `registered/max` (PS-151).
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails.
    fn mailbox_count(&self) -> Result<u64, StoreError>;
}

/// In-memory registry, for tests.
#[derive(Debug, Default)]
pub struct MemoryMailboxRegistry {
    state: Mutex<MemoryState>,
}

#[derive(Debug, Default)]
struct MemoryState {
    records: HashMap<MailboxId, MailboxRegistration>,
    tombstones: HashMap<MailboxId, u64>,
}

impl MemoryState {
    fn floor(&self, mailbox_id: &MailboxId) -> StoredFloor {
        if let Some(held) = self.records.get(mailbox_id) {
            return StoredFloor::Held(*held);
        }
        self.tombstones
            .get(mailbox_id)
            .map_or(StoredFloor::Unset, |highest_version| {
                StoredFloor::Tombstone {
                    highest_version: *highest_version,
                }
            })
    }
}

impl MemoryMailboxRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        // A panic while holding the lock cannot leave a half-written entry:
        // every change below is a pair of single map operations.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MailboxRegistry for MemoryMailboxRegistry {
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: AdmissionPolicy,
    ) -> Result<RegisterOutcome, StoreError> {
        let mut state = self.state();
        let mailbox_id = record.mailbox_id();
        let floor = state.floor(&mailbox_id);
        let decision = decide(record, &floor, || Ok(state.records.len() as u64), admission)?;
        if matches!(decision, Decision::Insert | Decision::Replace) {
            state.tombstones.remove(&mailbox_id);
            state.records.insert(mailbox_id, *record);
        }
        Ok(outcome_of(decision))
    }

    fn registration(
        &self,
        mailbox_id: &MailboxId,
    ) -> Result<Option<MailboxRegistration>, StoreError> {
        Ok(self.state().records.get(mailbox_id).copied())
    }

    fn remove(&self, mailbox_id: &MailboxId) -> Result<bool, StoreError> {
        let mut state = self.state();
        let Some(removed) = state.records.remove(mailbox_id) else {
            return Ok(false);
        };
        state.tombstones.insert(*mailbox_id, removed.version());
        Ok(true)
    }

    fn floor(&self, mailbox_id: &MailboxId) -> Result<StoredFloor, StoreError> {
        Ok(self.state().floor(mailbox_id))
    }

    fn mailbox_count(&self) -> Result<u64, StoreError> {
        Ok(self.state().records.len() as u64)
    }
}

#[cfg(test)]
pub(crate) mod tests;
