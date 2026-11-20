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
//! version only with identical bytes, signature) are `pigeon-crypto`'s, in two
//! steps that this module keeps apart (ADR 0021 section 2.3): the signature
//! (`verify_before_lock`, which every adapter runs *before* it takes its
//! lock, so a bad signature costs no lock, no floor read and no transaction),
//! and the floor (`decide_verified`, which the adapter applies under its lock
//! with the node owner's admission policy and the mailbox quota; an adapter
//! that writes in a transaction applies it a second time inside that
//! transaction, and that second decision is the one that stores). The second
//! step takes a [`VerifiedMailboxRegistration`], a type only
//! `pigeon-crypto` mints after the signature check, so the signature work
//! exists once per `Register` and cannot be skipped or repeated by a caller.
//! The decision that stores a record, the quota count and the write stay one
//! atomic step, so a concurrent caller cannot split them.
//!
//! **Who can force a write.** A refusal and a repeat open no write
//! transaction. On a closed node (the default) an unauthenticated sender
//! forces none; on an open node a record for a new id writes at most
//! `max_mailboxes` times over the life of the node; a new version of a held
//! mailbox needs a record signed with the mailbox key and is bounded by the
//! per-prefix `Register` rate of the node and, per mailbox, by its commit bucket
//! (`MailboxCommitBuckets`, `crate::registration::rate`): at most
//! `MAILBOX_COMMIT_BURST` accepted commits at once and `MAILBOX_COMMITS_PER_HOUR`
//! an hour, however many prefixes the sender uses, and replays of older signed
//! versions cannot hold back the newest one (the mark of the bucket). Every
//! adapter and the replication intake (PS-124) must reach the store through
//! `decide_verified`, which asks for that bucket.
//!
//! [`SqliteMailboxStore`](crate::store::SqliteMailboxStore) is the node's
//! registry; [`MemoryMailboxRegistry`] is for unit tests.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use pigeon_crypto::{
    error::MailboxRegistrationError,
    mailbox_registration::{
        MailboxRegistration, RegistrationOutcome, VerifiedMailboxRegistration, VersionFloor,
    },
};
use pigeon_proto::mailbox_id::MailboxId;

use crate::{
    registration::{
        AdmissionPolicy,
        rate::{MailboxCommitBuckets, commit_clock},
    },
    store::StoreError,
};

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
    /// The record would be stored, but its mailbox has used the commits its
    /// bucket allows for now; it can be sent again later. Answered
    /// `QUOTA_EXCEEDED` on the wire, as the owner's retry is the same.
    CommitRate,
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

/// What [`decide_verified`] says the adapter must do.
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

/// A record whose signature verified, with its mailbox id.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignedRecord {
    mailbox_id: MailboxId,
    verified: VerifiedMailboxRegistration,
}

impl SignedRecord {
    /// The mailbox id derived from the record's mailbox key.
    pub(crate) const fn mailbox_id(&self) -> &MailboxId {
        &self.mailbox_id
    }

    /// The record, whose signature verified.
    pub(crate) fn record(&self) -> &MailboxRegistration {
        self.verified.record()
    }

    /// The record in the form `decide_verified` takes.
    pub(crate) const fn verified(&self) -> &VerifiedMailboxRegistration {
        &self.verified
    }
}

/// The signature step of the accept rule: every adapter runs it first, before
/// it takes its lock, and returns the refusal as the outcome of the
/// registration (ADR 0021 section 2.3).
///
/// The mailbox id is hashed first, on every path, so a refusal costs the hash
/// of an accepted record as well as its one signature check, whatever the
/// answer (ADR 0021 section 2.14). A bad signature returns here: no floor is
/// read, no lock is taken and no transaction opens. The floor of a record with
/// a good signature is checked afterwards by [`decide_verified`], so a record
/// that fails both checks is refused for its signature; both are `DENIED` on
/// the wire, and a prober learns nothing from the order.
///
/// # Errors
/// The [`RegisterOutcome`] to return when the signature does not verify.
pub(crate) fn verify_before_lock(
    record: &MailboxRegistration,
) -> Result<SignedRecord, RegisterOutcome> {
    let mailbox_id = record.mailbox_id();
    let verified = record
        .verify_signature()
        .map_err(|error| RegisterOutcome::Refused(RegisterRefusal::Record(error)))?;
    Ok(SignedRecord {
        mailbox_id,
        verified,
    })
}

/// The accept rule of a registry after the signature, shared by every adapter:
/// the record against the floor, then admission for an id that is not held.
/// It does no signature work.
///
/// `count_registered` returns the number of mailboxes held right now. It is
/// called at most once, and only when the record is a new version, is for an id
/// that is not held, and the owner admits new mailboxes: every refusal before
/// that point (floor, repeat, closed node) and a new version of a held record
/// cost no count. A record refused for the quota pays the count too, but the
/// adapter keeps it (`SQLite`: the count of the last read and the
/// `data_version` it was read at, so the refusal runs no scan under the store
/// lock, ADR 0021 section 2.14). A record for an id that is held is never
/// counted against the quota or the admission switch; a record for an id with
/// only a tombstone is a new mailbox again.
///
/// `has_commit_token` asks the commit bucket of the mailbox (the adapter's
/// `MailboxCommitBuckets`, for the version of the record). It is pure, and
/// called only for a decision to store (`Insert` or `Replace`) after
/// admission: a repeat or a refusal never reads the bucket, so an empty bucket
/// changes no other answer. `false` makes the decision
/// [`RegisterRefusal::CommitRate`]. The adapter charges the bucket after the
/// commit and marks a `CommitRate` refusal, both under its lock, never here.
///
/// # Errors
/// The error of `count_registered`, when it is called and fails.
pub(crate) fn decide_verified(
    verified: &VerifiedMailboxRegistration,
    floor: &StoredFloor,
    count_registered: impl FnOnce() -> Result<u64, StoreError>,
    admission: AdmissionPolicy,
    has_commit_token: impl FnOnce() -> bool,
) -> Result<Decision, StoreError> {
    let decision = match verified.check_floor(&floor.as_floor()) {
        Err(error) => return Ok(Decision::Refuse(RegisterRefusal::Record(error))),
        Ok(RegistrationOutcome::Repeat) => return Ok(Decision::Keep),
        Ok(RegistrationOutcome::Newer) => match floor {
            StoredFloor::Held(_) => Decision::Replace,
            StoredFloor::Unset | StoredFloor::Tombstone { .. } => {
                admit_new(count_registered, admission)?
            }
        },
    };
    let stores = matches!(decision, Decision::Insert | Decision::Replace);
    Ok(if stores && !has_commit_token() {
        Decision::Refuse(RegisterRefusal::CommitRate)
    } else {
        decision
    })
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

/// What `decide_verified` means for the caller of the port.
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
    /// it when it passes. The signature is checked first, before the adapter
    /// takes any lock; the decision that stores the record, the quota count and
    /// the write are one atomic step, so concurrent callers cannot store two
    /// records of one version or overshoot the quota.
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
    commits: MailboxCommitBuckets,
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
        let signed = match verify_before_lock(record) {
            Ok(signed) => signed,
            Err(refusal) => return Ok(refusal),
        };
        let mut guard = self.state();
        let mailbox_id = *signed.mailbox_id();
        let floor = guard.floor(&mailbox_id);
        let MemoryState {
            records,
            tombstones,
            commits,
        } = &mut *guard;
        let version = signed.record().version();
        let decision = decide_verified(
            signed.verified(),
            &floor,
            || Ok(records.len() as u64),
            admission,
            || commits.has_token(&mailbox_id, version, commit_clock()),
        )?;
        if matches!(decision, Decision::Insert | Decision::Replace) {
            tombstones.remove(&mailbox_id);
            records.insert(mailbox_id, *signed.record());
            commits.charge(&mailbox_id, commit_clock());
        } else if decision == Decision::Refuse(RegisterRefusal::CommitRate) {
            commits.mark_refused(&mailbox_id, version);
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
