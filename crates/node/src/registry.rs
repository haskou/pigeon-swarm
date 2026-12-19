// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox registry: which signed registration record a node holds for a mailbox id, and
//! the version floor that outlives it (ADR 0021 section 2.3, spec §4.5). A removed mailbox
//! leaves a *tombstone* with its highest version, so a replayed older record cannot register it
//! again with a rotated-away write key.
//!
//! The rules of a record are `pigeon-crypto`'s, in two steps kept apart: the signature
//! (`verify_before_lock`, run by every adapter before it takes its lock) and the floor
//! (`decide_verified`, applied under the lock and again inside the write transaction, which is
//! the decision that stores). The second step takes a [`VerifiedMailboxRegistration`], a type
//! only `pigeon-crypto` mints. The order of admission of an id the registry does not hold is
//! written once, at `admit_new`. A new version of a held mailbox is bounded per prefix by the
//! `Register` rate and per mailbox by its commit bucket (`MailboxCommitBuckets`).
//! [`SqliteMailboxStore`](crate::store::SqliteMailboxStore) is the node's registry;
//! [`MemoryMailboxRegistry`] is for unit tests. The admission policy, the share of a source key
//! and the rates live below this port, in `admission`, `prefix_share` and `rate`.

use std::{
    collections::HashMap,
    sync::{Mutex, PoisonError},
};

use pigeon_crypto::{
    admission_token::AdmissionTokenHash,
    error::MailboxRegistrationError,
    mailbox_registration::{
        MailboxRegistration, RegistrationOutcome, VerifiedMailboxRegistration, VersionFloor,
    },
};
use pigeon_proto::mailbox_id::MailboxId;

use crate::{
    connection_gate::{LevelCaps, SourceKeys},
    store::StoreError,
};
use prefix_share::{PrefixShare, share_caps_of};
use rate::{MailboxCommitBuckets, commit_clock};

mod admission;
pub mod prefix_share;
pub mod rate;

pub use admission::{Admission, AdmissionPolicy};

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
    /// The mailbox is new here and the owner does not admit it: the node is
    /// closed, or it admits by token and the request carried none that is known,
    /// unspent and unexpired (one refusal for each of those, so a prober learns
    /// nothing about which tokens exist).
    Closed,
    /// The mailbox is new here and the registry already holds the most
    /// mailboxes allowed, or (open node) its source key holds its share;
    /// nothing was removed to make room.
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
    /// any, goes away: the record's version is above it). `spend` is the token
    /// of a token node, spent in the same write.
    Insert {
        /// The admission token this registration spends, if the node admits by
        /// token.
        spend: Option<AdmissionTokenHash>,
    },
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

/// What the accept rule reads from an adapter. Each method is called at most
/// once and only when the rule needs it, so a refusal found early costs nothing
/// later (ADR 0021 section 2.14).
pub(crate) trait DecisionReads {
    /// The number of mailboxes held right now. Called only for a record that is
    /// a new version of an id that is not held, once the owner's mode and token
    /// admit it. A record refused for the quota pays the count too, but the
    /// adapter keeps it (`SQLite`: the count of the last read and the
    /// `data_version` it was read at, so the refusal runs no scan under the
    /// store lock).
    ///
    /// # Errors
    /// The error of the backend.
    fn count_registered(&mut self) -> Result<u64, StoreError>;

    /// Whether the registry holds `token`, unspent and unexpired at `now_ms`.
    /// A read: nothing is spent here, and a token never opens a write
    /// transaction.
    ///
    /// # Errors
    /// The error of the backend.
    fn token_admits(&mut self, token: &AdmissionTokenHash, now_ms: u64)
    -> Result<bool, StoreError>;

    /// Whether `source` may take one more mailbox under `caps`, its share at each level (open
    /// nodes).
    fn share_has_room(&self, source: Option<SourceKeys>, caps: &LevelCaps) -> bool;

    /// Whether the commit bucket of the mailbox takes this version now. It is
    /// pure and called only for a decision to store: a repeat or a refusal never
    /// reads the bucket, so an empty bucket changes no other answer. The adapter
    /// charges the bucket after the commit and marks a `CommitRate` refusal,
    /// both under its lock, never here.
    fn has_commit_token(&mut self) -> bool;
}

/// The accept rule of a registry after the signature, shared by every adapter:
/// the record against the floor, then admission for an id that is not held.
/// It does no signature work.
///
/// A record for an id that is held is never counted against the quota, the
/// token or the share; a record for an id with only a tombstone is a new
/// mailbox again. Admission of a new id is [`admit_new`].
///
/// # Errors
/// The error of a read, when it is called and fails.
pub(crate) fn decide_verified(
    verified: &VerifiedMailboxRegistration,
    floor: &StoredFloor,
    admission: &Admission,
    reads: &mut impl DecisionReads,
) -> Result<Decision, StoreError> {
    let decision = match verified.check_floor(&floor.as_floor()) {
        Err(error) => return Ok(Decision::Refuse(RegisterRefusal::Record(error))),
        Ok(RegistrationOutcome::Repeat) => return Ok(Decision::Keep),
        Ok(RegistrationOutcome::Newer) => match floor {
            StoredFloor::Held(_) => Decision::Replace,
            StoredFloor::Unset | StoredFloor::Tombstone { .. } => admit_new(admission, reads)?,
        },
    };
    let stores = matches!(decision, Decision::Insert { .. } | Decision::Replace);
    Ok(if stores && !reads.has_commit_token() {
        Decision::Refuse(RegisterRefusal::CommitRate)
    } else {
        decision
    })
}

/// Admission of an id the registry does not hold, after the signature and the floor. The
/// first refusal wins, in this order:
///
/// 1. the mode: a closed node refuses (`Closed`);
/// 2. on a token node, a token that is present, known and unexpired; any other token, or none,
///    is `Closed` too, one answer for every reason;
/// 3. the most mailboxes (`QuotaExceeded`);
/// 4. on an open node, the share of the source key (`QuotaExceeded`);
/// 5. the commit bucket of the mailbox (`CommitRate`, checked by [`decide_verified`]), then
///    the write that stores the record and, on a token node, spends the token.
///
/// The token is looked at only on a token node and only for a new id, so a replace and a
/// repeat never spend one.
fn admit_new(
    admission: &Admission,
    reads: &mut impl DecisionReads,
) -> Result<Decision, StoreError> {
    let (max_mailboxes, spend) = match admission.policy {
        AdmissionPolicy::Closed => return Ok(Decision::Refuse(RegisterRefusal::Closed)),
        AdmissionPolicy::Token { max_mailboxes } => {
            let Some(token) = admission.token else {
                return Ok(Decision::Refuse(RegisterRefusal::Closed));
            };
            if !reads.token_admits(&token, admission.now_ms)? {
                return Ok(Decision::Refuse(RegisterRefusal::Closed));
            }
            (max_mailboxes, Some(token))
        }
        AdmissionPolicy::Open { max_mailboxes, .. } => (max_mailboxes, None),
    };
    if reads.count_registered()? >= max_mailboxes.get() {
        return Ok(Decision::Refuse(RegisterRefusal::QuotaExceeded));
    }
    if let AdmissionPolicy::Open {
        max_mailboxes,
        prefix_divisor,
    } = admission.policy
        && !reads.share_has_room(
            admission.source,
            &share_caps_of(max_mailboxes, prefix_divisor),
        )
    {
        return Ok(Decision::Refuse(RegisterRefusal::QuotaExceeded));
    }
    Ok(Decision::Insert { spend })
}

/// What `decide_verified` means for the caller of the port.
pub(crate) const fn outcome_of(decision: Decision) -> RegisterOutcome {
    match decision {
        Decision::Insert { .. } => RegisterOutcome::Registered,
        Decision::Replace => RegisterOutcome::Updated,
        Decision::Keep => RegisterOutcome::AlreadyRegistered,
        Decision::Refuse(refusal) => RegisterOutcome::Refused(refusal),
    }
}

/// Port: the registration record of each mailbox and the floor behind it.
pub trait MailboxRegistry: Send + Sync {
    /// Applies the accept rule of ADR 0021 section 2.3 to `record`, a record a
    /// client submitted, and stores it when it passes. The signature is checked
    /// first, before the adapter takes any lock; the decision that stores the
    /// record, the quota count, the share of the source key and the spend of
    /// the admission token are one atomic step, so concurrent callers cannot
    /// store two records of one version, overshoot the quota or spend a token
    /// twice.
    ///
    /// # Errors
    /// [`StoreError`] when the backend fails; nothing was changed.
    fn register(
        &self,
        record: &MailboxRegistration,
        admission: Admission,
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
    /// so the node status can report `registered/max`.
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
    /// The admission tokens held, by hash, with their expiry in milliseconds.
    tokens: HashMap<AdmissionTokenHash, u64>,
    share: PrefixShare,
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

/// What the accept rule reads from the in-memory registry: the maps of the
/// state, with the record being decided.
struct MemoryReads<'a> {
    state: &'a mut MemoryState,
    signed: &'a SignedRecord,
}

impl DecisionReads for MemoryReads<'_> {
    fn count_registered(&mut self) -> Result<u64, StoreError> {
        Ok(self.state.records.len() as u64)
    }

    fn token_admits(
        &mut self,
        token: &AdmissionTokenHash,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        Ok(self
            .state
            .tokens
            .get(token)
            .is_some_and(|expires_at_ms| *expires_at_ms > now_ms))
    }

    fn share_has_room(&self, source: Option<SourceKeys>, caps: &LevelCaps) -> bool {
        self.state.share.has_room(source, caps)
    }

    fn has_commit_token(&mut self) -> bool {
        self.state.commits.has_token(
            self.signed.mailbox_id(),
            self.signed.record().version(),
            commit_clock(),
        )
    }
}

impl MemoryMailboxRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds an admission token (its hash) that is good until `expires_at_ms`,
    /// as the issuing command of the node does in its file.
    pub fn add_token(&self, token: AdmissionTokenHash, expires_at_ms: u64) {
        self.state().tokens.insert(token, expires_at_ms);
    }

    /// Takes a token away, as `revoke` does; whether it was held.
    pub fn revoke_token(&self, token: &AdmissionTokenHash) -> bool {
        self.state().tokens.remove(token).is_some()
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
        admission: Admission,
    ) -> Result<RegisterOutcome, StoreError> {
        let signed = match verify_before_lock(record) {
            Ok(signed) => signed,
            Err(refusal) => return Ok(refusal),
        };
        let mut guard = self.state();
        let mailbox_id = *signed.mailbox_id();
        let floor = guard.floor(&mailbox_id);
        let decision = decide_verified(
            signed.verified(),
            &floor,
            &admission,
            &mut MemoryReads {
                state: &mut guard,
                signed: &signed,
            },
        )?;
        let version = signed.record().version();
        match decision {
            Decision::Insert { spend } => {
                if let Some(token) = spend {
                    guard.tokens.remove(&token);
                }
                if matches!(admission.policy, AdmissionPolicy::Open { .. }) {
                    guard.share.charge(admission.source, mailbox_id);
                }
            }
            Decision::Refuse(RegisterRefusal::CommitRate) => {
                guard.commits.mark_refused(&mailbox_id, version);
            }
            Decision::Replace | Decision::Keep | Decision::Refuse(_) => {}
        }
        if matches!(decision, Decision::Insert { .. } | Decision::Replace) {
            guard.tombstones.remove(&mailbox_id);
            guard.records.insert(mailbox_id, *signed.record());
            guard.commits.charge(&mailbox_id, commit_clock());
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
        state.share.release(mailbox_id);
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
