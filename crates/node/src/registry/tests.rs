// SPDX-License-Identifier: AGPL-3.0-only
//! The registry contract (ADR 0021 section 2.3), with real mailbox keys, real
//! write keys and real `XEdDSA` signatures. Every adapter runs the same
//! functions; this file also holds the helpers that other test modules use to
//! make records.

use std::{num::NonZeroU64, time::Duration};

use libp2p::PeerId;
use pigeon_crypto::{
    error::MailboxRegistrationError,
    mailbox_key::MailboxKey,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_proto::challenge::ChallengeNonce;

use super::*;
use crate::registration::rate::advance_clock;

/// The owner device of one mailbox: it holds `MK` and signs records.
pub(crate) struct Owner {
    mailbox_key: MailboxKey,
}

/// A fresh write public key, as a rotation would make.
pub(crate) fn fresh_write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

impl Owner {
    /// A new mailbox key.
    pub(crate) fn new() -> Self {
        Self {
            mailbox_key: MailboxKey::generate_for_tests().unwrap(),
        }
    }

    /// The mailbox id derived from the key.
    pub(crate) fn id(&self) -> MailboxId {
        self.mailbox_key.public_key().unwrap().mailbox_id()
    }

    /// A record at `version` for a fresh write key. Signatures are randomized,
    /// so two calls with one version are different bytes.
    pub(crate) fn record(&self, version: u64) -> MailboxRegistration {
        self.record_for(version, &fresh_write_public_key())
    }

    /// The read proof of `ADR 0021 section 2.4` for the node `node_peer` and
    /// the challenge `nonce`, as the owner device signs it.
    pub(crate) fn read_proof(&self, node_peer: &PeerId, nonce: &ChallengeNonce) -> [u8; 64] {
        *MailboxReadProof::sign(&self.mailbox_key, &node_peer.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    }

    /// A record at `version` for the given write key.
    pub(crate) fn record_for(
        &self,
        version: u64,
        write_public_key: &MailboxWritePublicKey,
    ) -> MailboxRegistration {
        MailboxRegistration::sign(&self.mailbox_key, version, write_public_key).unwrap()
    }
}

pub(crate) fn closed() -> AdmissionPolicy {
    AdmissionPolicy::Closed
}

pub(crate) fn open(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

fn refused(error: MailboxRegistrationError) -> RegisterOutcome {
    RegisterOutcome::Refused(RegisterRefusal::Record(error))
}

/// A record whose fields are the given record's, but whose write key is
/// swapped: the signature no longer covers it.
fn with_swapped_write_key(record: &MailboxRegistration) -> MailboxRegistration {
    MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version(),
        &fresh_write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .unwrap()
}

/// A new record is stored, read back and counted; the same bytes again change
/// nothing.
pub(crate) fn registers_and_repeats(registry: &dyn MailboxRegistry) {
    let owner = Owner::new();
    let record = owner.record(1);
    assert_eq!(registry.registration(&owner.id()).unwrap(), None);
    assert_eq!(registry.floor(&owner.id()).unwrap(), StoredFloor::Unset);
    assert_eq!(
        registry.register(&record, open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(record));
    assert_eq!(registry.mailbox_count().unwrap(), 1);
    assert_eq!(
        registry.register(&record, open(10)).unwrap(),
        RegisterOutcome::AlreadyRegistered
    );
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

/// Versions only go up, and an equal version is accepted only with identical
/// bytes.
pub(crate) fn versions_only_go_up(registry: &dyn MailboxRegistry) {
    let owner = Owner::new();
    let first = owner.record(5);
    registry.register(&first, open(10)).unwrap();

    let same_version_other_signature = owner.record_for(5, first.write_public_key());
    assert_ne!(
        same_version_other_signature.content_bytes(),
        first.content_bytes(),
        "XEdDSA signatures are randomized"
    );
    for other_bytes in [same_version_other_signature, owner.record(5)] {
        assert_eq!(
            registry.register(&other_bytes, open(10)).unwrap(),
            refused(MailboxRegistrationError::SameVersionOtherBytes)
        );
    }
    for lower in [0, 4] {
        assert_eq!(
            registry.register(&owner.record(lower), open(10)).unwrap(),
            refused(MailboxRegistrationError::VersionNotAboveFloor)
        );
    }
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(first));

    let second = owner.record(6);
    assert_eq!(
        registry.register(&second, open(10)).unwrap(),
        RegisterOutcome::Updated
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(second));
    // The rotated-away record is now below the floor, its own bytes included.
    assert_eq!(
        registry.register(&first, open(10)).unwrap(),
        refused(MailboxRegistrationError::VersionNotAboveFloor)
    );
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

/// A record that does not verify stores nothing, for a new id and a held one.
pub(crate) fn a_bad_signature_stores_nothing(registry: &dyn MailboxRegistry) {
    let stranger = Owner::new();
    let forged = with_swapped_write_key(&stranger.record(1));
    assert_eq!(
        registry.register(&forged, open(10)).unwrap(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
    assert_eq!(registry.registration(&stranger.id()).unwrap(), None);
    assert_eq!(registry.mailbox_count().unwrap(), 0);

    let owner = Owner::new();
    let held = owner.record(1);
    registry.register(&held, open(10)).unwrap();
    let forged_update = with_swapped_write_key(&owner.record(2));
    assert_eq!(
        registry.register(&forged_update, open(10)).unwrap(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(held));
}

/// The floor outlives the registration: after a removal even the removed
/// record's own bytes are refused, and only a higher version registers again.
pub(crate) fn a_tombstone_outlives_the_removal(registry: &dyn MailboxRegistry) {
    let owner = Owner::new();
    let original = owner.record(3);
    registry.register(&original, open(10)).unwrap();

    assert!(registry.remove(&owner.id()).unwrap());
    assert_eq!(registry.registration(&owner.id()).unwrap(), None);
    assert_eq!(registry.mailbox_count().unwrap(), 0);
    assert_eq!(
        registry.floor(&owner.id()).unwrap(),
        StoredFloor::Tombstone { highest_version: 3 }
    );

    // The original bytes at the tombstone's version are refused too: no bytes
    // remain to be idempotent against, so the owner rotates to version + 1.
    assert_eq!(
        registry.register(&original, open(10)).unwrap(),
        refused(MailboxRegistrationError::VersionNotAboveFloor)
    );
    for replayed in [owner.record(3), owner.record(2), owner.record(0)] {
        assert_eq!(
            registry.register(&replayed, open(10)).unwrap(),
            refused(MailboxRegistrationError::VersionNotAboveFloor)
        );
    }
    assert_eq!(registry.registration(&owner.id()).unwrap(), None);

    let next = owner.record(4);
    assert_eq!(
        registry.register(&next, open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(next));
    assert_eq!(
        registry.floor(&owner.id()).unwrap(),
        StoredFloor::Held(next)
    );
    assert_eq!(registry.mailbox_count().unwrap(), 1);
}

/// Removing is exact: an unknown mailbox has nothing to remove, a second
/// removal changes nothing, and the tombstone keeps the highest version.
pub(crate) fn removal_is_exact(registry: &dyn MailboxRegistry) {
    let owner = Owner::new();
    assert!(!registry.remove(&owner.id()).unwrap());
    assert_eq!(registry.floor(&owner.id()).unwrap(), StoredFloor::Unset);

    registry.register(&owner.record(1), open(10)).unwrap();
    registry.register(&owner.record(9), open(10)).unwrap();
    assert!(registry.remove(&owner.id()).unwrap());
    assert!(!registry.remove(&owner.id()).unwrap());
    assert_eq!(
        registry.floor(&owner.id()).unwrap(),
        StoredFloor::Tombstone { highest_version: 9 }
    );
}

/// A node that is closed admits no new mailbox but still takes a new version
/// of one it holds.
pub(crate) fn closed_admission_refuses_only_new_mailboxes(registry: &dyn MailboxRegistry) {
    let owner = Owner::new();
    assert_eq!(
        registry.register(&owner.record(1), closed()).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::Closed)
    );
    assert_eq!(registry.mailbox_count().unwrap(), 0);
    assert_eq!(registry.floor(&owner.id()).unwrap(), StoredFloor::Unset);

    registry.register(&owner.record(1), open(10)).unwrap();
    let update = owner.record(2);
    assert_eq!(
        registry.register(&update, closed()).unwrap(),
        RegisterOutcome::Updated
    );
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(update));
}

/// A full registry refuses a new mailbox and removes nothing, never refuses
/// a new version of a held one, and counts a tombstoned id as new again.
pub(crate) fn the_quota_covers_new_mailboxes_only(registry: &dyn MailboxRegistry) {
    let (first, second, third) = (Owner::new(), Owner::new(), Owner::new());
    let first_record = first.record(1);
    assert_eq!(
        registry.register(&first_record, open(2)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(
        registry.register(&second.record(1), open(2)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(
        registry.register(&third.record(1), open(2)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(registry.registration(&third.id()).unwrap(), None);
    assert_eq!(
        registry.registration(&first.id()).unwrap(),
        Some(first_record)
    );
    assert_eq!(registry.mailbox_count().unwrap(), 2);

    // The same record again and a new version are not new mailboxes.
    assert_eq!(
        registry.register(&first_record, open(2)).unwrap(),
        RegisterOutcome::AlreadyRegistered
    );
    assert_eq!(
        registry.register(&first.record(2), open(2)).unwrap(),
        RegisterOutcome::Updated
    );

    // A larger quota admits it.
    assert_eq!(
        registry.register(&third.record(1), open(3)).unwrap(),
        RegisterOutcome::Registered
    );

    // A removed mailbox is new again: at the quota it is refused and its
    // tombstone stays.
    assert!(registry.remove(&first.id()).unwrap());
    let refill = Owner::new();
    registry.register(&refill.record(1), open(3)).unwrap();
    assert_eq!(
        registry.register(&first.record(3), open(3)).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(
        registry.floor(&first.id()).unwrap(),
        StoredFloor::Tombstone { highest_version: 2 }
    );
}

/// Mailboxes do not affect each other.
pub(crate) fn mailboxes_are_independent(registry: &dyn MailboxRegistry) {
    let (first, second) = (Owner::new(), Owner::new());
    let first_record = first.record(7);
    registry.register(&first_record, open(10)).unwrap();
    // A low version is fine for another mailbox.
    let second_record = second.record(1);
    assert_eq!(
        registry.register(&second_record, open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(
        registry.registration(&first.id()).unwrap(),
        Some(first_record)
    );
    assert_eq!(
        registry.registration(&second.id()).unwrap(),
        Some(second_record)
    );
    assert!(registry.remove(&first.id()).unwrap());
    assert_eq!(
        registry.registration(&second.id()).unwrap(),
        Some(second_record)
    );
    assert_eq!(
        registry.floor(&second.id()).unwrap(),
        StoredFloor::Held(second_record)
    );
}

/// A new version and a repeat leave the count of registered mailboxes as it was,
/// an insert adds one, a removal that deleted a row takes one, and a removal of
/// an id that is not registered changes nothing (PS-1105, case C19).
pub(crate) fn only_an_insert_and_a_removal_change_the_count(registry: &dyn MailboxRegistry) {
    let (first, second) = (Owner::new(), Owner::new());
    registry.register(&first.record(1), open(10)).unwrap();
    registry.register(&second.record(1), open(10)).unwrap();
    assert_eq!(registry.mailbox_count().unwrap(), 2);

    let replacement = first.record(2);
    assert_eq!(
        registry.register(&replacement, open(10)).unwrap(),
        RegisterOutcome::Updated
    );
    assert_eq!(registry.mailbox_count().unwrap(), 2, "a replace");
    assert_eq!(
        registry.register(&replacement, open(10)).unwrap(),
        RegisterOutcome::AlreadyRegistered
    );
    assert_eq!(registry.mailbox_count().unwrap(), 2, "a keep");

    assert!(!registry.remove(&Owner::new().id()).unwrap());
    assert_eq!(registry.mailbox_count().unwrap(), 2, "an unknown id");
    assert!(registry.remove(&first.id()).unwrap());
    assert_eq!(registry.mailbox_count().unwrap(), 1, "a removal");
    assert!(!registry.remove(&first.id()).unwrap());
    assert_eq!(registry.mailbox_count().unwrap(), 1, "a second removal");
    assert_eq!(
        registry.register(&first.record(3), open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    assert_eq!(registry.mailbox_count().unwrap(), 2, "an insert again");
}

/// Runs the whole contract, each part on its own fresh registry.
pub(crate) fn contract(fresh: impl Fn() -> Box<dyn MailboxRegistry>) {
    registers_and_repeats(&*fresh());
    versions_only_go_up(&*fresh());
    a_bad_signature_stores_nothing(&*fresh());
    a_tombstone_outlives_the_removal(&*fresh());
    removal_is_exact(&*fresh());
    closed_admission_refuses_only_new_mailboxes(&*fresh());
    the_quota_covers_new_mailboxes_only(&*fresh());
    mailboxes_are_independent(&*fresh());
    only_an_insert_and_a_removal_change_the_count(&*fresh());
}

/// The commit bound of one mailbox (PS-1105, case C15), in the order of the
/// holder: an insert is accepted and charged; a thousand repeats of the held
/// record, a thousand records of an older version and a thousand bad signatures
/// charge nothing; fifteen replaces are all accepted (sixteen commits, the
/// burst); then the next new version is `CommitRate`, with no write transaction.
/// An empty bucket changes no other answer (the tail), and another mailbox is
/// unaffected.
///
/// `while_writes_are_blocked` runs its body while a second connection holds the
/// write lock, if the adapter has one: a `CommitRate` that opened a write
/// transaction would wait for it and fail with a store error. The whole test
/// runs in well under a minute, so a refill (one commit a minute) can only fail
/// it, never pass it.
pub(crate) fn a_commit_bound_charges_accepted_commits_only(
    registry: &dyn MailboxRegistry,
    while_writes_are_blocked: &dyn Fn(&mut dyn FnMut()),
) {
    let owner = Owner::new();
    let held = owner.record(5);
    assert_eq!(
        registry.register(&held, open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    for _ in 0..1_000 {
        assert_eq!(
            registry.register(&held, open(10)).unwrap(),
            RegisterOutcome::AlreadyRegistered
        );
    }
    for _ in 0..1_000 {
        assert_eq!(
            registry.register(&owner.record(4), open(10)).unwrap(),
            refused(MailboxRegistrationError::VersionNotAboveFloor)
        );
    }
    let forged = with_swapped_write_key(&held);
    for _ in 0..1_000 {
        assert_eq!(
            registry.register(&forged, open(10)).unwrap(),
            refused(MailboxRegistrationError::InvalidSignature)
        );
    }
    let mut last = held;
    for version in 6..=20 {
        last = owner.record(version);
        assert_eq!(
            registry.register(&last, open(10)).unwrap(),
            RegisterOutcome::Updated,
            "replace {version} is commit {} of 16",
            version - 4
        );
    }

    while_writes_are_blocked(&mut || {
        assert_eq!(
            registry.register(&owner.record(21), open(10)).unwrap(),
            RegisterOutcome::Refused(RegisterRefusal::CommitRate)
        );
    });
    assert_eq!(registry.registration(&owner.id()).unwrap(), Some(last));

    // An empty bucket changes no other answer.
    assert_eq!(
        registry.register(&last, open(10)).unwrap(),
        RegisterOutcome::AlreadyRegistered
    );
    assert_eq!(
        registry.register(&owner.record(19), open(10)).unwrap(),
        refused(MailboxRegistrationError::VersionNotAboveFloor)
    );
    assert_eq!(
        registry
            .register(&with_swapped_write_key(&last), open(10))
            .unwrap(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
    assert_eq!(
        registry
            .register(&Owner::new().record(1), open(10))
            .unwrap(),
        RegisterOutcome::Registered,
        "another mailbox has its own bucket"
    );
}

/// Replays of older signed versions cannot hold back the newest one (the mark
/// of the bucket, finding of the review of PS-1105, case C22). The node holds
/// version 1 and lags: another party holds the versions 2 to 20 of the same
/// mailbox, each a valid new version here. Sixteen of them drain the bucket;
/// the newest is refused `CommitRate`. At the refill a lower version is refused
/// `CommitRate` too, with the token still there, so the newest then takes it.
/// The clock moves by `advance_clock`, a test seam of the bucket module, so the
/// refill needs no sleep.
pub(crate) fn a_replay_of_older_versions_cannot_hold_back_the_newest(
    registry: &dyn MailboxRegistry,
) {
    let owner = Owner::new();
    let versions: Vec<MailboxRegistration> =
        (1..=20).map(|version| owner.record(version)).collect();
    let commit_rate = RegisterOutcome::Refused(RegisterRefusal::CommitRate);
    assert_eq!(
        registry.register(&versions[0], open(10)).unwrap(),
        RegisterOutcome::Registered
    );
    // Versions 2 to 16 are the other fifteen commits of the burst.
    for record in &versions[1..16] {
        assert_eq!(
            registry.register(record, open(10)).unwrap(),
            RegisterOutcome::Updated,
            "version {}",
            record.version()
        );
    }
    assert_eq!(
        registry.register(&versions[19], open(10)).unwrap(),
        commit_rate,
        "the newest version meets an empty bucket"
    );

    advance_clock(Duration::from_mins(1));
    // A token is there now, and a replay of an older version must not take it.
    for _ in 0..3 {
        assert_eq!(
            registry.register(&versions[16], open(10)).unwrap(),
            commit_rate,
            "version 17 is below the version refused before"
        );
    }
    assert_eq!(
        registry.register(&versions[19], open(10)).unwrap(),
        RegisterOutcome::Updated,
        "the newest version takes the refilled token"
    );
    assert_eq!(
        registry.registration(&owner.id()).unwrap(),
        Some(versions[19])
    );
}

#[test]
fn the_memory_registry_meets_the_contract() {
    contract(|| Box::new(MemoryMailboxRegistry::new()));
}

/// `decide_verified` on a record whose signature verifies, with a count that
/// records how often it is asked, and a commit bucket that always has a token.
fn decide_counting(
    record: &MailboxRegistration,
    floor: &StoredFloor,
    registered: u64,
    admission: AdmissionPolicy,
) -> (Decision, usize) {
    let calls = std::cell::Cell::new(0_usize);
    let verified = record.verify_signature().unwrap();
    let decision = decide_verified(
        &verified,
        floor,
        || {
            calls.set(calls.get() + 1);
            Ok(registered)
        },
        admission,
        || true,
    )
    .unwrap();
    (decision, calls.get())
}

#[test]
fn a_record_for_a_held_id_is_never_a_quota_question() {
    // `decide_verified` on its own: at the quota, a new version of a held record is
    // replaced and a new id is refused.
    let owner = Owner::new();
    let held = owner.record(1);
    let update = owner.record(2);
    let limit = open(1);
    assert_eq!(
        decide_counting(&update, &StoredFloor::Held(held), 1, limit).0,
        Decision::Replace
    );
    assert_eq!(
        decide_counting(&update, &StoredFloor::Unset, 1, limit).0,
        Decision::Refuse(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(
        decide_counting(&update, &StoredFloor::Unset, 0, limit).0,
        Decision::Insert
    );
}

#[test]
fn the_signature_is_checked_before_admission() {
    // A forged record on a closed node reads as a bad record, not as "closed":
    // the order of ADR 0021 section 2.3.
    let forged = with_swapped_write_key(&Owner::new().record(1));
    assert_eq!(
        MemoryMailboxRegistry::new()
            .register(&forged, closed())
            .unwrap(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_forged_record_below_the_floor_is_refused_for_its_signature() {
    // Signature first: a record that fails both checks reads as a bad
    // signature; the floor of the held record is not even read.
    let owner = Owner::new();
    let registry = MemoryMailboxRegistry::new();
    registry.register(&owner.record(3), open(5)).unwrap();
    let forged = with_swapped_write_key(&owner.record(2));
    assert_eq!(
        registry.register(&forged, open(5)).unwrap(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_valid_record_passes_the_signature_step_with_its_mailbox_id() {
    let owner = Owner::new();
    let record = owner.record(1);
    let signed = verify_before_lock(&record).unwrap();
    assert_eq!(*signed.mailbox_id(), owner.id());
    assert_eq!(*signed.record(), record);
}

#[test]
fn a_floor_of_another_mailbox_is_refused_not_compared() {
    let (one, other) = (Owner::new(), Owner::new());
    assert_eq!(
        decide_counting(
            &one.record(2),
            &StoredFloor::Held(other.record(1)),
            1,
            open(5)
        )
        .0,
        Decision::Refuse(RegisterRefusal::Record(
            MailboxRegistrationError::FloorOfAnotherMailbox
        ))
    );
}

/// A forged record never reaches the floor or the count: the signature step
/// refuses it first, so no refusal has a term that grows with the number of
/// mailboxes (ADR 0021 section 2.14).
#[test]
fn a_forged_record_is_refused_before_the_floor_and_the_count() {
    let forged = with_swapped_write_key(&Owner::new().record(1));
    assert_eq!(
        verify_before_lock(&forged).unwrap_err(),
        refused(MailboxRegistrationError::InvalidSignature)
    );
}

#[test]
fn a_record_not_above_the_floor_is_refused_without_counting_the_mailboxes() {
    let owner = Owner::new();
    let held = owner.record(3);
    let (decision, calls) = decide_counting(&owner.record(2), &StoredFloor::Held(held), 0, open(5));
    assert_eq!(
        decision,
        Decision::Refuse(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert_eq!(calls, 0);

    let (decision, calls) = decide_counting(
        &held,
        &StoredFloor::Tombstone { highest_version: 3 },
        0,
        open(5),
    );
    assert_eq!(
        decision,
        Decision::Refuse(RegisterRefusal::Record(
            MailboxRegistrationError::VersionNotAboveFloor
        ))
    );
    assert_eq!(calls, 0);
}

#[test]
fn an_equal_version_with_other_bytes_is_refused_without_counting_the_mailboxes() {
    let owner = Owner::new();
    let held = owner.record(3);
    let (decision, calls) = decide_counting(&owner.record(3), &StoredFloor::Held(held), 0, open(5));
    assert_eq!(
        decision,
        Decision::Refuse(RegisterRefusal::Record(
            MailboxRegistrationError::SameVersionOtherBytes
        ))
    );
    assert_eq!(calls, 0);
}

#[test]
fn a_repeat_and_a_new_version_of_a_held_record_do_not_count_the_mailboxes() {
    let owner = Owner::new();
    let held = owner.record(1);
    let (decision, calls) = decide_counting(&held, &StoredFloor::Held(held), 0, open(5));
    assert_eq!((decision, calls), (Decision::Keep, 0));
    let (decision, calls) = decide_counting(&owner.record(2), &StoredFloor::Held(held), 0, open(5));
    assert_eq!((decision, calls), (Decision::Replace, 0));
}

#[test]
fn a_closed_node_refuses_a_valid_new_mailbox_without_counting_the_mailboxes() {
    let (decision, calls) =
        decide_counting(&Owner::new().record(1), &StoredFloor::Unset, 0, closed());
    assert_eq!(
        (decision, calls),
        (Decision::Refuse(RegisterRefusal::Closed), 0)
    );
}

#[test]
fn a_valid_new_mailbox_under_an_open_node_counts_the_mailboxes_exactly_once() {
    let record = Owner::new().record(1);
    for floor in [
        StoredFloor::Unset,
        StoredFloor::Tombstone { highest_version: 0 },
    ] {
        let (decision, calls) = decide_counting(&record, &floor, 0, open(5));
        assert_eq!((decision, calls), (Decision::Insert, 1));
    }
}

#[test]
fn a_failing_count_is_an_error_not_an_admission() {
    let record = Owner::new().record(1);
    let verified = record.verify_signature().unwrap();
    let result = decide_verified(
        &verified,
        &StoredFloor::Unset,
        || Err(rusqlite::Error::InvalidQuery.into()),
        open(5),
        || true,
    );
    assert!(result.is_err());
}

#[test]
fn a_record_refused_for_the_quota_pays_the_count_once() {
    // The quota refusal is the one refusal that asks for the count (the adapter
    // keeps it, ADR 0021 section 2.14): it is asked exactly once and decides it.
    let (decision, calls) =
        decide_counting(&Owner::new().record(1), &StoredFloor::Unset, 5, open(5));
    assert_eq!(
        (decision, calls),
        (Decision::Refuse(RegisterRefusal::QuotaExceeded), 1)
    );
}

#[test]
fn the_memory_registry_does_not_let_a_replay_hold_back_the_newest_version() {
    a_replay_of_older_versions_cannot_hold_back_the_newest(&MemoryMailboxRegistry::new());
}

#[test]
fn the_memory_registry_bounds_the_commits_of_one_mailbox() {
    a_commit_bound_charges_accepted_commits_only(&MemoryMailboxRegistry::new(), &|body| body());
}

/// `decide_verified` on its own: the bucket is asked for a decision to store
/// and for nothing else, so an empty bucket changes no other answer.
fn decide_with_bucket(
    record: &MailboxRegistration,
    floor: &StoredFloor,
    admission: AdmissionPolicy,
) -> (Decision, usize) {
    let asked = std::cell::Cell::new(0_usize);
    let verified = record.verify_signature().unwrap();
    let decision = decide_verified(
        &verified,
        floor,
        || Ok(0),
        admission,
        || {
            asked.set(asked.get() + 1);
            false
        },
    )
    .unwrap();
    (decision, asked.get())
}

#[test]
fn an_empty_bucket_refuses_an_insert_and_a_replace_as_commit_rate() {
    let owner = Owner::new();
    let held = owner.record(1);
    let limited = Decision::Refuse(RegisterRefusal::CommitRate);
    assert_eq!(
        decide_with_bucket(&owner.record(2), &StoredFloor::Held(held), open(5)),
        (limited, 1)
    );
    assert_eq!(
        decide_with_bucket(&owner.record(2), &StoredFloor::Unset, open(5)),
        (limited, 1)
    );
}

#[test]
fn the_bucket_is_not_asked_for_a_repeat_a_refusal_or_a_closed_node() {
    let owner = Owner::new();
    let held = owner.record(3);
    // A repeat, a version below the floor, a closed node and a full quota.
    assert_eq!(
        decide_with_bucket(&held, &StoredFloor::Held(held), open(5)),
        (Decision::Keep, 0)
    );
    let (decision, asked) = decide_with_bucket(&owner.record(2), &StoredFloor::Held(held), open(5));
    assert!(matches!(
        decision,
        Decision::Refuse(RegisterRefusal::Record(_))
    ));
    assert_eq!(asked, 0);
    assert_eq!(
        decide_with_bucket(&owner.record(4), &StoredFloor::Unset, closed()),
        (Decision::Refuse(RegisterRefusal::Closed), 0)
    );
    let verified = owner.record(4).verify_signature().unwrap();
    let asked = std::cell::Cell::new(0_usize);
    let decision = decide_verified(
        &verified,
        &StoredFloor::Unset,
        || Ok(5),
        open(5),
        || {
            asked.set(asked.get() + 1);
            false
        },
    )
    .unwrap();
    assert_eq!(
        (decision, asked.get()),
        (Decision::Refuse(RegisterRefusal::QuotaExceeded), 0)
    );
}
