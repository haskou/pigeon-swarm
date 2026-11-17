// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice records (ADR 0027, card PS-803) in a real profile
//! database: the observed set and the notices load back after a restart, a
//! commit is a compare-and-swap on the transition's starting point and joins
//! the caller's transaction, the single `ObservationFull` record is reset and
//! never duplicated, an answer is the only way out of `pending`, and a
//! malformed record is refused and never overwritten.
//!
//! This module is part of the `own_records` test binary so that it shares its
//! real `SQLCipher` profile (Argon2id at 256 MiB) and its nextest group. The
//! transitions come from the real observation step of `pigeon-crypto`, over
//! lists signed with real `XEdDSA` and ML-DSA-87 identity keys and real device
//! keys; no doubles.

use std::cell::RefCell;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedSet;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::error::{OwnDeviceError, OwnRecordError, StoreError};
use pigeon_store::own_device_notices::{
    ChangeId, answer, commit, commit_in, load_observed_set, load_own_anchor, notices,
    pending_notices,
};

use super::Profile;

/// The names the store keeps the records under; pinned here so a rename is
/// a visible format change.
const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";
const NOTICES_RECORD: &str = "own.device_list_notices.v1";
const ANCHOR_RECORD: &str = "own.observation_anchor.v1";
/// A local time, for display only.
const RAISED_AT: u64 = 1_700_000_000;

/// The owner's account (real identity keys from a test seed), this device's
/// own key and the anchor of its last baseline.
struct Owner {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
    own: DeviceAuthPublicKey,
    anchor: RefCell<Option<OwnDeviceAnchor>>,
}

impl Owner {
    fn new() -> Self {
        let seed = Seed::from_provisioning(
            b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        )
        .expect("canonical test seed");
        Self {
            identity: seed.identity().expect("identity"),
            identity_pq: seed.identity_pq().expect("pq identity"),
            own: new_key(),
            anchor: RefCell::new(None),
        }
    }

    fn keys(&self) -> AccountKeys {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .keys()
            .clone()
    }

    fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        RecordSigner::new(&self.identity, &self.identity_pq)
            .expect("signer")
            .device_list(version, devices)
            .expect("signed")
    }

    fn verified(&self, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(&self.list(version, devices), &self.keys(), None)
            .expect("verifies")
    }

    /// The account creation baseline of `devices` (T empty).
    fn baseline(&self, devices: &DeviceSet) -> ObservedTransition {
        let transition =
            ObservedTransition::account_creation(&self.verified(1, devices), &self.own)
                .expect("baseline");
        self.anchor.replace(Some(transition.anchor().clone()));
        transition
    }

    /// The recovery baseline of `devices` (T = its revoked keys larger than
    /// the own key).
    fn recovered(&self, devices: &DeviceSet) -> ObservedTransition {
        let transition =
            ObservedTransition::recovery(&self.verified(1, devices), &self.own).expect("baseline");
        self.anchor.replace(Some(transition.anchor().clone()));
        transition
    }

    fn anchor(&self) -> OwnDeviceAnchor {
        self.anchor.borrow().clone().expect("a baseline was taken")
    }

    fn observe(
        &self,
        version: u64,
        devices: &DeviceSet,
        observed: &ObservedSet,
    ) -> ObservedTransition {
        ObservedTransition::observe_received(
            &self.list(version, devices),
            &self.keys(),
            observed,
            &self.anchor(),
        )
        .expect("observed")
    }

    fn account_set(&self, database: &pigeon_store::database::Database) -> ObservedSet {
        load_observed_set(database, self.keys().account_id()).expect("loads")
    }
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// A set built by the owner's own operations: each `(id, key, revoked)` is
/// added and, if revoked, revoked at once.
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(id(*number), *key).expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}

#[test]
fn a_committed_transition_and_its_notices_load_back_after_a_restart() {
    let mut profile = Profile::new();
    let owner = Owner::new();
    let sibling = new_key();
    let start = set_of(&[(1, owner.own, false), (2, sibling, false)]);
    assert!(owner.account_set(&profile.database).is_empty());
    let baseline = owner.baseline(&start);
    assert_eq!(commit(&profile.database, &baseline, RAISED_AT), Ok(None));
    let added = new_key();
    let transition = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, sibling, true), (3, added, false)]),
        baseline.observed(),
    );
    let change = commit(&profile.database, &transition, RAISED_AT).expect("committed");
    assert_eq!(change, Some(ChangeId::new(1)));
    profile.restart();
    assert_eq!(&owner.account_set(&profile.database), transition.observed());
    let pending = pending_notices(&profile.database).expect("pending");
    let kinds: Vec<_> = pending
        .iter()
        .map(|stored| stored.notice().kind())
        .collect();
    let mut expected = vec![
        OwnDeviceNoticeKind::SiblingRemoved,
        OwnDeviceNoticeKind::DeviceAdded,
    ];
    if added.serialize() < sibling.serialize() {
        expected.reverse();
    }
    assert_eq!(kinds, expected);
    assert!(
        pending
            .iter()
            .all(|stored| stored.change_id() == ChangeId::new(1)
                && stored.list_version() == 2
                && stored.raised_at_unix_seconds() == RAISED_AT
                && stored.answer() == NoticeAnswerState::Pending)
    );
    // The same list again changes nothing and writes nothing.
    let replay = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, sibling, true), (3, added, false)]),
        transition.observed(),
    );
    assert!(replay.changes_nothing());
    assert_eq!(commit(&profile.database, &replay, RAISED_AT), Ok(None));
    assert_eq!(notices(&profile.database).expect("notices").len(), 2);
}

#[test]
fn a_transition_from_a_stale_read_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let owner = Owner::new();
    let start = set_of(&[(1, owner.own, false)]);
    let baseline = owner.baseline(&start);
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // A second baseline once a set exists.
    assert_eq!(
        commit(&profile.database, &owner.baseline(&start), RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
    );
    // Two paths observe from the same read; the second commit loses.
    let first = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, new_key(), false)]),
        baseline.observed(),
    );
    let second = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (3, new_key(), false)]),
        baseline.observed(),
    );
    commit(&profile.database, &first, RAISED_AT).expect("first");
    let before = (
        profile.database.get(OBSERVED_SET_RECORD).expect("read"),
        profile.database.get(NOTICES_RECORD).expect("read"),
    );
    assert_eq!(
        commit(&profile.database, &second, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
    );
    let after = (
        profile.database.get(OBSERVED_SET_RECORD).expect("read"),
        profile.database.get(NOTICES_RECORD).expect("read"),
    );
    assert_eq!(before, after);
}

#[test]
fn a_commit_inside_a_transaction_that_rolls_back_stores_nothing() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        commit_in(transaction, &baseline, RAISED_AT)?;
        // The held-list write that the same list causes fails here.
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    });
    assert_eq!(
        outcome,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    );
    assert_eq!(
        profile.database.get(OBSERVED_SET_RECORD).expect("read"),
        None
    );
    assert!(owner.account_set(&profile.database).is_empty());
}

#[test]
fn answering_a_change_moves_all_its_notices_out_of_pending_once() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let transition = owner.observe(
        2,
        &set_of(&[
            (1, owner.own, false),
            (2, new_key(), false),
            (3, new_key(), false),
        ]),
        baseline.observed(),
    );
    let change = commit(&profile.database, &transition, RAISED_AT)
        .expect("committed")
        .expect("raised");
    assert_eq!(
        answer(
            &profile.database,
            ChangeId::new(change.get() + 1),
            NoticeAnswer::Mine
        ),
        Err(StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown))
    );
    assert_eq!(
        answer(&profile.database, change, NoticeAnswer::NotMine),
        Ok(())
    );
    assert_eq!(pending_notices(&profile.database).expect("pending"), []);
    let all = notices(&profile.database).expect("notices");
    assert_eq!(all.len(), 2);
    assert!(
        all.iter()
            .all(|stored| stored.answer() == NoticeAnswerState::NotMine)
    );
    assert_eq!(
        answer(&profile.database, change, NoticeAnswer::Mine),
        Err(StoreError::OwnDevice(OwnDeviceError::NoticeChangeAnswered))
    );
    assert!(
        notices(&profile.database)
            .expect("notices")
            .iter()
            .all(|stored| stored.answer() == NoticeAnswerState::NotMine)
    );
}

#[test]
fn at_the_cap_a_higher_version_with_an_unheld_key_re_raises_the_one_observation_full_record() {
    let profile = Profile::new();
    let owner = Owner::new();
    let filler: Vec<_> = (0..MAX_DEVICE_ENTRIES - 1).map(|_| new_key()).collect();
    let mut entries = vec![(1, owner.own, false)];
    entries.extend(filler.iter().map(|key| (2, *key, true)));
    let baseline = owner.baseline(&set_of(&entries));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // A list that leaves out one filler key to make room for a key the full
    // set cannot hold.
    let with_unheld = || {
        let mut entries = vec![(1, owner.own, false)];
        entries.extend(filler.iter().skip(1).map(|key| (2, *key, true)));
        entries.push((3, new_key(), false));
        set_of(&entries)
    };
    let observed = owner.account_set(&profile.database);
    let first = owner.observe(11, &with_unheld(), &observed);
    let first_change = commit(&profile.database, &first, RAISED_AT)
        .expect("ok")
        .expect("raised");
    answer(&profile.database, first_change, NoticeAnswer::Mine).expect("answered");
    let observed = owner.account_set(&profile.database);
    assert_eq!(observed.observation_full_version(), Some(11));
    let higher = owner.observe(12, &with_unheld(), &observed);
    let higher_change = commit(&profile.database, &higher, RAISED_AT + 1)
        .expect("ok")
        .expect("raised");
    assert_ne!(higher_change, first_change);
    let all = notices(&profile.database).expect("notices");
    assert_eq!(all.len(), 1, "one record, never a second");
    let record = &all[0];
    assert_eq!(record.notice().kind(), OwnDeviceNoticeKind::ObservationFull);
    assert_eq!(record.notice().key(), None);
    assert_eq!(record.change_id(), higher_change);
    assert_eq!(record.list_version(), 12);
    assert_eq!(record.raised_at_unix_seconds(), RAISED_AT + 1);
    assert_eq!(record.answer(), NoticeAnswerState::Pending);
    assert_eq!(
        owner
            .account_set(&profile.database)
            .observation_full_version(),
        Some(12)
    );
}

#[test]
fn a_malformed_stored_record_is_refused_and_never_overwritten() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let transition = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, new_key(), false)]),
        baseline.observed(),
    );
    let mut notices_record = profile.database.get(NOTICES_RECORD).expect("read");
    assert_eq!(notices_record, None);
    profile
        .database
        .put(NOTICES_RECORD, &[0x09])
        .expect("planted");
    assert_eq!(
        notices(&profile.database),
        Err(StoreError::OwnDevice(
            OwnDeviceError::OwnDeviceNoticesMalformed
        ))
    );
    assert_eq!(
        commit(&profile.database, &transition, RAISED_AT),
        Err(StoreError::OwnDevice(
            OwnDeviceError::OwnDeviceNoticesMalformed
        ))
    );
    notices_record = profile.database.get(NOTICES_RECORD).expect("read");
    assert_eq!(
        notices_record.as_deref().map(Vec::as_slice),
        Some(&[0x09][..])
    );
    profile.database.delete(NOTICES_RECORD).expect("removed");
    let mut planted = baseline.observed().to_bytes();
    planted[0] = 0x02;
    profile
        .database
        .put(OBSERVED_SET_RECORD, &planted)
        .expect("planted");
    assert_eq!(
        load_observed_set(&profile.database, owner.keys().account_id()),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
    );
    assert_eq!(
        commit(&profile.database, &transition, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
    );
    assert_eq!(
        profile
            .database
            .get(OBSERVED_SET_RECORD)
            .expect("read")
            .as_deref(),
        Some(&planted)
    );
}

/// A larger key than `than` (byte order), or a smaller one.
fn key_ordered(than: &DeviceAuthPublicKey, larger: bool) -> DeviceAuthPublicKey {
    loop {
        let key = new_key();
        if (key.serialize() > than.serialize()) == larger {
            return key;
        }
    }
}

#[test]
fn the_anchor_is_written_with_the_first_observed_set_and_loads_back_after_a_restart() {
    let mut profile = Profile::new();
    let owner = Owner::new();
    let tombstone = key_ordered(&owner.own, true);
    let baseline = owner.recovered(&set_of(&[(1, owner.own, false), (2, tombstone, true)]));
    assert_eq!(
        load_own_anchor(&profile.database, owner.keys().account_id()),
        Ok(None)
    );
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    profile.restart();
    let anchor = load_own_anchor(&profile.database, owner.keys().account_id())
        .expect("loads")
        .expect("stored");
    assert_eq!(&anchor, baseline.anchor());
    assert_eq!(anchor.listing_id(), id(1));
    assert_eq!(anchor.baseline_tombstones(), vec![tombstone]);
    // A later commit leaves the anchor as it was.
    let transition = owner.observe(
        2,
        &set_of(&[
            (1, owner.own, false),
            (2, tombstone, true),
            (3, new_key(), false),
        ]),
        baseline.observed(),
    );
    commit(&profile.database, &transition, RAISED_AT).expect("committed");
    assert_eq!(
        profile
            .database
            .get(ANCHOR_RECORD)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(anchor.to_bytes().as_slice())
    );
}

#[test]
fn a_transition_judged_against_another_anchor_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // Another anchor that matches the stored set: the same own key with the
    // listing id 2, from a recovery baseline that was never stored.
    let other = owner.recovered(&set_of(&[(2, owner.own, false)]));
    assert_ne!(other.anchor(), baseline.anchor());
    let transition = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (3, new_key(), false)]),
        baseline.observed(),
    );
    let before = profile.database.get(OBSERVED_SET_RECORD).expect("read");
    assert_eq!(
        commit(&profile.database, &transition, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetChanged))
    );
    assert_eq!(
        profile.database.get(OBSERVED_SET_RECORD).expect("read"),
        before
    );
    assert_eq!(profile.database.get(NOTICES_RECORD).expect("read"), None);
}

#[test]
fn a_stored_anchor_that_is_malformed_or_does_not_match_the_observed_set_is_refused() {
    let profile = Profile::new();
    let owner = Owner::new();
    let (tombstone, listed) = (key_ordered(&owner.own, true), key_ordered(&owner.own, true));
    let baseline = owner.recovered(&set_of(&[
        (1, owner.own, false),
        (2, tombstone, true),
        (3, listed, false),
    ]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let account_id = *owner.keys().account_id();
    let stored = profile
        .database
        .get(ANCHOR_RECORD)
        .expect("read")
        .expect("stored");
    // L outside 1..=127; T naming a key the set holds as listed.
    let mut listing_id_zero = stored.clone();
    listing_id_zero[34] = 0;
    let mut listed_in_t = stored.clone();
    listed_in_t[37..].copy_from_slice(&listed.serialize());
    for planted in [listing_id_zero, listed_in_t] {
        profile
            .database
            .put(ANCHOR_RECORD, &planted)
            .expect("planted");
        assert_eq!(
            load_own_anchor(&profile.database, &account_id),
            Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
        );
        assert_eq!(
            load_observed_set(&profile.database, &account_id),
            Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
        );
    }
    // A set with no anchor.
    profile.database.delete(ANCHOR_RECORD).expect("removed");
    assert_eq!(
        load_own_anchor(&profile.database, &account_id),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
    );
    // An anchor with no set.
    profile
        .database
        .put(ANCHOR_RECORD, &stored)
        .expect("planted");
    profile
        .database
        .delete(OBSERVED_SET_RECORD)
        .expect("removed");
    assert_eq!(
        load_own_anchor(&profile.database, &account_id),
        Err(StoreError::OwnDevice(OwnDeviceError::ObservedSetMalformed))
    );
}

/// A notices record of `count` pending `DeviceAdded` notices of change 1, in
/// the stored layout (module documentation of `own_device_notices`).
fn planted_notices(count: u64) -> Vec<u8> {
    let key = new_key().serialize();
    let mut record = vec![0x01];
    record.extend_from_slice(&(count + 1).to_be_bytes());
    record.extend_from_slice(&2u64.to_be_bytes());
    record.extend_from_slice(&u32::try_from(count).expect("fits").to_be_bytes());
    for notice_id in 1..=count {
        record.extend_from_slice(&notice_id.to_be_bytes());
        record.extend_from_slice(&1u64.to_be_bytes());
        record.push(0x01);
        record.extend_from_slice(&2u64.to_be_bytes());
        record.extend_from_slice(&RAISED_AT.to_be_bytes());
        record.push(0x01);
        record.push(2);
        record.extend_from_slice(&key);
    }
    record
}

#[test]
fn the_store_holds_3_198_notices_and_no_more() {
    const BOUND: u64 = 3 * 1_024 + 125 + 1;
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let planted = planted_notices(BOUND - 1);
    profile
        .database
        .put(NOTICES_RECORD, &planted)
        .expect("planted");
    assert_eq!(notices(&profile.database).expect("reads").len(), 3_197);
    // Two more notices would pass the bound: refused, nothing written.
    let two = owner.observe(
        2,
        &set_of(&[
            (1, owner.own, false),
            (2, new_key(), false),
            (3, new_key(), false),
        ]),
        baseline.observed(),
    );
    assert_eq!(
        commit(&profile.database, &two, RAISED_AT),
        Err(StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesFull))
    );
    assert_eq!(
        profile
            .database
            .get(NOTICES_RECORD)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(planted.as_slice())
    );
    // One more reaches it exactly.
    let one = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, new_key(), false)]),
        baseline.observed(),
    );
    commit(&profile.database, &one, RAISED_AT).expect("committed");
    assert_eq!(
        notices(&profile.database).expect("reads").len(),
        usize::try_from(BOUND).expect("fits")
    );
}

/// The own records of a profile, for the writes below.
fn own_records_of(list_version: u64, list: &[u8]) -> pigeon_store::own_records::OwnRecords {
    pigeon_store::own_records::OwnRecords::new(
        pigeon_store::contacts::SignedRecord::new(1, b"identity doc".to_vec()).unwrap(),
        pigeon_store::contacts::SignedRecord::new(list_version, list.to_vec()).unwrap(),
    )
}

#[test]
fn a_list_is_written_only_when_its_observation_is_committed_in_the_same_transaction() {
    use pigeon_store::own_records::{Observed, replace_in};
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    let records = own_records_of(1, b"list v1");

    // Before the commit the store shows no observation of this transition.
    let early = profile
        .database
        .transaction(|writes| replace_in(writes, None, &records, Observed::List(&baseline)));
    assert_eq!(
        early,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );

    // Committed in the same transaction, the write goes through.
    let together = profile.database.transaction(|writes| {
        commit_in(writes, &baseline, RAISED_AT)?;
        replace_in(writes, None, &records, Observed::List(&baseline))
    });
    assert_eq!(together, Ok(()));
    assert!(
        pigeon_store::own_records::load(&profile.database)
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_committed_transition_of_another_list_version_does_not_prove_the_write() {
    use pigeon_store::own_records::{Observed, replace_in};
    let profile = Profile::new();
    let owner = Owner::new();
    // The baseline observed list v1; the write stores a list v2.
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));

    let result = profile.database.transaction(|writes| {
        commit_in(writes, &baseline, RAISED_AT)?;
        replace_in(
            writes,
            None,
            &own_records_of(2, b"list v2"),
            Observed::List(&baseline),
        )
    });

    assert_eq!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
    assert!(
        pigeon_store::own_records::load(&profile.database)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_write_for_a_profile_with_no_baseline_is_refused_once_an_anchor_is_stored() {
    use pigeon_store::own_records::{Observed, replace};
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).unwrap();

    let result = replace(
        &profile.database,
        None,
        &own_records_of(1, b"list v1"),
        Observed::NoBaseline,
    );

    assert_eq!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
}

#[test]
fn a_mark_only_write_cannot_change_the_list() {
    use pigeon_store::own_records::{Observed, replace};
    let profile = Profile::new();
    let first = own_records_of(1, b"list v1");
    replace(&profile.database, None, &first, Observed::NoBaseline).unwrap();

    let same = replace(&profile.database, Some(&first), &first, Observed::SameList);
    let changed = replace(
        &profile.database,
        Some(&first),
        &own_records_of(2, b"list v2"),
        Observed::SameList,
    );

    assert_eq!(same, Ok(()));
    assert_eq!(
        changed,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
}
