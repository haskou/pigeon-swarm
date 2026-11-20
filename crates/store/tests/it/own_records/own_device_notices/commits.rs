// SPDX-License-Identifier: AGPL-3.0-only
//! Committing a transition: load after a restart, stale reads, rollback, answers, the cap and malformed records.

use super::support::{
    NOTICES_RECORD, OBSERVED_SET_RECORD, Owner, RAISED_AT, commit, new_key, set_of,
};
use crate::own_records::support::Profile;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::error::{OwnDeviceError, OwnRecordError, StoreError};
use pigeon_store::own_device_notices::{
    ChangeId, answer, commit_in, load_observed_set, notices, pending_notices,
};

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
