// SPDX-License-Identifier: AGPL-3.0-only
//! The key checks of the notices record: the open reads the layout and no key, a read checks each
//! distinct key it returns once, and no read returns a key that was not checked (ADR 0028 section
//! 2.10).

use super::planted::{Planted, Subject, record};
use super::support::{
    ANCHOR_RECORD, NOTICES_RECORD, OBSERVED_SET_RECORD, Owner, RAISED_AT, commit, set_of,
};
use crate::own_records::support::Profile;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_crypto::work_count;
use pigeon_store::error::{OwnDeviceError, StoreError};
use pigeon_store::own_device_notices::{
    ChangeId, answer, check_notices_layout, load_observation, load_raw_observation,
    load_raw_observation_in, notices, pending_notices,
};

const KEY_LEN: usize = 33;
const PENDING: NoticeAnswerState = NoticeAnswerState::Pending;
const MINE: NoticeAnswerState = NoticeAnswerState::Mine;

fn malformed() -> StoreError {
    StoreError::OwnDevice(OwnDeviceError::OwnDeviceNoticesMalformed)
}

/// A planted `DeviceAdded` of `key` under device id 2, in `change`, with `answer`.
fn entry(change: u64, answer: NoticeAnswerState, key: [u8; KEY_LEN]) -> Planted {
    Planted {
        change,
        kind: OwnDeviceNoticeKind::DeviceAdded,
        answer,
        list_version: 2,
        raised_at_unix_seconds: RAISED_AT,
        subject: Subject::Key { device_id: 2, key },
    }
}

fn distinct_keys(count: usize) -> Vec<[u8; KEY_LEN]> {
    (0..count)
        .map(|_| device_auth_public_key().serialize())
        .collect()
}

/// `count` notices, each in a change of its own, pending, naming `keys` in turn.
fn pending_over(count: usize, keys: &[[u8; KEY_LEN]]) -> Vec<Planted> {
    (0..count)
        .map(|index| {
            entry(
                u64::try_from(index).expect("fits") + 1,
                PENDING,
                keys[index % keys.len()],
            )
        })
        .collect()
}

fn plant(profile: &Profile, entries: &[Planted]) {
    profile
        .database
        .put(NOTICES_RECORD, &record(entries))
        .expect("planted");
}

/// The canonical-key checks `work` made.
fn key_checks<T>(work: impl FnOnce() -> T) -> (T, u32) {
    work_count::reset();
    let done = work();
    (done, work_count::take().canonical_key_checks)
}

/// A key whose bit 255 is set: the right type byte and length, not canonical.
fn not_canonical_key() -> [u8; KEY_LEN] {
    let mut key = device_auth_public_key().serialize();
    key[KEY_LEN - 1] |= 0x80;
    key
}

#[test]
fn the_layout_check_of_a_full_record_checks_no_key() {
    let profile = Profile::new();
    plant(&profile, &pending_over(3_199, &distinct_keys(1_024)));
    let (checked, checks) = key_checks(|| check_notices_layout(&profile.database));
    assert_eq!(checked, Ok(()));
    assert_eq!(checks, 0);
    // A record that is not there is a fine one, and a layout that is wrong is refused.
    profile.database.delete(NOTICES_RECORD).expect("removed");
    assert_eq!(check_notices_layout(&profile.database), Ok(()));
    profile
        .database
        .put(NOTICES_RECORD, &[0x09])
        .expect("planted");
    assert_eq!(check_notices_layout(&profile.database), Err(malformed()));
}

#[test]
fn a_key_with_another_type_byte_is_refused_by_the_layout_check() {
    let profile = Profile::new();
    let mut key = device_auth_public_key().serialize();
    key[0] = 0x06;
    plant(&profile, &pending_over(1, &[key]));
    assert_eq!(check_notices_layout(&profile.database), Err(malformed()));
}

/// The first notice of a one-notice record: where its kind byte and its subject byte are, and where
/// its key ends.
const KIND_AT: usize = 37;
const SUBJECT_AT: usize = 55;

#[test]
fn a_kind_that_disagrees_with_its_subject_is_refused_by_the_layout_check() {
    let profile = Profile::new();
    let one = record(&pending_over(1, &distinct_keys(1)));
    // A kind that names no key, with the subject of a key.
    let mut full_with_a_key = one.clone();
    full_with_a_key[KIND_AT] = 0x06;
    // A kind that names a key, with no subject: the device id and the key are cut off.
    let mut keyed_with_no_subject = one[..=SUBJECT_AT].to_vec();
    keyed_with_no_subject[SUBJECT_AT] = 0x00;
    for (name, record) in [
        ("a key on ObservationFull", full_with_a_key),
        ("no key on DeviceAdded", keyed_with_no_subject),
    ] {
        profile
            .database
            .put(NOTICES_RECORD, &record)
            .expect("planted");
        assert_eq!(
            check_notices_layout(&profile.database),
            Err(malformed()),
            "{name}"
        );
    }
    // The control: the same bytes, unpatched, are a fine layout.
    profile.database.put(NOTICES_RECORD, &one).expect("planted");
    assert_eq!(check_notices_layout(&profile.database), Ok(()));
}

#[test]
fn a_key_that_many_notices_name_is_checked_once() {
    let profile = Profile::new();
    plant(&profile, &pending_over(300, &distinct_keys(5)));
    let (all, checks) = key_checks(|| notices(&profile.database).expect("reads"));
    assert_eq!(all.len(), 300);
    assert_eq!(checks, 5, "five distinct keys, three hundred notices");
    let (pending, checks) = key_checks(|| pending_notices(&profile.database).expect("reads"));
    assert_eq!(pending.len(), 300);
    assert_eq!(checks, 5);
}

#[test]
fn the_pending_notices_check_only_the_keys_they_return() {
    let profile = Profile::new();
    let keys = distinct_keys(10);
    let mut entries = Vec::new();
    // Change 1 is answered and names keys 3 to 9; change 2 is pending and names keys 0 to 2.
    for index in 0..70 {
        entries.push(entry(1, MINE, keys[3 + index % 7]));
    }
    for index in 0..30 {
        entries.push(entry(2, PENDING, keys[index % 3]));
    }
    plant(&profile, &entries);
    let (pending, checks) = key_checks(|| pending_notices(&profile.database).expect("reads"));
    assert_eq!(pending.len(), 30);
    assert_eq!(checks, 3, "the three keys of the pending notices");
    let (all, checks) = key_checks(|| notices(&profile.database).expect("reads"));
    assert_eq!(all.len(), 100);
    assert_eq!(checks, 10);
    // Nothing pending: no key is returned, so none is checked.
    let (none, checks) = key_checks(|| {
        answer(&profile.database, ChangeId::new(2), NoticeAnswer::Mine).expect("answered");
        pending_notices(&profile.database).expect("reads")
    });
    assert_eq!(none, Vec::new());
    // The answer decodes and writes the whole record: the ten distinct keys.
    assert_eq!(checks, 10);
    let (none, checks) = key_checks(|| pending_notices(&profile.database).expect("reads"));
    assert_eq!(none, Vec::new());
    assert_eq!(checks, 0);
}

#[test]
fn a_key_that_is_not_canonical_is_refused_by_every_read_that_returns_it_and_by_every_writer() {
    let profile = Profile::new();
    let owner = Owner::new();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let planted = record(&[
        entry(1, PENDING, not_canonical_key()),
        entry(2, MINE, device_auth_public_key().serialize()),
    ]);
    profile
        .database
        .put(NOTICES_RECORD, &planted)
        .expect("planted");
    // The layout is fine: the open does not read keys.
    assert_eq!(check_notices_layout(&profile.database), Ok(()));
    assert_eq!(notices(&profile.database), Err(malformed()));
    assert_eq!(pending_notices(&profile.database), Err(malformed()));
    assert_eq!(
        answer(&profile.database, ChangeId::new(1), NoticeAnswer::Mine),
        Err(malformed())
    );
    let raise = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (2, device_auth_public_key(), false)]),
        baseline.observed(),
    );
    assert_eq!(
        commit(&profile.database, &raise, RAISED_AT),
        Err(malformed())
    );
    assert_eq!(
        profile
            .database
            .get(NOTICES_RECORD)
            .expect("read")
            .as_deref()
            .map(Vec::as_slice),
        Some(planted.as_slice()),
        "a refused read or write leaves the record as it was"
    );
}

#[test]
fn a_key_that_is_not_canonical_and_is_not_returned_is_not_checked() {
    let profile = Profile::new();
    plant(
        &profile,
        &[
            entry(1, MINE, not_canonical_key()),
            entry(2, PENDING, device_auth_public_key().serialize()),
        ],
    );
    let pending = pending_notices(&profile.database).expect("reads");
    assert_eq!(pending.len(), 1);
    assert_eq!(notices(&profile.database), Err(malformed()));
}

#[test]
fn the_observation_loads_with_one_check_a_key_of_the_set_and_the_raw_read_with_none() {
    let profile = Profile::new();
    let owner = Owner::new();
    let other = device_auth_public_key();
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false), (2, other, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let account = owner.keys();
    let loads = |database: &pigeon_store::database::Database| {
        key_checks(|| {
            let (set, anchor) =
                load_observation(database, account.account_id()).expect("observation");
            (set.len(), anchor.is_some())
        })
    };
    let (without, without_checks) = loads(&profile.database);
    plant(&profile, &pending_over(3_199, &distinct_keys(1_024)));
    let (with, with_checks) = loads(&profile.database);
    assert_eq!(with, without);
    assert_eq!(
        (without_checks, with_checks),
        (2, 2),
        "the two keys of the set, and none of the anchor or of the notices"
    );
    let (raw, raw_checks) = key_checks(|| {
        load_raw_observation(&profile.database, account.account_id()).expect("observation")
    });
    assert!(raw.is_some_and(|raw| !raw.is_revoked(&other)));
    assert_eq!(raw_checks, 0);
    let (inside, inside_checks) = key_checks(|| {
        profile
            .database
            .transaction(|transaction| load_raw_observation_in(transaction, account.account_id()))
            .expect("observation")
    });
    assert!(inside.is_some_and(|raw| !raw.is_revoked(&other)));
    assert_eq!(inside_checks, 0, "the same read inside a transaction");
    assert!(
        profile
            .database
            .get(OBSERVED_SET_RECORD)
            .expect("read")
            .is_some()
    );
    assert!(profile.database.get(ANCHOR_RECORD).expect("read").is_some());
}
