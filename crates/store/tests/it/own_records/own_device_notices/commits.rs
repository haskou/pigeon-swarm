// SPDX-License-Identifier: AGPL-3.0-only
//! Committing a transition: load after a restart, stale reads, rollback, answers, the cap and malformed records.

use super::support::{
    ANCHOR_RECORD, NOTICES_RECORD, OBSERVED_SET_RECORD, Owner, RAISED_AT, commit, set_of,
};
use crate::own_records::support::Profile;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::observation::notice::{
    NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind,
};
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields as _,
    MAX_DEVICE_ENTRIES, RecordExtras, RecordSignature, Signed,
};
use pigeon_store::contacts::SignedRecord;
use pigeon_store::error::{OwnDeviceError, OwnRecordError, StoreError};
use pigeon_store::own_device_notices::{
    ChangeId, answer, commit_in, load_observed_set, load_own_anchor, notices, pending_notices,
};
use pigeon_store::own_records::{Observed, OwnRecords, replace_in};

#[test]
fn a_committed_transition_and_its_notices_load_back_after_a_restart() {
    let mut profile = Profile::new();
    let owner = Owner::new();
    let sibling = device_auth_public_key();
    let start = set_of(&[(1, owner.own, false), (2, sibling, false)]);
    assert!(owner.account_set(&profile.database).is_empty());
    let baseline = owner.baseline(&start);
    assert_eq!(commit(&profile.database, &baseline, RAISED_AT), Ok(None));
    let added = device_auth_public_key();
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
        &set_of(&[(1, owner.own, false), (2, device_auth_public_key(), false)]),
        baseline.observed(),
    );
    let second = owner.observe(
        2,
        &set_of(&[(1, owner.own, false), (3, device_auth_public_key(), false)]),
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
            (2, device_auth_public_key(), false),
            (3, device_auth_public_key(), false),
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
    let filler: Vec<_> = (0..MAX_DEVICE_ENTRIES - 1)
        .map(|_| device_auth_public_key())
        .collect();
    let mut entries = vec![(1, owner.own, false)];
    entries.extend(filler.iter().map(|key| (2, *key, true)));
    let baseline = owner.baseline(&set_of(&entries));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // A list that leaves out one filler key to make room for a key the full
    // set cannot hold.
    let with_unheld = || {
        let mut entries = vec![(1, owner.own, false)];
        entries.extend(filler.iter().skip(1).map(|key| (2, *key, true)));
        entries.push((3, device_auth_public_key(), false));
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
        &set_of(&[(1, owner.own, false), (2, device_auth_public_key(), false)]),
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
    planted[0] = 0x03;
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

/// The owner's list of `version` with the checkpoint `(floor, count)` over
/// `entries` (id, key, revoked, `added_at`), signed with the owner's keys over
/// its own signed message: the writer API cannot sign a chosen floor.
fn compacted_list(
    owner: &Owner,
    version: u64,
    (floor, compacted_count): (u64, u32),
    entries: &[(u8, DeviceAuthPublicKey, bool, u64)],
) -> Vec<u8> {
    let signer = RecordSigner::new(&owner.identity, &owner.identity_pq).expect("signer");
    let mut devices: Vec<DeviceEntry> = entries
        .iter()
        .map(|&(device_id, key, revoked, added_at)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id,
            state: if revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at,
        })
        .collect();
    devices.sort_by_key(|entry| entry.auth_public_key);
    let fields = DeviceList {
        account_id: *signer.keys().account_id().as_bytes(),
        version,
        floor,
        compacted_count,
        devices,
        extras: RecordExtras::empty(),
    };
    let message = fields.signed_message().expect("valid list");
    let signature = dual_sign(
        &owner.identity,
        &owner.identity_pq,
        DEVICE_LIST_DOMAIN,
        &message[DEVICE_LIST_DOMAIN.len()..],
    )
    .expect("signs");
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .expect("encodes")
}

/// The transition of the compacting list `bytes` from `previous`.
fn observe_compacted(
    owner: &Owner,
    bytes: &[u8],
    previous: &ObservedTransition,
) -> ObservedTransition {
    ObservedTransition::observe_received(bytes, &owner.keys(), previous.observed(), &owner.anchor())
        .expect("observed")
}

#[test]
fn a_floor_that_drops_a_baseline_tombstone_writes_the_anchor_without_it_in_that_commit() {
    let profile = Profile::new();
    let owner = Owner::new();
    let tombstone = loop {
        let key = device_auth_public_key();
        if key.serialize() > owner.own.serialize() {
            break key;
        }
    };
    let baseline = owner.recovered(&set_of(&[(1, owner.own, false), (2, tombstone, true)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    assert_eq!(owner.anchor().baseline_tombstones(), [tombstone]);
    // Version 5 compacts under the floor 3: the tombstone (first listed at
    // v1) is dropped, and the anchor's T loses it.
    let bytes = compacted_list(&owner, 5, (3, 1), &[(1, owner.own, false, 1)]);
    let transition = observe_compacted(&owner, &bytes, &baseline);
    assert_eq!(transition.dropped(), [tombstone]);

    commit(&profile.database, &transition, RAISED_AT).expect("committed");

    let stored = load_own_anchor(&profile.database, owner.keys().account_id())
        .expect("loads")
        .expect("stored");
    assert_eq!(&stored, transition.next_anchor());
    assert_eq!(stored.baseline_tombstones(), []);
}

/// Commits the transition of `bytes` from `previous`, and answers its change
/// with `mine` when given one.
fn commit_list(
    profile: &Profile,
    owner: &Owner,
    bytes: &[u8],
    previous: &ObservedTransition,
    answered: bool,
) -> ObservedTransition {
    let transition = observe_compacted(owner, bytes, previous);
    let change = commit(&profile.database, &transition, RAISED_AT).expect("committed");
    if answered {
        let change = change.expect("a notice");
        answer(&profile.database, change, NoticeAnswer::Mine).expect("answered");
    }
    transition
}

#[test]
fn a_floor_deletes_the_answered_notices_of_the_keys_it_drops_and_folds_their_pending_ones() {
    let profile = Profile::new();
    let owner = Owner::new();
    let (s, p, u) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let own = (1, owner.own, false, 1);
    let baseline = owner.baseline(&set_of(&[
        (1, owner.own, false),
        (2, s, false),
        (3, p, false),
    ]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // S is removed (answered), U added (answered), P removed (pending).
    let list = |version, entries: &[_]| compacted_list(&owner, version, (0, 0), entries);
    let v2 = list(2, &[own, (2, s, true, 1), (3, p, false, 1)]);
    let removed_s = commit_list(&profile, &owner, &v2, &baseline, true);
    let v3 = list(
        3,
        &[own, (2, s, true, 1), (3, p, false, 1), (4, u, false, 3)],
    );
    let added_u = commit_list(&profile, &owner, &v3, &removed_s, true);
    let v4 = list(
        4,
        &[own, (2, s, true, 1), (3, p, true, 1), (4, u, false, 3)],
    );
    let removed_p = commit_list(&profile, &owner, &v4, &added_u, false);
    assert_eq!(notices(&profile.database).expect("notices").len(), 3);
    // Version 5 compacts under the floor 3: the tombstones of S and P are
    // dropped, which raises no notice of the step.
    let bytes = compacted_list(&owner, 5, (3, 2), &[own, (4, u, false, 3)]);
    let transition = observe_compacted(&owner, &bytes, &removed_p);
    let mut dropped = vec![s, p];
    dropped.sort_by_key(DeviceAuthPublicKey::serialize);
    assert_eq!(transition.dropped(), dropped.as_slice());
    assert_eq!(transition.notices(), []);

    let change = commit(&profile.database, &transition, RAISED_AT).expect("committed");

    let stored = notices(&profile.database).expect("notices");
    let kept: Vec<_> = stored
        .iter()
        .map(|stored| {
            (
                stored.notice().key().map(|(_, key)| key),
                stored.removed_count(),
                stored.answer(),
            )
        })
        .collect();
    assert_eq!(
        kept,
        [
            (Some(u), None, NoticeAnswerState::Mine),
            (None, Some(1), NoticeAnswerState::Pending),
        ],
        "S's answered notice is deleted, P's pending one folds into the aggregate, U's stays"
    );
    assert_eq!(
        change,
        Some(stored[1].change_id()),
        "the fold raises a change: the aggregate's"
    );
}

/// A notices record of `count` pending notices of change 1, each a
/// `SiblingRemoved` of `key` under id 2, at list version 2, in the stored
/// layout (module documentation of `own_device_notices`).
fn planted_removals_of(key: &DeviceAuthPublicKey, count: u64) -> Vec<u8> {
    let mut record = vec![0x02];
    record.extend_from_slice(&(count + 1).to_be_bytes());
    record.extend_from_slice(&2u64.to_be_bytes());
    record.extend_from_slice(&u32::try_from(count).expect("fits").to_be_bytes());
    for notice_id in 1..=count {
        record.extend_from_slice(&notice_id.to_be_bytes());
        record.extend_from_slice(&1u64.to_be_bytes());
        record.push(OwnDeviceNoticeKind::SiblingRemoved.to_byte());
        record.extend_from_slice(&2u64.to_be_bytes());
        record.extend_from_slice(&RAISED_AT.to_be_bytes());
        record.push(NoticeAnswerState::Pending.to_byte());
        record.push(0x01);
        record.push(2);
        record.extend_from_slice(&key.serialize());
    }
    record
}

#[test]
fn a_store_at_3_199_notices_still_commits_a_floor_step_that_drops_keys_and_raises_new_notices() {
    const BOUND: u64 = 3 * 1_024 + 125 + 1 + 1;
    let profile = Profile::new();
    let owner = Owner::new();
    let (d, m) = (device_auth_public_key(), device_auth_public_key());
    let own = (1, owner.own, false, 1);
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false), (2, d, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let v2 = compacted_list(&owner, 2, (0, 0), &[own, (2, d, true, 1)]);
    let removed_d = commit_list(&profile, &owner, &v2, &baseline, false);
    let planted = planted_removals_of(&d, BOUND);
    profile
        .database
        .put(NOTICES_RECORD, &planted)
        .expect("planted");
    assert_eq!(notices(&profile.database).expect("reads").len(), 3_199);
    // Version 5 compacts under the floor 3 (D's tombstone leaves) and lists
    // the new key M, which raises `DeviceAdded`: one notice past the bound
    // before the fold.
    let bytes = compacted_list(&owner, 5, (3, 1), &[own, (3, m, false, 5)]);
    let transition = observe_compacted(&owner, &bytes, &removed_d);
    assert_eq!(transition.dropped(), [d]);
    assert_eq!(transition.notices().len(), 1);

    let change = commit(&profile.database, &transition, RAISED_AT);

    let change = change.expect("committed").expect("a change");
    let stored: Vec<_> = notices(&profile.database)
        .expect("notices")
        .iter()
        .map(|stored| {
            (
                stored.notice().kind(),
                stored.notice().key().map(|(_, key)| key),
                stored.removed_count(),
                stored.change_id(),
            )
        })
        .collect();
    assert_eq!(
        stored,
        [
            (OwnDeviceNoticeKind::DeviceAdded, Some(m), None, change),
            (
                OwnDeviceNoticeKind::DeviceAddedAndRemoved,
                None,
                Some(1),
                change
            ),
        ],
        "D's 3 199 pending notices fold into one count; M's notice is kept"
    );
}

#[test]
fn a_notice_the_floor_step_raises_for_a_key_it_drops_folds_into_the_pending_aggregate() {
    let profile = Profile::new();
    let owner = Owner::new();
    let (s, z) = (device_auth_public_key(), device_auth_public_key());
    let own = (1, owner.own, false, 1);
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false), (2, s, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    // v2 adds Z (pending); then v9 omits S (first listed at v1) under the
    // floor 8 and counts 3 dropped tombstones: S's implied revocation raises
    // `SiblingRemoved` and S leaves the set in the same commit; 2 of the 3
    // keys this device never saw.
    let v2 = compacted_list(
        &owner,
        2,
        (0, 0),
        &[own, (2, s, false, 1), (3, z, false, 2)],
    );
    let added_z = commit_list(&profile, &owner, &v2, &baseline, false);
    let bytes = compacted_list(&owner, 9, (8, 3), &[own, (3, z, false, 2)]);
    let transition = observe_compacted(&owner, &bytes, &added_z);
    assert_eq!(transition.dropped(), [s]);
    assert!(
        transition
            .notices()
            .iter()
            .any(|notice| notice.kind() == OwnDeviceNoticeKind::SiblingRemoved),
        "the step raises S's removal"
    );

    let change = commit(&profile.database, &transition, RAISED_AT)
        .expect("committed")
        .expect("a change");

    let stored: Vec<_> = notices(&profile.database)
        .expect("notices")
        .iter()
        .map(|stored| {
            (
                stored.notice().key().map(|(_, key)| key),
                stored.removed_count(),
                stored.change_id() == change,
            )
        })
        .collect();
    assert_eq!(
        stored,
        [(Some(z), None, false), (None, Some(3), true)],
        "S's removal, raised in this commit, folds: n = 2 unseen + 1 folded"
    );
}

#[test]
fn a_new_aggregate_adds_to_the_pending_one_and_replaces_an_answered_one() {
    let profile = Profile::new();
    let owner = Owner::new();
    let z = device_auth_public_key();
    let own = (1, owner.own, false, 1);
    let baseline = owner.baseline(&set_of(&[(1, owner.own, false)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let aggregates = || -> Vec<_> {
        notices(&profile.database)
            .expect("notices")
            .into_iter()
            .filter(|stored| stored.removed_count().is_some())
            .collect()
    };
    // v9 counts 3 keys this device never saw, v12 two more.
    let v9 = compacted_list(&owner, 9, (5, 3), &[own, (3, z, false, 8)]);
    let first = commit_list(&profile, &owner, &v9, &baseline, false);
    let held = aggregates();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].removed_count(), Some(3));
    let v12 = compacted_list(&owner, 12, (11, 5), &[own, (3, z, false, 8)]);
    let second = commit_list(&profile, &owner, &v12, &first, true);

    let summed = aggregates();
    assert_eq!(summed.len(), 1, "one aggregate record");
    assert_eq!(summed[0].removed_count(), Some(5), "the new n adds to it");
    assert_eq!(summed[0].notice_id(), held[0].notice_id());
    assert_eq!(summed[0].answer(), NoticeAnswerState::Mine);

    // The aggregate is answered: the next one replaces it with its own n.
    let v20 = compacted_list(&owner, 20, (15, 6), &[own, (3, z, false, 8)]);
    commit_list(&profile, &owner, &v20, &second, false);

    let replaced = aggregates();
    assert_eq!(replaced.len(), 1, "one aggregate record");
    assert_eq!(replaced[0].removed_count(), Some(1));
    assert_eq!(replaced[0].answer(), NoticeAnswerState::Pending);
    assert_eq!(replaced[0].notice_id(), held[0].notice_id());
}

#[test]
fn a_list_write_is_refused_when_the_stored_anchor_is_not_the_one_the_transition_leaves() {
    let profile = Profile::new();
    let owner = Owner::new();
    let tombstone = loop {
        let key = device_auth_public_key();
        if key.serialize() > owner.own.serialize() {
            break key;
        }
    };
    let baseline = owner.recovered(&set_of(&[(1, owner.own, false), (2, tombstone, true)]));
    commit(&profile.database, &baseline, RAISED_AT).expect("baseline");
    let bytes = compacted_list(&owner, 5, (3, 1), &[(1, owner.own, false, 1)]);
    let transition = observe_compacted(&owner, &bytes, &baseline);
    let records = OwnRecords::new(
        SignedRecord::new(1, b"identity doc".to_vec()).expect("doc"),
        SignedRecord::new(5, bytes).expect("list"),
    );
    let (old, new) = (
        baseline.anchor().to_bytes(),
        transition.next_anchor().to_bytes(),
    );
    assert_ne!(old, new, "the floor changes the anchor");

    // The set is the one the transition leaves; the anchor is put back to
    // the one before it.
    let result = profile.database.transaction(|writes| {
        commit_in(writes, &transition, RAISED_AT)?;
        assert!(writes.replace_if(ANCHOR_RECORD, &new, &old)?);
        replace_in(writes, None, &records, Observed::List(&transition))
    });

    assert_eq!(
        result,
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved))
    );
}
