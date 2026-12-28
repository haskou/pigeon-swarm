// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint a contact stores beside its newest list (spec §3.10.4 points
//! 7.1 and 7.7, row D22): `StoredReloadState::from_store` refuses what the held
//! state rule refuses, the reload under it keeps a floor and an `added_at` the newest list
//! does not carry, and `admits_no_more_than` refuses a rebuild with a lower
//! floor or another `added_at`. A node's join names the keys a floor dropped
//! (`DeviceListJoin::dropped_since`), whose floor rows the node deletes, and an
//! owner device's observed set reads no key its floor dropped as a new one.
//!
//! Real `XEdDSA` and ML-DSA-87 keys and real signatures. The writer API cannot
//! write a list with a chosen floor and chosen `added_at` values, so the lists
//! are signed here with `dual_sign` over the record's own signed message.

use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin};
use pigeon_crypto::identity_records::device_list::observation::notice::OwnDeviceNoticeKind;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields as _,
    RecordExtras, RecordSignature, Signed,
};

use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_store_charter::StoreCharter;

use super::{
    Account, DeviceAuthPublicKey, RecordError, VerifiedDeviceList, alice, id, is_active,
    rebuild_under, revoked_pairs_of, stored_state_of, support,
};

/// One entry of a signed list: id, key, revoked, `added_at`.
type Item = (u8, DeviceAuthPublicKey, bool, u64);

/// The list of `account` at `version` with the checkpoint `(floor, count)`,
/// signed by the account over its own signed message.
fn list(account: &Account, version: u64, (floor, count): (u64, u32), items: &[Item]) -> Vec<u8> {
    let mut devices: Vec<DeviceEntry> = items
        .iter()
        .map(|&(number, key, revoked, added_at)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id: number,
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
        account_id: account.account_id_bytes(),
        version,
        floor,
        compacted_count: count,
        devices,
        extras: RecordExtras::empty(),
    };
    let message = fields.signed_message().expect("valid list");
    let signature = dual_sign(
        account.identity(),
        account.identity_pq(),
        DEVICE_LIST_DOMAIN,
        &message[DEVICE_LIST_DOMAIN.as_bytes().len()..],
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

fn verify(
    account: &Account,
    bytes: &[u8],
    known: Option<&VerifiedDeviceList>,
) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, account.keys(), known).expect("verifies")
}

/// The state the store hands back for `joined` beside `newest` under the
/// checkpoint `(floor, count)` and `added_at`: the reload pairs and the revoked
/// pairs of `joined` as its sets.
fn state_under(
    joined: &VerifiedDeviceList,
    newest: &VerifiedDeviceList,
    (floor, count): (u64, u32),
    added_at: Vec<(DeviceAuthPublicKey, u64)>,
) -> Result<StoredReloadState, RecordError> {
    let pairs = joined.reload_pairs(newest).expect("reload pairs");
    StoredReloadState::from_store(
        joined.account_id(),
        support::in_stored_order(&revoked_pairs_of(joined)),
        Some((
            support::in_stored_order(pairs.allowed()),
            support::in_stored_order(pairs.pinned()),
        )),
        floor,
        count,
        added_at,
        &StoreCharter::mint(),
    )
}

/// The `added_at` that `joined` holds for every key of its stored sets beside
/// `newest`.
fn held_added_at(
    joined: &VerifiedDeviceList,
    newest: &VerifiedDeviceList,
) -> Vec<(DeviceAuthPublicKey, u64)> {
    let pairs = joined.reload_pairs(newest).expect("reload pairs");
    pairs
        .allowed()
        .iter()
        .chain(pairs.pinned())
        .chain(&revoked_pairs_of(joined))
        .map(|(_, key)| (*key, joined.devices().added_at(key).expect("held")))
        .collect()
}

/// `joined` rebuilt from `newest` under `state`.
fn reload_under(newest: &VerifiedDeviceList, state: &StoredReloadState) -> VerifiedDeviceList {
    rebuild_under(newest, state).expect("a reload of the joined list")
}

#[test]
fn a_stored_checkpoint_refuses_what_the_held_state_rule_refuses() {
    let account = alice();
    let key = device_auth_public_key();
    let from_store = |floor, count, added_at: Vec<(DeviceAuthPublicKey, u64)>| {
        StoredReloadState::from_store(
            account.keys().account_id(),
            vec![],
            Some((vec![(id(1), key)], vec![])),
            floor,
            count,
            added_at,
            &StoreCharter::mint(),
        )
    };
    assert!(from_store(15, 1, vec![(key, 16)]).is_ok(), "control");
    assert!(from_store(0, 0, vec![(key, 1)]).is_ok(), "no floor");

    for (floor, count, added_at) in [(0, 1, 16), (15, 0, 16), (15, 1, 0)] {
        assert_eq!(
            from_store(floor, count, vec![(key, added_at)]).err(),
            Some(RecordError::InvalidJoinState),
            "floor {floor}, count {count}, added_at {added_at}"
        );
    }
    assert_eq!(
        from_store(15, 1, vec![(key, 16), (key, 17)]).err(),
        Some(RecordError::DeviceKeyKnown)
    );
    assert_eq!(
        from_store(15, 1, vec![]).err(),
        Some(RecordError::InvalidJoinState),
        "a held key without its added_at"
    );
}

#[test]
fn a_reload_under_the_stored_checkpoint_keeps_the_joined_floor_the_newest_list_lacks() {
    let account = alice();
    let (k, l, m) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    // v20 compacted K (floor 15); v21 has no floor and lists K again under its
    // original `added_at`: the join keeps the floor, and K stays revoked.
    let v20 = list(
        &account,
        20,
        (15, 1),
        &[(2, l, false, 3), (3, m, false, 16)],
    );
    let v21 = list(
        &account,
        21,
        (0, 0),
        &[(1, k, false, 2), (2, l, false, 3), (3, m, false, 16)],
    );
    let joined = verify(&account, &v21, Some(&verify(&account, &v20, None)));
    let newest = verify(&account, &v21, None);
    assert_eq!(joined.devices().floor(), 15);
    assert!(
        is_active(newest.devices().status(&k)),
        "the newest list alone lists K"
    );

    let reloaded = reload_under(&newest, &stored_state_of(&joined, &newest));

    assert_eq!(
        (
            reloaded.devices().floor(),
            reloaded.devices().compacted_count()
        ),
        (15, 1)
    );
    assert!(!is_active(reloaded.devices().status(&k)), "K stays revoked");
    assert!(reloaded.admits_no_more_than(&joined));
    // Control: under the newest list's own checkpoint the floor is lost, and
    // the rebuild admits more than the joined list.
    let flat = state_under(&joined, &newest, (0, 0), held_added_at(&joined, &newest)).unwrap();
    let without = reload_under(&newest, &flat);
    assert_eq!(without.devices().floor(), 0);
    assert!(!without.admits_no_more_than(&joined));
}

#[test]
fn a_rebuild_with_the_joined_floor_and_a_lower_count_admits_more_than_the_joined_list() {
    let account = alice();
    let (l, m) = (device_auth_public_key(), device_auth_public_key());
    let v20 = list(
        &account,
        20,
        (15, 2),
        &[(2, l, false, 3), (3, m, false, 16)],
    );
    let v21 = list(&account, 21, (0, 0), &[(2, l, false, 3), (3, m, false, 16)]);
    let joined = verify(&account, &v21, Some(&verify(&account, &v20, None)));
    let newest = verify(&account, &v21, None);
    assert!(
        reload_under(&newest, &stored_state_of(&joined, &newest)).admits_no_more_than(&joined),
        "control"
    );

    let lower = state_under(&joined, &newest, (15, 1), held_added_at(&joined, &newest)).unwrap();
    let reloaded = reload_under(&newest, &lower);

    assert_eq!(
        (
            reloaded.devices().floor(),
            reloaded.devices().compacted_count()
        ),
        (15, 1)
    );
    assert!(!reloaded.admits_no_more_than(&joined));
}

#[test]
fn a_rebuild_under_another_added_at_admits_more_than_the_joined_list() {
    let account = alice();
    let (k, l) = (device_auth_public_key(), device_auth_public_key());
    let v5 = list(&account, 5, (0, 0), &[(1, k, false, 1), (2, l, false, 3)]);
    let joined = verify(&account, &v5, None);
    assert!(
        reload_under(&joined, &stored_state_of(&joined, &joined)).admits_no_more_than(&joined),
        "control"
    );

    let later = state_under(&joined, &joined, (0, 0), vec![(k, 1), (l, 4)]).unwrap();
    let reloaded = reload_under(&joined, &later);

    assert_eq!(
        reloaded.devices().added_at(&l),
        Some(4),
        "the stored added_at"
    );
    assert!(!reloaded.admits_no_more_than(&joined));
}

/// The join a node holds after it accepted `bytes` on top of `current`.
fn accepted(account: &Account, bytes: &[u8], current: Option<&DeviceListJoin>) -> DeviceListJoin {
    match DeviceListJoin::accept(bytes, account.keys(), current).expect("verifies") {
        AcceptOutcome::Accepted(join) => join,
        other => panic!("refused: {other:?}"),
    }
}

#[test]
fn a_join_names_the_keys_a_floor_dropped_since_the_join_before_it() {
    let account = alice();
    let (k, l, m) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let v5 = list(&account, 5, (0, 0), &[(1, k, false, 1), (2, l, false, 3)]);
    let v10 = list(&account, 10, (0, 0), &[(1, k, true, 1), (2, l, false, 3)]);
    let v20 = list(
        &account,
        20,
        (15, 1),
        &[(2, l, false, 3), (3, m, false, 16)],
    );
    let at_v5 = accepted(&account, &v5, None);
    let at_v10 = accepted(&account, &v10, Some(&at_v5));
    let at_v20 = accepted(&account, &v20, Some(&at_v10));

    assert_eq!(
        at_v10.dropped_since(&at_v5),
        [],
        "a revocation drops no key"
    );
    assert_eq!(at_v20.dropped_since(&at_v10), [k], "the floor 15 drops K");
}

#[test]
fn an_observed_set_reads_no_key_its_floor_dropped_as_a_new_listing() {
    let account = alice();
    let (own, k) = (device_auth_public_key(), device_auth_public_key());
    let v5 = list(&account, 5, (0, 0), &[(1, own, false, 1), (2, k, true, 2)]);
    let baseline =
        ObservedTransition::account_creation(&verify(&account, &v5, None), &own).expect("baseline");
    let observe = |bytes: &[u8], previous: &ObservedTransition| {
        ObservedTransition::observe_received(
            bytes,
            account.keys(),
            previous.observed(),
            previous.next_anchor(),
        )
        .expect("observed")
    };
    let v20 = list(&account, 20, (15, 1), &[(1, own, false, 1)]);
    let compacted = observe(&v20, &baseline);
    assert_eq!(compacted.dropped(), [k], "the floor 15 drops K's tombstone");
    // A newer list without the floor lists K again under its original
    // `added_at`: the set's floor still revokes K, so nothing is new.
    let v21 = list(
        &account,
        21,
        (0, 0),
        &[(1, own, false, 1), (2, k, false, 2)],
    );

    let relisted = observe(&v21, &compacted);

    assert_eq!(relisted.notices(), [], "no notice for K");
    // Listed again at the floor, K is a new listing (point 7.6).
    let at_the_floor = list(
        &account,
        21,
        (0, 0),
        &[(1, own, false, 1), (2, k, false, 15)],
    );
    let new_listing = observe(&at_the_floor, &compacted);
    assert!(
        new_listing
            .notices()
            .iter()
            .any(|notice| notice.key().is_some_and(|(_, key)| key == k)),
        "a notice names K: {:?}",
        new_listing.notices()
    );
}

#[test]
fn a_held_sibling_a_floor_omits_below_it_is_removed_and_dropped_in_one_step() {
    let account = alice();
    let (own, sibling) = (device_auth_public_key(), device_auth_public_key());
    let v5 = list(
        &account,
        5,
        (0, 0),
        &[(1, own, false, 1), (2, sibling, false, 2)],
    );
    let baseline =
        ObservedTransition::account_creation(&verify(&account, &v5, None), &own).expect("baseline");
    let v20 = list(&account, 20, (15, 1), &[(1, own, false, 1)]);

    let compacted = ObservedTransition::observe_received(
        &v20,
        account.keys(),
        baseline.observed(),
        baseline.next_anchor(),
    )
    .expect("observed");

    let removed: Vec<_> = compacted
        .notices()
        .iter()
        .map(|notice| (notice.kind(), notice.key().map(|(_, key)| key)))
        .collect();
    assert_eq!(
        removed,
        [(OwnDeviceNoticeKind::SiblingRemoved, Some(sibling))]
    );
    assert_eq!(
        compacted.dropped(),
        [sibling],
        "revoked below the floor, so dropped"
    );
}

#[test]
fn a_count_above_the_held_one_raises_one_aggregate_of_the_keys_this_device_never_saw() {
    let account = alice();
    let (own, sibling) = (device_auth_public_key(), device_auth_public_key());
    let v17 = list(
        &account,
        17,
        (0, 0),
        &[(1, own, false, 1), (2, sibling, false, 15)],
    );
    let baseline = ObservedTransition::account_creation(&verify(&account, &v17, None), &own)
        .expect("baseline");
    // v20 counts 3 dropped keys this device never held, and revokes the
    // sibling, first listed at the floor: its tombstone is kept, no dropped key.
    let v20 = list(
        &account,
        20,
        (15, 3),
        &[(1, own, false, 1), (2, sibling, true, 15)],
    );

    let compacted = ObservedTransition::observe_received(
        &v20,
        account.keys(),
        baseline.observed(),
        baseline.next_anchor(),
    )
    .expect("observed");

    let raised: Vec<_> = compacted
        .notices()
        .iter()
        .map(|notice| {
            (
                notice.kind(),
                notice.key().map(|(_, key)| key),
                notice.removed_count(),
            )
        })
        .collect();
    assert_eq!(
        raised,
        [
            (OwnDeviceNoticeKind::SiblingRemoved, Some(sibling), None),
            (OwnDeviceNoticeKind::DeviceAddedAndRemoved, None, Some(3)),
        ]
    );
    assert_eq!(compacted.dropped(), []);
}
