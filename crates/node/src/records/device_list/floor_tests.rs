// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.13, "Writers" and "Floors" for the `DeviceList`, and the
//! transaction of section 2.5 step 6 (the purge and the row commit together).

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{DeviceList, Signed};

use super::test_support::{
    Account, Fixture, SEED_BOB, new_key, revoking, set_of, with_bad_classical_signature,
    with_bad_post_quantum_signature,
};
use super::{DeviceListStore as _, PublishOutcome};
use crate::records::RecordStoreError;

#[test]
fn the_first_list_is_stored_and_served_unchanged() {
    let node = Fixture::new();
    let list = node.alice.device_list(1, &set_of(&[(1, &new_key())]));

    assert_eq!(node.publish(&list), PublishOutcome::Accepted { version: 1 });

    assert_eq!(node.served(), Some(list));
    assert_eq!(node.floor(), Some(1));
}

#[test]
fn a_list_for_an_account_without_an_identity_doc_is_unknown_account() {
    let node = Fixture::new();
    let bob = Account::of(SEED_BOB);

    let outcome = node.publish(&bob.device_list(1, &set_of(&[(1, &new_key())])));

    assert_eq!(outcome, PublishOutcome::UnknownAccount);
    assert_eq!(node.store.fetch(&bob.account_id_bytes()).unwrap(), None);
}

#[test]
fn malformed_bytes_are_invalid_before_the_account_is_looked_up() {
    let node = Fixture::new();
    let list = node.alice.device_list(1, &set_of(&[(1, &new_key())]));
    let mut trailing = list.clone();
    trailing.push(0);

    for bytes in [
        Vec::new(),
        vec![0xff; 40],
        trailing,
        list[..list.len() - 1].to_vec(),
    ] {
        assert!(matches!(
            node.publish(&bytes),
            PublishOutcome::Invalid(RecordError::Encoding(_))
        ));
    }
    assert_eq!(node.served(), None);
}

#[test]
fn a_first_list_with_a_broken_signature_is_invalid_and_stores_nothing() {
    let node = Fixture::new();
    let list = node.alice.device_list(1, &set_of(&[(1, &new_key())]));

    for broken in [
        with_bad_classical_signature(&list),
        with_bad_post_quantum_signature(&list),
    ] {
        assert_eq!(
            node.publish(&broken),
            PublishOutcome::Invalid(RecordError::InvalidSignature)
        );
    }

    assert_eq!(node.served(), None);
}

#[test]
fn a_list_of_another_account_relabelled_as_alices_is_invalid() {
    let node = Fixture::new();
    let bob = Account::of(SEED_BOB);
    let bobs =
        Signed::<DeviceList>::decode(&bob.device_list(1, &set_of(&[(1, &new_key())]))).unwrap();
    let mut fields = bobs.fields;
    fields.account_id = node.alice.account_id_bytes();
    let relabelled = Signed {
        fields,
        signature: bobs.signature,
    }
    .encode()
    .unwrap();

    assert_eq!(
        node.publish(&relabelled),
        PublishOutcome::Invalid(RecordError::InvalidSignature)
    );
    assert_eq!(node.served(), None);
}

#[test]
fn a_lower_version_is_stale_with_the_current_version() {
    let node = Fixture::new();
    node.accept(&node.alice.device_list(5, &set_of(&[(1, &new_key())])));

    let lower = node.alice.device_list(3, &set_of(&[(1, &new_key())]));
    assert_eq!(node.publish(&lower), PublishOutcome::Stale { current: 5 });
}

#[test]
fn an_equal_version_with_different_bytes_is_stale() {
    let node = Fixture::new();
    node.accept(&node.alice.device_list(5, &set_of(&[(1, &new_key())])));

    let fork = node.alice.device_list(5, &set_of(&[(1, &new_key())]));
    assert_eq!(node.publish(&fork), PublishOutcome::Stale { current: 5 });
    assert_eq!(node.floor(), Some(5));
}

#[test]
fn an_identical_retry_is_answered_as_applied_and_changes_nothing() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    let list = node.alice.device_list(5, &set_of(&[(1, &first), (2, &k)]));
    node.accept(&list);
    let state = node.join_state();

    assert_eq!(
        node.publish(&list),
        PublishOutcome::Identical { version: 5 }
    );

    assert_eq!(node.join_state(), state);
    assert_eq!(node.served(), Some(list));
    assert_eq!(node.bundles.call_count(), 0);
}

#[test]
fn the_highest_version_has_no_successor_but_can_be_retried() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    let top = node
        .alice
        .device_list(u64::MAX, &set_of(&[(1, &first), (2, &k)]));
    assert_eq!(
        node.publish(&top),
        PublishOutcome::Accepted { version: u64::MAX }
    );

    assert_eq!(
        node.publish(&top),
        PublishOutcome::Identical { version: u64::MAX }
    );
    let fork = node.alice.device_list(u64::MAX, &set_of(&[(1, &first)]));
    assert_eq!(
        node.publish(&fork),
        PublishOutcome::Stale { current: u64::MAX }
    );
    let lower = node
        .alice
        .device_list(u64::MAX - 1, &set_of(&[(1, &first)]));
    assert_eq!(
        node.publish(&lower),
        PublishOutcome::Stale { current: u64::MAX }
    );
}

#[test]
fn an_accepted_list_purges_only_the_keys_that_stopped_being_active() {
    let (first, k, added) = (new_key(), new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &set_of(&[(1, &first), (2, &k)])));
    node.seed_bundle(1, &first);
    node.seed_bundle(2, &k);

    // A new device is listed: nobody stopped being active.
    let mut grown = set_of(&[(1, &first), (2, &k)]);
    grown.add(super::test_support::device(3), added).unwrap();
    node.accept(&node.alice.device_list(2, &grown));
    assert_eq!(node.bundles.call_count(), 0);

    node.accept(&node.alice.device_list(3, &revoking(grown, &k)));

    assert_eq!(node.bundles.calls(), [(2, k.serialize())]);
    assert_eq!(node.bundle_ids(), [1]);
}

#[test]
fn a_purge_that_fails_rolls_back_the_list_and_the_join_with_it() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    let v1 = node.alice.device_list(1, &set_of(&[(1, &first), (2, &k)]));
    node.accept(&v1);
    node.seed_bundle(2, &k);
    let state = node.join_state();
    let v2 = node
        .alice
        .device_list(2, &revoking(set_of(&[(1, &first), (2, &k)]), &k));

    node.bundles.fail_from_now_on(true);
    assert!(matches!(
        node.store.publish(&v2),
        Err(RecordStoreError::Collaborator(_))
    ));

    // Neither the row nor the bundle changed: the delete was rolled back too.
    assert_eq!(node.join_state(), state);
    assert_eq!(node.served(), Some(v1));
    assert_eq!(node.bundle_ids(), [2]);
    assert!(node.is_active(2, &k));

    node.bundles.fail_from_now_on(false);
    assert_eq!(node.publish(&v2), PublishOutcome::Accepted { version: 2 });
    assert_eq!(node.bundle_ids(), Vec::<u8>::new());
}

#[test]
fn a_purge_that_fails_during_a_learned_tombstone_rolls_it_back() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    node.seed_bundle(2, &k);
    let state = node.join_state();
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));

    node.bundles.fail_from_now_on(true);
    assert!(node.store.publish(&old).is_err());
    assert_eq!(node.join_state(), state);
    assert_eq!(node.bundle_ids(), [2]);

    node.bundles.fail_from_now_on(false);
    assert_eq!(node.publish(&old), PublishOutcome::Stale { current: 6 });
    assert_eq!(node.bundle_ids(), Vec::<u8>::new());
}
