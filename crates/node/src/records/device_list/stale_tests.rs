// SPDX-License-Identifier: AGPL-3.0-only
//! ADR 0014 section 2.13, "Revival": what the node learns
//! from a `DeviceList` at or below its floor, and what it never takes from one.

use std::sync::{Arc, Barrier};

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::DeviceStatus;

use super::test_support::{
    Fixture, device, new_key, revoking, set_of, with_bad_classical_signature,
    with_bad_post_quantum_signature,
};
use super::{DeviceListStore as _, PublishOutcome};

#[test]
fn an_equal_version_fork_that_revokes_k_is_stale_and_k_is_revoked() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &set_of(&[(1, &first), (2, &k)])));
    node.seed_bundle(2, &k);
    let v6 = node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)]));
    assert_eq!(node.publish(&v6), PublishOutcome::Accepted { version: 6 });

    let fork = node
        .alice
        .device_list(6, &revoking(set_of(&[(1, &first), (2, &k)]), &k));
    assert_ne!(fork, v6);
    assert_eq!(node.publish(&fork), PublishOutcome::Stale { current: 6 });

    assert!(!node.is_active(2, &k));
    assert_eq!(node.served(), Some(v6));
    assert_eq!(node.bundle_ids(), Vec::<u8>::new());
}

#[test]
fn a_tombstone_for_a_key_the_node_never_saw_is_added_and_a_later_list_with_it_conflicts() {
    let (first, extra, k) = (new_key(), new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &set_of(&[(1, &first)])));
    // v6 comes from a fork that never listed K.
    let v6 = node
        .alice
        .device_list(6, &set_of(&[(1, &first), (3, &extra)]));
    assert_eq!(node.publish(&v6), PublishOutcome::Accepted { version: 6 });

    let mut revoking_k = set_of(&[(1, &first), (2, &k)]);
    revoking_k.revoke(&k).unwrap();
    let v4 = node.alice.device_list(4, &revoking_k);
    assert_eq!(node.publish(&v4), PublishOutcome::Stale { current: 6 });

    let join = node
        .store
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(
        join.devices().status(&k),
        Some(DeviceStatus::Revoked(device(2)))
    );
    let v8 = node
        .alice
        .device_list(8, &set_of(&[(1, &first), (2, &k), (3, &extra)]));
    assert_eq!(node.publish(&v8), PublishOutcome::Conflict);
    assert!(
        node.bundles.calls().is_empty(),
        "K was never an active writer"
    );
}

#[test]
fn a_stale_list_without_a_new_tombstone_is_stale_even_with_a_broken_signature() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    let revoked = revoking(set_of(&[(1, &first), (2, &k)]), &k);
    node.accept(&node.alice.device_list(6, &revoked));

    // Nothing new to learn: no signature is verified, so a broken one is not seen.
    let old = node.alice.device_list(4, &revoked);
    for broken in [
        with_bad_classical_signature(&old),
        with_bad_post_quantum_signature(&old),
    ] {
        assert_eq!(node.publish(&broken), PublishOutcome::Stale { current: 6 });
    }
}

#[test]
fn a_stale_list_that_lists_k_active_while_k_is_revoked_is_stale_not_conflict() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(
        &node
            .alice
            .device_list(6, &revoking(set_of(&[(1, &first), (2, &k)]), &k)),
    );

    // Lists K as active, adds nothing the node would revoke: STALE without
    // signature work (a broken signature is not seen).
    let old = node.alice.device_list(4, &set_of(&[(1, &first), (2, &k)]));
    assert_eq!(
        node.publish(&with_bad_classical_signature(&old)),
        PublishOutcome::Stale { current: 6 }
    );
}

#[test]
fn a_stale_list_with_a_new_tombstone_and_a_broken_signature_is_invalid_and_teaches_nothing() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    node.seed_bundle(2, &k);
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));
    let before = node.store.join(&node.alice.account_id_bytes()).unwrap();

    for broken in [
        with_bad_classical_signature(&old),
        with_bad_post_quantum_signature(&old),
    ] {
        assert_eq!(
            node.publish(&broken),
            PublishOutcome::Invalid(RecordError::InvalidSignature)
        );
    }

    assert_eq!(
        node.store.join(&node.alice.account_id_bytes()).unwrap(),
        before
    );
    assert!(node.is_active(2, &k));
    assert_eq!(node.bundle_ids(), [2]);
    // The genuine copy is learned afterwards.
    assert_eq!(node.publish(&old), PublishOutcome::Stale { current: 6 });
    assert!(!node.is_active(2, &k));
}

#[test]
fn a_stale_list_takes_its_tombstones_and_nothing_else() {
    let (first, k, added) = (new_key(), new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));

    // Revokes K, adds a device, and leaves the first device out.
    let mut stale = set_of(&[(2, &k), (5, &added)]);
    stale.revoke(&k).unwrap();
    assert_eq!(
        node.publish(&node.alice.device_list(4, &stale)),
        PublishOutcome::Stale { current: 6 }
    );

    let join = node
        .store
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(join.version(), 6);
    assert_eq!(join.devices().status(&added), None);
    assert_eq!(
        join.devices().status(&first),
        Some(DeviceStatus::Active(device(1)))
    );
    assert_eq!(
        join.devices().status(&k),
        Some(DeviceStatus::Revoked(device(2)))
    );
}

#[test]
fn an_unknown_key_tombstone_under_a_held_id_leaves_the_active_holder_alone() {
    let (first, second, unknown) = (new_key(), new_key(), new_key());
    let node = Fixture::new();
    node.accept(
        &node
            .alice
            .device_list(6, &set_of(&[(1, &first), (2, &second)])),
    );
    let mut stale = set_of(&[(2, &unknown)]);
    stale.revoke(&unknown).unwrap();

    assert_eq!(
        node.publish(&node.alice.device_list(4, &stale)),
        PublishOutcome::Stale { current: 6 }
    );

    assert!(node.is_active(2, &second));
    assert_eq!(node.bundles.call_count(), 0);
}

#[test]
fn at_the_cap_an_unknown_key_tombstone_is_stale_without_signature_work_and_a_known_key_is_learned()
{
    use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    // 1 022 revoked keys, `first` and `k` active: exactly 1 024 entries.
    let mut full = set_of(&[(1, &first), (2, &k)]);
    for _ in 0..MAX_DEVICE_ENTRIES - 2 {
        let spent = new_key();
        full.add(device(3), spent).unwrap();
        full.revoke(&spent).unwrap();
    }
    assert_eq!(
        node.publish(&node.alice.device_list(6, &full)),
        PublishOutcome::Accepted { version: 6 }
    );

    // The only tombstone is a key the join has no room for.
    let unknown = new_key();
    let mut only_unknown = set_of(&[(4, &unknown)]);
    only_unknown.revoke(&unknown).unwrap();
    let without_room = node.alice.device_list(4, &only_unknown);
    assert_eq!(
        node.publish(&with_bad_classical_signature(&without_room)),
        PublishOutcome::Stale { current: 6 }
    );
    let join = node
        .store
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(join.devices().status(&unknown), None);

    // A known key is learned.
    let mut known = set_of(&[(2, &k)]);
    known.revoke(&k).unwrap();
    assert_eq!(
        node.publish(&node.alice.device_list(5, &known)),
        PublishOutcome::Stale { current: 6 }
    );
    assert!(!node.is_active(2, &k));
}

#[test]
fn a_stale_list_in_a_refused_format_teaches_nothing() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    node.ratchet_to(3);
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));

    assert_eq!(node.publish(&old), PublishOutcome::FormatRefused);

    assert!(node.is_active(2, &k));
    // A list above the floor is refused the same way, whatever it says.
    let higher = node.alice.device_list(7, &set_of(&[(1, &first), (2, &k)]));
    assert_eq!(node.publish(&higher), PublishOutcome::FormatRefused);
    assert_eq!(node.floor(), Some(6));
}

#[test]
fn a_replay_after_learning_is_signature_free_and_the_tombstone_survives_a_restart() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));
    assert_eq!(node.publish(&old), PublishOutcome::Stale { current: 6 });
    let learned = node.store.join(&node.alice.account_id_bytes()).unwrap();

    // A replay with a broken signature is stale, not invalid: nothing is verified.
    assert_eq!(
        node.publish(&with_bad_post_quantum_signature(&old)),
        PublishOutcome::Stale { current: 6 }
    );

    let restarted = node.another_handle();
    assert_eq!(
        restarted.join(&node.alice.account_id_bytes()).unwrap(),
        learned
    );
    assert!(
        restarted
            .active_device(&node.alice.account_id_bytes(), device(2))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        restarted
            .publish(&with_bad_classical_signature(&old))
            .unwrap(),
        PublishOutcome::Stale { current: 6 }
    );
}

#[test]
fn two_concurrent_stale_lists_with_the_same_tombstone_apply_it_once() {
    let (first, k) = (new_key(), new_key());
    let node = Fixture::new();
    node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
    node.seed_bundle(2, &k);
    let old = node
        .alice
        .device_list(4, &revoking(set_of(&[(1, &first), (2, &k)]), &k));

    let handles = [
        Arc::new(node.another_handle()),
        Arc::new(node.another_handle()),
    ];
    let start = Arc::new(Barrier::new(handles.len()));
    let workers: Vec<_> = handles
        .into_iter()
        .map(|handle| {
            let (start, old) = (Arc::clone(&start), old.clone());
            std::thread::spawn(move || {
                start.wait();
                handle.publish(&old).unwrap()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(worker.join().unwrap(), PublishOutcome::Stale { current: 6 });
    }

    assert_eq!(node.bundles.calls(), [(2, k.serialize())]);
    assert!(!node.is_active(2, &k));
}
