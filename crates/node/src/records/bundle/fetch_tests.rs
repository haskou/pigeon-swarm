// SPDX-License-Identifier: AGPL-3.0-only
//! `FetchBundle` (ADR 0014 sections 2.6 rule 2, 2.7, 2.11 and 2.13, "One-time
//! prekeys" and "Rate limit"): consume on fetch, the user's rate limits, and
//! the one shape of a bundle served without a one-time prekey.

use std::collections::BTreeSet;

use super::test_support::{Device, Node, fresh_keys, prefix, set_of};
use super::{BundleFetchOutcome, BundleStore as _};
use crate::records::RecordStoreError;
use crate::records::device_list::DeviceListStore as _;
use crate::records::prekeys::PrekeyPublishOutcome;
use pigeon_crypto::device::DeviceId;

/// Alice's device 1 with a bundle and a pool of `keys` keys.
fn node_with_pool(keys: usize) -> (Node, Device) {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 1);
    if keys > 0 {
        node.fill_pool(&device, 1, keys);
    }
    (node, device)
}

/// A bundle served without a one-time prekey.
fn is_served_without_a_key(outcome: &BundleFetchOutcome) -> bool {
    matches!(
        outcome,
        BundleFetchOutcome::Served {
            one_time_prekey: None,
            ..
        }
    )
}

/// Takes keys for `requester` until one is refused; how many it got.
fn take_all(node: &Node, number: u32, seconds: u64) -> usize {
    let mut taken = 0;
    while Node::handed_out(&node.fetch(1, Some(prefix(number)), seconds)).is_some() {
        taken += 1;
        assert!(taken <= 1_000, "the limits never stop");
    }
    taken
}

#[test]
fn a_fetch_hands_out_the_oldest_key_and_deletes_it() {
    let (node, _device) = node_with_pool(4);
    let pool = node.pool_ids(1);
    assert_eq!(
        Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)),
        Some(pool[0])
    );
    assert_eq!(node.pool_ids(1), pool[1..]);
}

#[test]
fn two_fetches_never_return_the_same_key() {
    let (node, _device) = node_with_pool(4);
    let first = Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)).unwrap();
    let second = Node::handed_out(&node.fetch(1, Some(prefix(2)), 0)).unwrap();
    let third = Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)).unwrap();
    assert_eq!(BTreeSet::from([first, second, third]).len(), 3);
}

#[test]
fn concurrent_fetches_never_return_the_same_key() {
    let (node, _device) = node_with_pool(10);
    let account = node.alice.account_id_bytes();
    let start = node.at(0);
    let device_id = DeviceId::new(1).unwrap();
    let store = &node.store;
    let handed_out: Vec<u32> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..10)
            .map(|number| {
                scope.spawn(move || {
                    match store
                        .fetch_bundle(&account, device_id, Some(prefix(number)), start)
                        .unwrap()
                    {
                        BundleFetchOutcome::Served {
                            one_time_prekey, ..
                        } => one_time_prekey.map(|prekey| prekey.id),
                        BundleFetchOutcome::NotFound => None,
                    }
                })
            })
            .collect();
        threads
            .into_iter()
            .filter_map(|thread| thread.join().unwrap())
            .collect()
    });
    assert_eq!(handed_out.len(), 10);
    assert_eq!(handed_out.iter().collect::<BTreeSet<_>>().len(), 10);
    assert_eq!(node.pool_ids(1), Vec::<u32>::new());
}

#[test]
fn a_connection_without_an_ip_source_gets_no_key_and_costs_the_pool_nothing() {
    let (node, _device) = node_with_pool(3);
    let pool = node.pool_ids(1);
    assert!(is_served_without_a_key(&node.fetch(1, None, 0)));
    assert_eq!(node.pool_ids(1), pool);
}

#[test]
fn no_pool_an_empty_pool_a_limited_requester_and_an_unknown_requester_look_alike() {
    let node = Node::new();
    let devices: Vec<Device> = (1..=4).map(Device::new).collect();
    node.alice_list(1, &set_of(&devices.iter().collect::<Vec<_>>()));
    for device in &devices {
        node.publish_bundle(device, 1);
    }
    // Device 1: no pool. Device 2: a pool of one that is taken. Device 3: a
    // pool the requester is not allowed to take more from. Device 4: a pool,
    // asked by an unknown requester.
    node.fill_pool(&devices[1], 1, 1);
    node.fill_pool(&devices[2], 1, 8);
    node.fill_pool(&devices[3], 1, 1);
    assert!(Node::handed_out(&node.fetch(2, Some(prefix(1)), 0)).is_some());
    for _ in 0..5 {
        let _ = node.fetch(3, Some(prefix(1)), 0);
    }
    let outcomes = [
        node.fetch(1, Some(prefix(1)), 0),
        node.fetch(2, Some(prefix(1)), 0),
        node.fetch(3, Some(prefix(1)), 0),
        node.fetch(4, None, 0),
    ];
    for outcome in &outcomes {
        assert!(is_served_without_a_key(outcome), "{outcome:?}");
    }
}

#[test]
fn the_first_five_fetches_of_a_requester_get_a_key_the_sixth_does_not_and_one_is_regained_after_360_seconds()
 {
    let (node, _device) = node_with_pool(20);
    for _ in 0..5 {
        assert!(Node::handed_out(&node.fetch(1, Some(prefix(1)), 0)).is_some());
    }
    assert!(is_served_without_a_key(&node.fetch(1, Some(prefix(1)), 0)));
    assert_eq!(node.pool_ids(1).len(), 15, "a refused fetch takes nothing");
    assert!(is_served_without_a_key(&node.fetch(
        1,
        Some(prefix(1)),
        359
    )));
    assert!(Node::handed_out(&node.fetch(1, Some(prefix(1)), 360)).is_some());
    assert!(is_served_without_a_key(&node.fetch(
        1,
        Some(prefix(1)),
        360
    )));
}

#[test]
fn a_second_requester_is_independent() {
    let (node, _device) = node_with_pool(20);
    assert_eq!(take_all(&node, 1, 0), 5);
    assert_eq!(take_all(&node, 2, 0), 5);
}

#[test]
fn the_two_hundred_and_first_key_in_an_hour_is_not_handed_out_and_a_requester_over_its_limit_does_not_use_up_the_budget()
 {
    let (node, device) = node_with_pool(0);
    let mut sequence = 1;
    let mut refill = |node: &Node| {
        sequence += 1;
        node.fill_pool(&device, sequence, 100);
    };
    refill(&node);
    let mut handed_out = 0;
    // Requester 0 takes its five and then keeps asking: none of that may count.
    for _ in 0..25 {
        if Node::handed_out(&node.fetch(1, Some(prefix(0)), 0)).is_some() {
            handed_out += 1;
        }
    }
    assert_eq!(handed_out, 5);
    for number in 1..40 {
        for _ in 0..5 {
            if node.pool_ids(1).is_empty() {
                refill(&node);
            }
            assert!(
                Node::handed_out(&node.fetch(1, Some(prefix(number)), 0)).is_some(),
                "requester {number} was refused before the target's 200"
            );
            handed_out += 1;
        }
    }
    assert_eq!(handed_out, 200);
    if node.pool_ids(1).is_empty() {
        refill(&node);
    }
    assert!(is_served_without_a_key(&node.fetch(
        1,
        Some(prefix(500)),
        0
    )));
    assert!(!node.pool_ids(1).is_empty(), "the pool is not what refused");
    // An hour later the window has slid.
    assert!(Node::handed_out(&node.fetch(1, Some(prefix(500)), 3_600)).is_some());
}

#[test]
fn nothing_is_charged_when_the_pool_is_empty() {
    let (node, device) = node_with_pool(0);
    for _ in 0..10 {
        assert!(is_served_without_a_key(&node.fetch(1, Some(prefix(1)), 0)));
    }
    node.fill_pool(&device, 2, 10);
    assert_eq!(take_all(&node, 1, 0), 5);
}

#[test]
fn a_store_that_fails_hands_nothing_out_and_charges_nothing() {
    let (node, _device) = node_with_pool(10);
    let pool = node.pool_ids(1);
    let raw = node.raw();
    raw.execute_batch(
        "CREATE TRIGGER nd_fail_delete BEFORE DELETE ON one_time_prekeys
         BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
    )
    .unwrap();
    for _ in 0..10 {
        assert!(matches!(
            node.store.fetch_bundle(
                &node.alice.account_id_bytes(),
                DeviceId::new(1).unwrap(),
                Some(prefix(1)),
                node.at(0)
            ),
            Err(RecordStoreError::Database(_))
        ));
    }
    assert_eq!(node.pool_ids(1), pool);
    raw.execute_batch("DROP TRIGGER nd_fail_delete;").unwrap();
    // Ten failed attempts spent no token of the requester.
    assert_eq!(take_all(&node, 1, 0), 5);
}

#[test]
fn a_device_without_a_bundle_or_an_account_without_a_device_is_not_found() {
    let (node, _device) = node_with_pool(2);
    assert_eq!(
        node.fetch(2, Some(prefix(1)), 0),
        BundleFetchOutcome::NotFound
    );
    let fetched = node
        .store
        .fetch_bundle(
            &node.bob.account_id_bytes(),
            DeviceId::new(1).unwrap(),
            Some(prefix(1)),
            node.at(0),
        )
        .unwrap();
    assert_eq!(fetched, BundleFetchOutcome::NotFound);
    assert_eq!(node.pool_ids(1).len(), 2);
}

#[test]
fn a_corrupt_join_refuses_the_fetch_and_hands_nothing_out() {
    let (node, _device) = node_with_pool(2);
    node.raw()
        .execute("UPDATE device_lists SET join_state = x'00'", [])
        .unwrap();
    assert!(matches!(
        node.store.fetch_bundle(
            &node.alice.account_id_bytes(),
            DeviceId::new(1).unwrap(),
            Some(prefix(1)),
            node.at(0)
        ),
        Err(RecordStoreError::CorruptJoin(_))
    ));
    assert_eq!(node.pool_ids(1).len(), 2);
}

#[test]
fn a_served_key_with_the_bundle_starts_a_session_bundle() {
    let (node, device) = node_with_pool(0);
    let keys = fresh_keys(1);
    assert!(matches!(
        node.store
            .publish_prekeys(&node.batch(&device, 2, keys.clone()))
            .unwrap(),
        PrekeyPublishOutcome::Stored { stored: 1, .. }
    ));
    let BundleFetchOutcome::Served {
        bundle,
        one_time_prekey,
    } = node.fetch(1, Some(prefix(1)), 0)
    else {
        panic!("served");
    };
    assert_eq!(one_time_prekey, Some(keys[0]));
    let holder = node
        .lists
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .and_then(|join| join.active_device(device.device_id()))
        .unwrap();
    let decoded = pigeon_proto::directory::DeviceBundle::decode(&bundle).unwrap();
    let verified = pigeon_crypto::device_bundle::VerifiedDeviceBundle::verify_gated(
        &decoded,
        node.alice.keys(),
        &holder,
        &mut node.gate.slot(),
    )
    .unwrap();
    assert!(
        verified
            .public_bundle(one_time_prekey.as_ref())
            .unwrap()
            .has_one_time_prekey()
    );
}

#[test]
fn fetches_that_wait_for_the_writer_together_never_pass_the_burst() {
    let (node, _device) = node_with_pool(20);
    let account = node.alice.account_id_bytes();
    let start = node.at(0);
    let device_id = DeviceId::new(1).unwrap();
    let store = &node.store;
    // The burst is 5. Eight fetches of one requester pass the cheap check before any of them
    // is charged, because the writer is held; they then queue for it.
    let writer = node.docs.database_for_tests().writer();
    let handed_out: usize = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    match store
                        .fetch_bundle(&account, device_id, Some(prefix(1)), start)
                        .unwrap()
                    {
                        BundleFetchOutcome::Served {
                            one_time_prekey, ..
                        } => one_time_prekey.is_some(),
                        BundleFetchOutcome::NotFound => false,
                    }
                })
            })
            .collect();
        std::thread::sleep(std::time::Duration::from_millis(500));
        drop(writer);
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .filter(|handed| *handed)
            .count()
    });
    assert_eq!(handed_out, 5, "the check and the charge are one step");
    assert_eq!(node.pool_ids(1).len(), 15);
}
