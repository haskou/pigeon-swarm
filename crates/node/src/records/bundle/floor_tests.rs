// SPDX-License-Identifier: AGPL-3.0-only
//! The floors of bundles and batches belong to a key and outlive its purge (ADR
//! 0014 section 2.6, "The purge deletes the bytes and the keys, never the
//! floors"): one row per (account, device authentication key), raised on every
//! accepted write, kept when the key stops being the active holder, and deleted
//! only with the account.

use pigeon_crypto::identity_records::device_list::DeviceSet;

use super::test_support::{
    Device, Node, bundle_bytes, fresh_keys, revoking, set_of, standby_and_active,
};
use super::{BundlePublishOutcome, BundleStore as _};
use crate::records::delete_guard;
use crate::records::device_list::DeviceListStore as _;
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::refusal::Refusal;
use pigeon_crypto::mothers::Account;

/// What a floor row holds: the highest accepted bundle version and batch
/// sequence, each absent until the key published one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    bundle_version: Option<u64>,
    batch_sequence: Option<u64>,
}

fn number_of(bytes: Option<Vec<u8>>) -> Option<u64> {
    bytes.map(|bytes| u64::from_be_bytes(bytes.try_into().expect("eight bytes")))
}

/// Deletes every floor row as a removal helper would: inside a transaction with
/// the delete flag set, cleared before the commit.
fn delete_all_floors_as_helper(node: &Node) {
    let mut connection = node.raw();
    let transaction = connection.transaction().unwrap();
    delete_guard::with_deletes(&transaction, || {
        transaction.execute("DELETE FROM device_floors", [])?;
        Ok(())
    })
    .unwrap();
    transaction.commit().unwrap();
}

/// The floor row of `device`, as Alice's account has it in the file.
fn floor_of(node: &Node, device: &Device) -> Option<Floor> {
    floor_of_account(node, &node.alice, device)
}

fn floor_of_account(node: &Node, account: &Account, device: &Device) -> Option<Floor> {
    node.raw()
        .query_row(
            "SELECT bundle_version, batch_sequence FROM device_floors
             WHERE account_id = ?1 AND device_key = ?2",
            rusqlite::params![
                account.account_id_bytes().as_slice(),
                device.public.serialize().as_slice()
            ],
            |row| {
                Ok(Floor {
                    bundle_version: number_of(row.get(0)?),
                    batch_sequence: number_of(row.get(1)?),
                })
            },
        )
        .map(Some)
        .or_else(|error| match error {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })
        .unwrap()
}

fn bundle_outcome(node: &Node, device: &Device, version: u64) -> BundlePublishOutcome {
    let record = bundle_bytes(&node.alice, device, version);
    node.store.publish_bundle(&record).unwrap()
}

fn batch_outcome(node: &Node, device: &Device, sequence: u64) -> PrekeyPublishOutcome {
    let record = node.batch(device, sequence, fresh_keys(1));
    node.store.publish_prekeys(&record).unwrap()
}

/// The rows a device id holds: bundle, pool state, pool keys.
fn device_rows(node: &Node, device_id: u8) -> (i64, i64, i64) {
    let count = |table: &str| -> i64 {
        node.raw()
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE account_id = ?1 AND device_id = ?2"),
                rusqlite::params![node.alice.account_id_bytes().as_slice(), device_id],
                |row| row.get(0),
            )
            .unwrap()
    };
    (
        count("device_bundles"),
        count("prekey_pools"),
        count("one_time_prekeys"),
    )
}

/// K1 (id 1) published bundle 7 and batch 4, then lost the id to a larger key
/// K2 (standby: purged) and got it back when K2 was revoked.
fn key_that_is_active_again() -> (Node, Device) {
    let (standby, active, both) = standby_and_active(1);
    let node = Node::new();
    node.alice_list(1, &set_of(&[&standby]));
    node.publish_bundle(&standby, 7);
    node.fill_pool(&standby, 4, 3);
    node.alice_list(2, &both);
    assert_eq!(device_rows(&node, 1), (0, 0, 0), "K1 is standby: purged");
    node.alice_list(3, &revoking(both, &active));
    (node, standby)
}

#[test]
fn the_purge_keeps_the_floor_and_deletes_the_bundle_and_the_pool() {
    let (first, k) = (Device::new(1), Device::new(2));
    let node = Node::new();
    let listed = set_of(&[&first, &k]);
    node.alice_list(1, &listed);
    node.publish_bundle(&k, 3);
    node.publish_bundle(&k, 7);
    node.fill_pool(&k, 2, 3);
    node.fill_pool(&k, 4, 2);
    assert_eq!(device_rows(&node, 2), (1, 1, 5));

    node.alice_list(2, &revoking(listed, &k));

    assert_eq!(device_rows(&node, 2), (0, 0, 0), "bytes and keys are gone");
    assert_eq!(
        floor_of(&node, &k),
        Some(Floor {
            bundle_version: Some(7),
            batch_sequence: Some(4)
        }),
        "the highest version and the highest sequence stay"
    );
}

#[test]
fn a_key_that_is_active_again_refuses_a_bundle_at_or_below_its_old_floor() {
    let (node, k1) = key_that_is_active_again();

    assert_eq!(
        bundle_outcome(&node, &k1, 5),
        BundlePublishOutcome::Stale { current: 7 }
    );
    assert_eq!(
        bundle_outcome(&node, &k1, 7),
        BundlePublishOutcome::Stale { current: 7 },
        "an equal version is stale too: there are no stored bytes to compare"
    );
    assert_eq!(node.stored_bundle(1), None, "nothing was stored");
    assert_eq!(
        bundle_outcome(&node, &k1, 8),
        BundlePublishOutcome::Accepted { version: 8 }
    );
    assert_eq!(floor_of(&node, &k1).unwrap().bundle_version, Some(8));

    // Control: the same history without the kept row accepts the old bundle.
    let (control, k1) = key_that_is_active_again();
    delete_all_floors_as_helper(&control);
    assert_eq!(
        bundle_outcome(&control, &k1, 5),
        BundlePublishOutcome::Accepted { version: 5 }
    );
}

#[test]
fn a_key_that_is_active_again_refuses_a_batch_at_or_below_its_old_sequence() {
    let (node, k1) = key_that_is_active_again();

    assert_eq!(
        batch_outcome(&node, &k1, 2),
        PrekeyPublishOutcome::Stale { current: 4 }
    );
    assert_eq!(
        batch_outcome(&node, &k1, 4),
        PrekeyPublishOutcome::Stale { current: 4 },
        "an equal sequence is stale too: there is no stored digest to compare"
    );
    assert_eq!(node.pool_ids(1), Vec::<u32>::new(), "nothing was stored");
    assert!(matches!(
        batch_outcome(&node, &k1, 5),
        PrekeyPublishOutcome::Stored { stored: 1, .. }
    ));
    assert_eq!(floor_of(&node, &k1).unwrap().batch_sequence, Some(5));

    // Control: without the kept row the old sequence is accepted.
    let (control, k1) = key_that_is_active_again();
    delete_all_floors_as_helper(&control);
    assert!(matches!(
        batch_outcome(&control, &k1, 2),
        PrekeyPublishOutcome::Stored { .. }
    ));
}

#[test]
fn a_new_holder_of_a_reused_id_starts_at_its_own_floor() {
    let node = Node::new();
    let (old, new) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&old]));
    node.publish_bundle(&old, 90);
    node.fill_pool(&old, 50, 2);
    let mut handover = revoking(set_of(&[&old]), &old);
    handover.add(new.device_id(), new.public).unwrap();
    node.alice_list(2, &handover);

    // The new holder is not held back by the old holder's floor.
    node.publish_bundle(&new, 1);
    node.fill_pool(&new, 1, 2);

    assert_eq!(
        floor_of(&node, &new),
        Some(Floor {
            bundle_version: Some(1),
            batch_sequence: Some(1)
        })
    );
    // The old holder's floor is untouched, and the old holder cannot write.
    assert_eq!(
        floor_of(&node, &old),
        Some(Floor {
            bundle_version: Some(90),
            batch_sequence: Some(50)
        })
    );
    assert_eq!(
        bundle_outcome(&node, &old, 91),
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

#[test]
fn removing_an_account_deletes_its_floor_rows() {
    let node = Node::new();
    let (alices, bobs) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&alices]));
    node.bob_list(1, &set_of(&[&bobs]));
    node.publish_bundle(&alices, 2);
    node.fill_pool(&alices, 2, 1);
    let bundle = bundle_bytes(&node.bob, &bobs, 4);
    assert!(matches!(
        node.store.publish_bundle(&bundle).unwrap(),
        BundlePublishOutcome::Accepted { .. }
    ));
    assert_eq!(node.rows("device_floors", &node.alice), 1);
    assert_eq!(node.rows("device_floors", &node.bob), 1);

    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );

    assert_eq!(node.rows("device_floors", &node.alice), 0);
    assert_eq!(node.rows("device_floors", &node.bob), 1, "only its own");
}

#[test]
fn each_accepted_write_raises_the_one_row_of_its_key() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    assert_eq!(floor_of(&node, &device), None, "no write, no row");

    node.publish_bundle(&device, 1);
    assert_eq!(
        floor_of(&node, &device),
        Some(Floor {
            bundle_version: Some(1),
            batch_sequence: None
        })
    );
    node.fill_pool(&device, 1, 1);
    node.publish_bundle(&device, 2);
    node.fill_pool(&device, 3, 1);

    assert_eq!(node.rows("device_floors", &node.alice), 1);
    assert_eq!(
        floor_of(&node, &device),
        Some(Floor {
            bundle_version: Some(2),
            batch_sequence: Some(3)
        })
    );
}

#[test]
fn a_refused_write_leaves_the_floor_where_it_was() {
    let node = Node::new();
    let device = Device::new(1);
    node.alice_list(1, &set_of(&[&device]));
    node.publish_bundle(&device, 5);
    node.fill_pool(&device, 5, 1);
    let before = floor_of(&node, &device);

    assert_eq!(
        bundle_outcome(&node, &device, 4),
        BundlePublishOutcome::Stale { current: 5 }
    );
    assert_eq!(
        batch_outcome(&node, &device, 4),
        PrekeyPublishOutcome::Stale { current: 5 }
    );

    assert_eq!(floor_of(&node, &device), before);
}

/// The keys that have a floor row of Alice's, in the file.
fn floor_keys(node: &Node) -> Vec<Vec<u8>> {
    let connection = node.raw();
    let mut statement = connection
        .prepare("SELECT device_key FROM device_floors WHERE account_id = ?1")
        .unwrap();
    statement
        .query_map([node.alice.account_id_bytes().as_slice()], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn floor_rows_are_bounded_by_the_join() {
    let node = Node::new();
    let devices: Vec<Device> = (1..=4).map(Device::new).collect();
    let stranger = Device::new(9);
    let mut listed = DeviceSet::new();
    for device in &devices {
        listed.add(device.device_id(), device.public).unwrap();
    }
    node.alice_list(1, &listed);

    // Many accepted writes of every listed key: still one row per key.
    for device in &devices {
        for version in 1..=3 {
            node.publish_bundle(device, version);
        }
        node.fill_pool(device, 1, 1);
        node.fill_pool(device, 2, 1);
    }
    // A key that no list names gets no row, from either kind of write.
    assert_eq!(
        bundle_outcome(&node, &stranger, 1),
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    assert_eq!(
        batch_outcome(&node, &stranger, 1),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    // A revoked key keeps its row, and cannot add another.
    let revoked = revoking(listed, &devices[0]);
    node.alice_list(2, &revoked);
    assert_eq!(
        bundle_outcome(&node, &devices[0], 9),
        BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );

    let keys = floor_keys(&node);
    assert_eq!(keys.len(), devices.len(), "one row per key");
    let join = node
        .lists
        .join(&node.alice.account_id_bytes())
        .unwrap()
        .unwrap();
    for key in keys {
        let in_join = join
            .devices()
            .active()
            .iter()
            .map(|(_, key)| key.serialize().to_vec())
            .chain(
                join.devices()
                    .revoked()
                    .iter()
                    .map(|key| key.serialize().to_vec()),
            )
            .any(|entry| entry == key);
        assert!(in_join, "a floor row whose key the join does not hold");
    }
}
