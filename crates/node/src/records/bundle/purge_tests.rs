// SPDX-License-Identifier: AGPL-3.0-only
//! The purge of a revoked key's bundle and pool (ADR 0014 sections 2.6 and
//! 2.13, "Revival" and "Lists refused as `CONFLICT`"): it runs inside the
//! `DeviceList` write, only deletes, and never commits.

use std::sync::{Arc, Mutex};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use super::test_support::{
    Device, Node, batch_for, bundle_bytes, fresh_keys, prefix, revoking, set_of,
};
use super::{BundleFetchOutcome, BundlePurge, BundleStore as _};
use crate::records::RecordStoreError;
use crate::records::device_list::{
    DeviceListStore as _, DevicePurge, PublishOutcome, PurgeScope, SqliteDeviceListStore,
};
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::refusal::Refusal;
use crate::store::lock;

/// Devices: `first` at id 1, K at id 2, J at id 3.
struct Devices {
    first: Device,
    k: Device,
    j: Device,
}

impl Devices {
    fn new() -> Self {
        Self {
            first: Device::new(1),
            k: Device::new(2),
            j: Device::new(3),
        }
    }

    fn all_listed(&self) -> pigeon_crypto::identity_records::device_list::DeviceSet {
        set_of(&[&self.first, &self.k, &self.j])
    }
}

/// The node holds `list` and a bundle and a pool of 3 keys for K and J.
fn node_with_bundles(devices: &Devices, version: u64) -> Node {
    let node = Node::new();
    node.alice_list(version, &devices.all_listed());
    for device in [&devices.k, &devices.j] {
        node.publish_bundle(device, 1);
        node.fill_pool(device, 1, 3);
    }
    node
}

fn key_is_refused(node: &Node, device: &Device) {
    let bundle = bundle_bytes(&node.alice, device, 7);
    assert_eq!(
        node.store.publish_bundle(&bundle).unwrap(),
        super::BundlePublishOutcome::Refused(Refusal::DeviceNotActive)
    );
    let batch = node.batch(device, 7, fresh_keys(1));
    assert_eq!(
        node.store.publish_prekeys(&batch).unwrap(),
        PrekeyPublishOutcome::Refused(Refusal::DeviceNotActive)
    );
}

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

#[test]
fn v6_first_then_a_stale_v4_that_revokes_k_purges_k_in_the_same_transaction() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices, 6);
    assert_eq!(device_rows(&node, 2), (1, 1, 3));

    let v4 = node.alice_list_bytes(4, &revoking(devices.all_listed(), &devices.k));
    assert_eq!(
        node.lists.publish(&v4).unwrap(),
        PublishOutcome::Stale { current: 6 }
    );

    assert_eq!(device_rows(&node, 2), (0, 0, 0));
    assert_eq!(device_rows(&node, 3), (1, 1, 3), "J keeps its rows");
    key_is_refused(&node, &devices.k);
    assert_eq!(
        node.fetch(2, Some(prefix(1)), 0),
        BundleFetchOutcome::NotFound
    );
    assert!(matches!(
        node.fetch(3, Some(prefix(1)), 0),
        BundleFetchOutcome::Served { .. }
    ));
}

#[test]
fn a_conflict_list_that_revokes_j_purges_j_and_j_can_no_longer_write() {
    let devices = Devices::new();
    let node = Node::new();
    node.alice_list(1, &devices.all_listed());
    // v4 revokes K and lists J.
    let v4 = revoking(devices.all_listed(), &devices.k);
    node.alice_list(4, &v4);
    node.publish_bundle(&devices.j, 1);
    node.fill_pool(&devices.j, 1, 2);
    assert_eq!(device_rows(&node, 3), (1, 1, 2));

    // v6 lists K and revokes J.
    let v6 = node.alice_list_bytes(6, &revoking(devices.all_listed(), &devices.j));
    assert_eq!(node.lists.publish(&v6).unwrap(), PublishOutcome::Conflict);

    assert_eq!(device_rows(&node, 3), (0, 0, 0));
    key_is_refused(&node, &devices.j);
    key_is_refused(&node, &devices.k);
    assert_eq!(
        node.fetch(3, Some(prefix(1)), 0),
        BundleFetchOutcome::NotFound
    );
}

#[test]
fn a_purge_deletes_what_the_revoked_key_wrote_and_nothing_else() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices, 1);
    // Bob has a device 2, too, with a bundle and a pool.
    let bobs = Device::new(2);
    node.bob_list(1, &set_of(&[&bobs]));
    let bundle = bundle_bytes(&node.bob, &bobs, 1);
    assert!(matches!(
        node.store.publish_bundle(&bundle).unwrap(),
        super::BundlePublishOutcome::Accepted { .. }
    ));
    let batch = batch_for(&node.peer, &node.bob, &bobs, 1, fresh_keys(2));
    assert!(matches!(
        node.store.publish_prekeys(&batch).unwrap(),
        PrekeyPublishOutcome::Stored { stored: 2, .. }
    ));
    let docs = node.rows("identity_docs", &node.alice);
    let floors = node.rows("device_floors", &node.alice);

    node.alice_list(2, &revoking(devices.all_listed(), &devices.k));

    assert_eq!(device_rows(&node, 2), (0, 0, 0));
    assert_eq!(device_rows(&node, 3), (1, 1, 3));
    assert_eq!(node.rows("device_bundles", &node.bob), 1);
    assert_eq!(node.rows("one_time_prekeys", &node.bob), 2);
    assert_eq!(node.rows("identity_docs", &node.alice), docs);
    assert_eq!(node.rows("device_lists", &node.alice), 1);
    assert_eq!(
        node.rows("device_floors", &node.alice),
        floors,
        "the purge keeps the floors"
    );
}

/// Runs [`BundlePurge`] inside its own transaction, the way the `DeviceList`
/// write runs it, and commits.
fn purge_as_helper(node: &Node, device_id: u8, key: &DeviceAuthPublicKey) {
    let mut connection = node.raw();
    let transaction = connection.transaction().unwrap();
    let scope = PurgeScope::new(&transaction);
    BundlePurge
        .purge(
            &scope,
            node.alice.keys().account_id(),
            DeviceId::new(device_id).unwrap(),
            key,
        )
        .unwrap();
    transaction.commit().unwrap();
}

#[test]
fn a_purge_of_the_old_key_leaves_the_rows_of_the_new_holder_of_the_id() {
    let node = Node::new();
    let (old, new) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&old]));
    let mut devices = revoking(set_of(&[&old]), &old);
    devices.add(new.device_id(), new.public).unwrap();
    node.alice_list(2, &devices);
    node.publish_bundle(&new, 1);
    node.fill_pool(&new, 1, 2);

    // What the purge of the old key runs, with the old key.
    purge_as_helper(&node, 1, &old.public);
    assert_eq!(device_rows(&node, 1), (1, 1, 2));

    // And with the key that wrote the rows.
    purge_as_helper(&node, 1, &new.public);
    assert_eq!(device_rows(&node, 1), (0, 0, 0));
}

/// A purge that lets [`BundlePurge`] work and then looks at the connection it
/// was lent, or fails, as a broken disk would.
struct Probe {
    fail_after: bool,
    seen: Mutex<Vec<Observation>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Observation {
    in_transaction_before: bool,
    in_transaction_after: bool,
    rows_changed: u64,
    other_rows: Vec<i64>,
}

/// Rows of the tables that a purge must not touch.
fn untouched_rows(scope: &PurgeScope<'_>) -> Vec<i64> {
    ["identity_docs", "profiles", "device_lists"]
        .iter()
        .map(|table| {
            scope
                .connection()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap()
        })
        .collect()
}

impl DevicePurge for Probe {
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        let before = (
            !scope.connection().is_autocommit(),
            scope.connection().total_changes(),
            untouched_rows(scope),
        );
        BundlePurge.purge(scope, account_id, device_id, key)?;
        lock(&self.seen).push(Observation {
            in_transaction_before: before.0,
            in_transaction_after: !scope.connection().is_autocommit(),
            rows_changed: scope.connection().total_changes() - before.1,
            other_rows: untouched_rows(scope)
                .iter()
                .zip(&before.2)
                .map(|(after, before)| after - before)
                .collect(),
        });
        if self.fail_after {
            return Err(RecordStoreError::Collaborator("disk full".into()));
        }
        Ok(())
    }
}

fn node_with_probe(
    devices: &Devices,
    fail_after: bool,
) -> (Node, SqliteDeviceListStore, Arc<Probe>) {
    let node = node_with_bundles(devices, 1);
    let probe = Arc::new(Probe {
        fail_after,
        seen: Mutex::new(Vec::new()),
    });
    let lists = SqliteDeviceListStore::open(
        &node.path,
        node.docs.clone(),
        probe.clone(),
        node.gate.clone(),
    )
    .unwrap();
    (node, lists, probe)
}

#[test]
fn the_purge_only_deletes_inside_the_lent_transaction_and_never_commits() {
    let devices = Devices::new();
    let (node, lists, probe) = node_with_probe(&devices, false);
    let revoked = node.alice_list_bytes(2, &revoking(devices.all_listed(), &devices.k));
    assert!(matches!(
        lists.publish(&revoked).unwrap(),
        PublishOutcome::Accepted { version: 2 }
    ));
    let seen = lock(&probe.seen).clone();
    assert_eq!(
        seen,
        [Observation {
            in_transaction_before: true,
            // Still inside the transaction of the write: no commit, no rollback.
            in_transaction_after: true,
            // The bundle row, the pool row and its three keys, and the delete
            // flag row (set, then cleared); nothing else.
            rows_changed: 1 + 1 + 3 + 2,
            other_rows: vec![0, 0, 0],
        }]
    );
}

#[test]
fn what_the_purge_deleted_comes_back_when_the_write_that_called_it_fails() {
    let devices = Devices::new();
    let (node, lists, probe) = node_with_probe(&devices, true);
    let revoked = node.alice_list_bytes(2, &revoking(devices.all_listed(), &devices.k));
    assert!(matches!(
        lists.publish(&revoked),
        Err(RecordStoreError::Collaborator(_))
    ));
    assert_eq!(lock(&probe.seen).len(), 1, "the purge ran and deleted");
    // Had the purge committed, K's rows would be gone and the list stored.
    assert_eq!(device_rows(&node, 2), (1, 1, 3));
    assert_eq!(
        node.lists
            .join(&node.alice.account_id_bytes())
            .unwrap()
            .unwrap()
            .version(),
        1
    );
    assert!(matches!(
        node.fetch(2, Some(prefix(1)), 0),
        BundleFetchOutcome::Served { .. }
    ));
    // The rollback took the delete flag with the deleted rows: a delete outside
    // a helper is refused again.
    let writer = node.docs.database_for_tests().writer();
    let flags: i64 = writer
        .query_row("SELECT count(*) FROM record_delete_flag", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(flags, 0);
    let error = writer
        .execute("DELETE FROM device_bundles", [])
        .unwrap_err();
    assert!(is_guard_abort(&error), "{error}");
}

fn is_guard_abort(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, Some(message))
            if failure.code == rusqlite::ErrorCode::ConstraintViolation
                && message == crate::records::delete_guard::GUARD_ABORT_MESSAGE
    )
}

#[test]
fn a_direct_delete_of_a_bundle_or_pool_row_outside_the_purge_is_refused() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices, 1);
    let writer = node.docs.database_for_tests().writer();

    for table in [
        "device_bundles",
        "prekey_pools",
        "one_time_prekeys",
        "device_floors",
    ] {
        let error = writer
            .execute(
                &format!("DELETE FROM {table} WHERE account_id = ?1"),
                [node.alice.account_id_bytes().as_slice()],
            )
            .unwrap_err();
        assert!(is_guard_abort(&error), "{table}: {error}");
    }
    assert_eq!(device_rows(&node, 2), (1, 1, 3));
    assert_eq!(device_rows(&node, 3), (1, 1, 3));
}

#[test]
fn a_purge_outside_a_transaction_is_refused_and_deletes_nothing() {
    let devices = Devices::new();
    let node = node_with_bundles(&devices, 1);
    let connection = node.raw();
    let scope = PurgeScope::new(&connection);

    let result = BundlePurge.purge(
        &scope,
        node.alice.keys().account_id(),
        DeviceId::new(2).unwrap(),
        &devices.k.public,
    );

    assert!(matches!(
        result,
        Err(RecordStoreError::DeleteGuardOutsideTransaction)
    ));
    assert_eq!(device_rows(&node, 2), (1, 1, 3));
}
