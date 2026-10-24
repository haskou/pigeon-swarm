// SPDX-License-Identifier: AGPL-3.0-only
//! The purge of a revoked key's bundle and pool (ADR 0014 sections 2.6 and
//! 2.13, "Revival" and "Lists refused as `CONFLICT`"; PS-309 review): it runs
//! inside the `DeviceList` write, only deletes, and never commits.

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
use crate::records::prekeys::{PrekeyPublishOutcome, pool};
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
                rusqlite::params![node.alice.bytes().as_slice(), device_id],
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

    node.alice_list(2, &revoking(devices.all_listed(), &devices.k));

    assert_eq!(device_rows(&node, 2), (0, 0, 0));
    assert_eq!(device_rows(&node, 3), (1, 1, 3));
    assert_eq!(node.rows("device_bundles", &node.bob), 1);
    assert_eq!(node.rows("one_time_prekeys", &node.bob), 2);
    assert_eq!(node.rows("identity_docs", &node.alice), docs);
    assert_eq!(node.rows("device_lists", &node.alice), 1);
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
    let account = node.alice.bytes();
    let connection = node.raw();

    // What the purge of the old key runs, with the old key.
    super::schema::delete_written_by(&connection, &account, 1, &old.public.serialize()).unwrap();
    pool::delete_written_by(&connection, &account, 1, &old.public.serialize()).unwrap();
    assert_eq!(device_rows(&node, 1), (1, 1, 2));

    // And with the key that wrote the rows.
    super::schema::delete_written_by(&connection, &account, 1, &new.public.serialize()).unwrap();
    pool::delete_written_by(&connection, &account, 1, &new.public.serialize()).unwrap();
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
    let lists = SqliteDeviceListStore::open(&node.path, node.docs.clone(), probe.clone()).unwrap();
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
            // The bundle row, the pool row and its three keys, and nothing else.
            rows_changed: 1 + 1 + 3,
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
            .join(&node.alice.bytes())
            .unwrap()
            .unwrap()
            .version(),
        1
    );
    assert!(matches!(
        node.fetch(2, Some(prefix(1)), 0),
        BundleFetchOutcome::Served { .. }
    ));
}

/// Tokens that a purge must not contain, lowercase because the scan lowercases
/// the source (SQL is case-insensitive): a commit, a rollback, a transaction
/// or savepoint of its own, or any statement that is not a `DELETE`.
const FORBIDDEN: [&str; 19] = [
    ".commit(",
    ".rollback(",
    ".transaction(",
    "transaction_with_behavior",
    "unchecked_transaction",
    "savepoint",
    "execute_batch",
    "begin",
    "commit",
    "rollback",
    "insert",
    "update",
    "replace",
    "create",
    "drop",
    "alter",
    "pragma",
    "attach",
    "load_extension",
];

/// Every way that `rusqlite` runs a statement: `execute`, `execute_batch`,
/// `query_row`, `query_map`, `query_and_then`, `query`, `prepare`,
/// `prepare_cached` and the `Statement` they return. A `commit` or an
/// `insert` can hide behind any of them, so the purge uses none, and the
/// functions that delete use `execute` with a `DELETE` literal only.
const STATEMENT_CALLS: [&str; 4] = ["execute", "query", "prepare", "statement"];

/// The code of `source` in lowercase, without the lines that are comments
/// (the doc of a purge says that it never commits).
fn code_of(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase()
}

fn found_in(code: &str, tokens: &[&'static str]) -> Vec<&'static str> {
    tokens
        .iter()
        .copied()
        .filter(|token| code.contains(token))
        .collect()
}

/// What the purge itself must not contain: the forbidden tokens, and any call
/// that runs a statement.
fn purge_violations(source: &str) -> Vec<&'static str> {
    let code = code_of(source);
    let mut found = found_in(&code, &FORBIDDEN);
    found.extend(found_in(&code, &STATEMENT_CALLS));
    found
}

/// What a function that deletes must not contain: the forbidden tokens, any
/// statement call but `execute`, and an `execute` whose statement is not a
/// `DELETE FROM` literal.
fn deleting_violations(source: &str) -> Vec<&'static str> {
    let code = code_of(source);
    let mut found = found_in(&code, &FORBIDDEN);
    found.extend(found_in(&code, &["query", "prepare", "statement"]));
    if code.matches("execute").count() != code.matches("\"delete from").count() {
        found.push("execute without a DELETE FROM literal");
    }
    found
}

/// The text of the function `name`, from its signature to the closing brace in
/// column zero.
fn function_source<'source>(source: &'source str, name: &str) -> &'source str {
    let start = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("no function {name}"));
    let rest = &source[start..];
    &rest[..rest.find("\n}\n").expect("the function ends") + 2]
}

fn non_test_part(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap()
}

#[test]
fn the_purge_source_has_no_commit_no_nested_transaction_and_only_deletes() {
    let purge = non_test_part(include_str!("purge.rs"));
    assert_eq!(purge_violations(purge), Vec::<&str>::new());
    let schema = include_str!("schema.rs");
    let pool = include_str!("../prekeys/pool.rs");
    let floors = include_str!("../device_floors.rs");
    let deleting = [
        function_source(schema, "delete_written_by"),
        function_source(schema, "delete_account"),
        function_source(floors, "delete_for_account"),
        function_source(pool, "delete_written_by"),
        function_source(pool, "delete_for_account"),
    ];
    for function in deleting {
        assert_eq!(
            deleting_violations(function),
            Vec::<&str>::new(),
            "{function}"
        );
    }
    // The purge reaches the tables through these functions only, and never
    // reaches the floors (ADR 0014 section 2.6, amendment PS-369).
    assert!(purge.contains("delete_written_by"));
    assert!(!purge.contains("device_floors"));
}

#[test]
fn the_purge_scan_fires_on_every_planted_way_to_commit_or_write() {
    for planted in [
        "scope.connection().execute_batch(\"COMMIT\")",
        "scope.connection().execute_batch(\"commit\")",
        "let tx = scope.connection().unchecked_transaction()?; tx.commit()?;",
        "connection.execute(\"INSERT INTO device_bundles VALUES (1)\", [])",
        "connection.execute(\"insert into device_bundles values (1)\", [])",
        "connection.execute(\"UPDATE device_bundles SET record = x''\", [])",
        "connection.execute(\"SAVEPOINT nested\", [])",
        "scope.connection().query_row(\"commit\", [], |_| Ok(()))?",
        "scope.connection().query_row(\"insert into device_bundles values (1)\", [], |_| Ok(()))?",
        "scope.connection().query_row(\"DELETE FROM device_bundles\", [], |_| Ok(()))?",
        "scope.connection().prepare(\"commit\")?.execute([])?",
        "scope.connection().prepare_cached(\"commit\")?",
        "scope.connection().query_map(\"commit\", [], |_| Ok(()))?",
        "scope.connection().query(\"commit\")?",
        "scope.connection().pragma_update(None, \"foreign_keys\", 0)?",
    ] {
        assert!(!purge_violations(planted).is_empty(), "{planted}");
    }
    // The same text in a comment is not code, and a plain call passes.
    assert_eq!(
        purge_violations("// it never commits, rolls back or begins\ndelete_written_by(a, b)"),
        Vec::<&str>::new()
    );
}

#[test]
fn the_deleting_scan_fires_on_anything_but_a_delete_literal() {
    for planted in [
        "connection.execute(\"commit\", [])",
        "connection.execute(\"insert into device_bundles values (1)\", [])",
        "connection.execute(\"SELECT 1\", [])",
        "connection.execute(statement, [])",
        "connection.execute_batch(\"commit\")",
        "connection.query_row(\"commit\", [], |_| Ok(()))",
        "connection.prepare(\"delete from device_bundles\")",
        "connection.execute(\"DELETE FROM a\", [])?; connection.execute(\"commit\", [])",
    ] {
        assert!(!deleting_violations(planted).is_empty(), "{planted}");
    }
    for allowed in [
        "connection.execute(\"DELETE FROM device_bundles\", [])",
        "connection.execute(\n    \"delete from device_bundles\",\n    [])",
    ] {
        assert_eq!(
            deleting_violations(allowed),
            Vec::<&str>::new(),
            "{allowed}"
        );
    }
}
