// SPDX-License-Identifier: AGPL-3.0-only
//! Removing an account deletes its bundles and one-time prekey pools in the
//! same transaction: a re-created account inherits no
//! bundle, no key and no floor.

use super::test_support::{Device, Node, batch_for, bundle_bytes, fresh_keys, prefix, set_of};
use super::{BundleFetchOutcome, BundlePublishOutcome, BundleStore as _};
use crate::records::RecordStoreError;
use crate::records::identity_doc::IdentityDocStore as _;
use crate::records::prekeys::PrekeyPublishOutcome;
use crate::records::refusal::Refusal;

/// Both accounts have a device 1 with a bundle (version 9) and a pool of 3.
fn node_with_two_accounts() -> (Node, Device, Device) {
    let node = Node::new();
    let (alices, bobs) = (Device::new(1), Device::new(1));
    node.alice_list(1, &set_of(&[&alices]));
    node.bob_list(1, &set_of(&[&bobs]));
    node.publish_bundle(&alices, 9);
    node.fill_pool(&alices, 4, 3);
    let bundle = bundle_bytes(&node.bob, &bobs, 9);
    assert!(matches!(
        node.store.publish_bundle(&bundle).unwrap(),
        BundlePublishOutcome::Accepted { .. }
    ));
    let batch = batch_for(&node.peer, &node.bob, &bobs, 4, fresh_keys(3));
    assert!(matches!(
        node.store.publish_prekeys(&batch).unwrap(),
        PrekeyPublishOutcome::Stored { .. }
    ));
    (node, alices, bobs)
}

fn bundle_rows(node: &Node) -> [i64; 6] {
    let tables = ["device_bundles", "prekey_pools", "one_time_prekeys"];
    let mut rows = [0; 6];
    for (index, table) in tables.iter().enumerate() {
        rows[index] = node.rows(table, &node.alice);
        rows[index + 3] = node.rows(table, &node.bob);
    }
    rows
}

#[test]
fn removing_an_account_deletes_its_bundles_and_pools_and_only_its_own() {
    let (node, _alices, _bobs) = node_with_two_accounts();
    assert_eq!(bundle_rows(&node), [1, 1, 3, 1, 1, 3]);
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    assert_eq!(bundle_rows(&node), [0, 0, 0, 1, 1, 3]);
}

#[test]
fn removal_is_one_transaction_with_the_bundles_in_it() {
    // A later delete of the same removal fails: the bundle deletes, which come
    // before it, must be rolled back with it.
    for table in ["device_lists", "profiles", "identity_docs"] {
        let (node, _alices, _bobs) = node_with_two_accounts();
        node.raw()
            .execute_batch(&format!(
                "CREATE TRIGGER nd_fail BEFORE DELETE ON {table}
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;"
            ))
            .unwrap();
        let removed = node.docs.remove_account(&node.alice.account_id_bytes());
        if table == "profiles" {
            // No profile row exists, so no delete fires: the removal succeeds.
            assert!(removed.unwrap());
            continue;
        }
        assert!(
            matches!(removed, Err(RecordStoreError::Database(_))),
            "{table}"
        );
        assert_eq!(bundle_rows(&node), [1, 1, 3, 1, 1, 3], "{table}");
        assert_eq!(node.rows("identity_docs", &node.alice), 1, "{table}");
    }
}

#[test]
fn a_re_created_account_inherits_no_bundle_no_key_and_no_floor() {
    let (node, alices, _bobs) = node_with_two_accounts();
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    let doc = node_doc(&node);
    assert!(node.docs.publish(&doc).is_ok());
    node.alice_list(1, &set_of(&[&alices]));

    assert_eq!(
        node.fetch(1, Some(prefix(1)), 0),
        BundleFetchOutcome::NotFound
    );
    // Version 1 and sequence 1 are accepted: the old floors (9 and 4) are gone.
    node.publish_bundle(&alices, 1);
    assert_eq!(node.fill_pool(&alices, 1, 2), 2);
}

/// A fresh `IdentityDoc` of Alice, which `Node::new` published at the start.
fn node_doc(node: &Node) -> Vec<u8> {
    let signed = pigeon_crypto::seed::Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .unwrap();
    let identity = signed.identity().unwrap();
    let identity_pq = signed.identity_pq().unwrap();
    let _ = node;
    pigeon_crypto::identity_records::RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(1, Vec::new(), None)
        .unwrap()
}

#[test]
fn a_row_for_an_account_without_an_identity_doc_is_refused_by_the_database() {
    let node = Node::new();
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    let account = node.alice.account_id_bytes();
    let writer = [5_u8; 33];
    let statements = [
        "INSERT INTO device_bundles (account_id, device_id, writer_key, record)
         VALUES (?1, 1, ?2, x'00')",
        "INSERT INTO device_floors (account_id, device_key, bundle_version, batch_sequence)
         VALUES (?1, ?2, x'0000000000000001', x'0000000000000001')",
        "INSERT INTO prekey_pools (account_id, device_id, writer_key, body_digest, rejected)
         VALUES (?1, 1, ?2, zeroblob(32), 0)",
        "INSERT INTO one_time_prekeys (account_id, device_id, prekey_id, public_key)
         VALUES (?1, 1, 7, ?2)",
    ];
    for statement in statements {
        let error = node
            .raw()
            .execute(
                statement,
                rusqlite::params![account.as_slice(), writer.as_slice()],
            )
            .unwrap_err();
        assert!(error.to_string().contains("no identity doc"), "{error}");
    }
}

#[test]
fn a_write_after_the_account_was_removed_is_unknown_account() {
    let (node, alices, _bobs) = node_with_two_accounts();
    assert!(
        node.docs
            .remove_account(&node.alice.account_id_bytes())
            .unwrap()
    );
    let bundle = bundle_bytes(&node.alice, &alices, 10);
    assert_eq!(
        node.store.publish_bundle(&bundle).unwrap(),
        BundlePublishOutcome::Refused(Refusal::UnknownAccount)
    );
}
