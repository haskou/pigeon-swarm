// SPDX-License-Identifier: AGPL-3.0-only
//! A `DeviceList` or a `Profile` for an account with no `IdentityDoc` is
//! answered `UNKNOWN_ACCOUNT` and stores nothing (ADR 0014 section 2.4), through
//! both doors the node has: the lookup of the keys before the write, and the
//! trigger of the database that refuses the row at the write itself
//! (`database::guard_table`, answered by `Publication::missing_account`).
//!
//! The write inside the transaction re-checks the stored document first
//! (`check_keys`), so on a file that holds the document the trigger cannot be
//! the one that fires. The tests of the second door plant, in a real file that
//! holds Alice's document, a trigger of the name the product creates that
//! refuses every row with the product's message: the stand-in for a database
//! whose trigger and whose document check disagree. An `IdentityDoc` has no such
//! trigger of its own and no `missing_account`, so the same abort stays an error
//! there.

use pigeon_crypto::identity_records::device_list::DeviceSet;
use rusqlite::Connection;

use super::RecordStoreError;
use super::database::MISSING_IDENTITY_DOC_MESSAGE;
use super::device_list::{DeviceListStore as _, PublishOutcome};
use super::fixtures::{Directory, new_key, open_admission, set_of};
use super::identity_doc::IdentityDocStore as _;
use super::profile::ProfileStore as _;
use super::versioned::RecordPublishOutcome;

/// A trigger that refuses every row inserted into `table` with the message of
/// the guard triggers, under `name`; `DROP` first when `name` is a trigger of
/// the product.
fn plant_refusing_trigger(connection: &Connection, name: &str, table: &str) {
    connection
        .execute_batch(&format!(
            "DROP TRIGGER IF EXISTS {name};
             CREATE TRIGGER {name} BEFORE INSERT ON {table}
             BEGIN SELECT RAISE(ABORT, '{MISSING_IDENTITY_DOC_MESSAGE}'); END;"
        ))
        .unwrap();
}

/// A node over a fresh file with Alice's `IdentityDoc` stored and room for it.
fn node_with_alices_document() -> Directory {
    let node = Directory::with_admission(open_admission(1, &["public"]));
    assert_eq!(
        node.docs
            .publish_from_client(&node.alice.doc(1, &["public"]))
            .unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    node
}

fn a_device_set() -> DeviceSet {
    set_of(&new_key())
}

#[test]
fn a_profile_for_an_account_with_no_identity_doc_is_unknown_and_nothing_is_stored() {
    let node = Directory::new();
    let account = node.alice.account_id_bytes();

    let outcome = node
        .profiles
        .publish(&node.alice.profile(1, "Nobody"))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(node.profiles.fetch(&account).unwrap(), None);
    assert_eq!(node.rows("profiles", &account), 0);
}

#[test]
fn a_device_list_for_an_account_with_no_identity_doc_is_unknown_and_nothing_is_stored() {
    let node = Directory::new();
    let account = node.alice.account_id_bytes();

    let outcome = node
        .lists
        .publish(&node.alice.device_list(1, &a_device_set()))
        .unwrap();

    assert_eq!(outcome, PublishOutcome::UnknownAccount);
    assert_eq!(node.lists.fetch(&account).unwrap(), None);
    assert_eq!(node.rows("device_lists", &account), 0);
}

#[test]
fn a_profile_refused_by_the_guard_trigger_at_the_write_is_unknown_and_nothing_is_stored() {
    let node = node_with_alices_document();
    let account = node.alice.account_id_bytes();
    plant_refusing_trigger(&node.raw(), "profiles_need_an_identity_doc", "profiles");

    let outcome = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::UnknownAccount);
    assert_eq!(node.profiles.fetch(&account).unwrap(), None);
    assert_eq!(node.rows("profiles", &account), 0);
}

#[test]
fn a_device_list_refused_by_the_guard_trigger_at_the_write_is_unknown_and_nothing_is_stored() {
    let node = node_with_alices_document();
    let account = node.alice.account_id_bytes();
    plant_refusing_trigger(
        &node.raw(),
        "device_lists_need_an_identity_doc",
        "device_lists",
    );

    let outcome = node
        .lists
        .publish(&node.alice.device_list(1, &a_device_set()))
        .unwrap();

    assert_eq!(outcome, PublishOutcome::UnknownAccount);
    assert_eq!(node.lists.fetch(&account).unwrap(), None);
    assert_eq!(node.rows("device_lists", &account), 0);
}

#[test]
fn a_profile_with_the_product_trigger_in_place_is_accepted_as_the_twin_of_the_planted_one() {
    // The same account, document and record as the planted test, without the
    // plant: the refusal above is the trigger's, not a flaw of the record.
    let node = node_with_alices_document();
    let account = node.alice.account_id_bytes();

    let outcome = node
        .profiles
        .publish(&node.alice.profile(1, "Alice"))
        .unwrap();

    assert_eq!(outcome, RecordPublishOutcome::Accepted { version: 1 });
    assert_eq!(node.rows("profiles", &account), 1);
}

#[test]
fn an_identity_doc_aborted_by_a_guard_trigger_stays_an_error_and_stores_nothing() {
    // `IdentityDocPublication` has no `missing_account`, so the default answers
    // `None` and the abort of the guard is returned as the error it is.
    let node = Directory::with_admission(open_admission(1, &["public"]));
    let account = node.alice.account_id_bytes();
    let document = node.alice.doc(1, &["public"]);
    plant_refusing_trigger(
        &node.raw(),
        "identity_docs_planted_refusal",
        "identity_docs",
    );

    let error = node.docs.publish_from_client(&document).unwrap_err();

    assert!(
        matches!(&error, RecordStoreError::Database(_)) && error.is_missing_identity_doc(),
        "{error:?}"
    );
    assert_eq!(node.rows("identity_docs", &account), 0);
    // The failed publish took no place of the quota of one, and the same
    // document is accepted once the plant is gone.
    node.raw()
        .execute_batch("DROP TRIGGER identity_docs_planted_refusal;")
        .unwrap();
    assert_eq!(
        node.docs.publish_from_client(&document).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    assert_eq!(node.rows("identity_docs", &account), 1);
}

#[test]
fn an_identity_doc_publish_without_a_client_aborted_by_a_guard_trigger_stays_an_error() {
    let node = Directory::new();
    let account = node.alice.account_id_bytes();
    plant_refusing_trigger(
        &node.raw(),
        "identity_docs_planted_refusal",
        "identity_docs",
    );

    let error = node.docs.publish(&node.alice.doc(1, &[])).unwrap_err();

    assert!(error.is_missing_identity_doc(), "{error:?}");
    assert_eq!(node.rows("identity_docs", &account), 0);
}
