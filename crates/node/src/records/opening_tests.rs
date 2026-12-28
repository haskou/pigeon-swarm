// SPDX-License-Identifier: AGPL-3.0-only
//! The stores open the database through one helper: whichever store
//! opens the file first creates every table and every guard trigger, in one
//! fixed order, so the file never depends on which store the node opened first.

use std::path::Path;
use std::sync::Arc;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::Connection;

use super::RecordStoreError;
use super::bundle::SqliteBundleStore;
use super::bundle::test_support::users_limits;
use super::device_list::{
    AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope,
    SqliteDeviceListStore,
};
use super::identity_doc::SqliteIdentityDocStore;
use super::profile::SqliteProfileStore;

/// The tables and triggers of the file, in the order they were created.
const EXPECTED_SCHEMA: [(&str, &str); 54] = [
    ("table", "identity_docs"),
    ("table", "handle_records"),
    ("table", "handle_network_bytes"),
    ("trigger", "handle_records_count_bytes_up"),
    ("trigger", "handle_records_count_bytes_change"),
    ("trigger", "handle_records_count_bytes_down"),
    ("index", "handle_records_by_account"),
    ("index", "handle_records_by_expiry"),
    ("trigger", "handle_records_free_the_admitted_place"),
    ("table", "admitted_identities"),
    ("table", "admitted_identity_counter"),
    ("trigger", "admitted_identities_count_up"),
    ("trigger", "admitted_identities_count_down"),
    ("trigger", "identity_docs_free_the_admitted_place"),
    ("table", "profiles"),
    ("table", "device_lists"),
    ("trigger", "device_lists_need_an_identity_doc"),
    ("trigger", "profiles_need_an_identity_doc"),
    ("table", "device_bundles"),
    ("table", "device_floors"),
    ("table", "prekey_pools"),
    ("table", "one_time_prekeys"),
    // The index and the sequence table that `one_time_prekeys` brings along.
    ("index", "sqlite_autoindex_one_time_prekeys_1"),
    ("table", "sqlite_sequence"),
    ("trigger", "device_bundles_need_an_identity_doc"),
    ("trigger", "device_floors_need_an_identity_doc"),
    ("trigger", "prekey_pools_need_an_identity_doc"),
    ("trigger", "one_time_prekeys_need_an_identity_doc"),
    ("table", "member_changes"),
    // The delete flag, then a delete guard and a key guard per table.
    ("table", "record_delete_flag"),
    ("trigger", "identity_docs_deletes_need_a_helper"),
    ("trigger", "identity_docs_key_changes_need_a_helper"),
    ("trigger", "handle_records_deletes_need_a_helper"),
    ("trigger", "handle_records_key_changes_need_a_helper"),
    ("trigger", "handle_network_bytes_deletes_need_a_helper"),
    ("trigger", "handle_network_bytes_key_changes_need_a_helper"),
    ("trigger", "admitted_identities_deletes_need_a_helper"),
    ("trigger", "admitted_identities_key_changes_need_a_helper"),
    ("trigger", "admitted_identity_counter_deletes_need_a_helper"),
    (
        "trigger",
        "admitted_identity_counter_key_changes_need_a_helper",
    ),
    ("trigger", "profiles_deletes_need_a_helper"),
    ("trigger", "profiles_key_changes_need_a_helper"),
    ("trigger", "device_lists_deletes_need_a_helper"),
    ("trigger", "device_lists_key_changes_need_a_helper"),
    ("trigger", "device_bundles_deletes_need_a_helper"),
    ("trigger", "device_bundles_key_changes_need_a_helper"),
    ("trigger", "device_floors_deletes_need_a_helper"),
    ("trigger", "device_floors_key_changes_need_a_helper"),
    ("trigger", "prekey_pools_deletes_need_a_helper"),
    ("trigger", "prekey_pools_key_changes_need_a_helper"),
    ("trigger", "one_time_prekeys_deletes_need_a_helper"),
    ("trigger", "one_time_prekeys_key_changes_need_a_helper"),
    ("trigger", "member_changes_deletes_need_a_helper"),
    ("trigger", "member_changes_key_changes_need_a_helper"),
];

/// Collaborators that never touch the file, so that the store under test is
/// the only one that opens it.
struct NoKeys;

impl AccountKeyLookup for NoKeys {
    fn account_keys(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        Ok(None)
    }
}

struct NoLists;

impl DeviceListStore for NoLists {
    fn publish(&self, _record: &[u8]) -> Result<PublishOutcome, RecordStoreError> {
        Ok(PublishOutcome::UnknownAccount)
    }

    fn fetch(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        Ok(None)
    }

    fn join(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<DeviceListJoin>, RecordStoreError> {
        Ok(None)
    }
}

struct NoPurge;

impl DevicePurge for NoPurge {
    fn purge(
        &self,
        _scope: &PurgeScope<'_>,
        _account_id: &AccountId,
        _device_id: DeviceId,
        _key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        Ok(())
    }
}

/// What the file holds after `open` created it, as (type, name) in creation order.
fn schema_after(open: impl FnOnce(&Path)) -> Vec<(String, String)> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("directory.db");
    open(&path);
    let connection = Connection::open(&path).unwrap();
    let mut statement = connection
        .prepare("SELECT type, name FROM sqlite_master ORDER BY rowid")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn expected() -> Vec<(String, String)> {
    EXPECTED_SCHEMA
        .iter()
        .map(|(kind, name)| ((*kind).to_owned(), (*name).to_owned()))
        .collect()
}

fn docs(path: &Path) -> Arc<SqliteIdentityDocStore> {
    Arc::new(
        SqliteIdentityDocStore::open(
            path,
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
        .unwrap(),
    )
}

#[test]
fn the_identity_doc_store_opening_first_creates_the_whole_schema() {
    let schema = schema_after(|path| drop(docs(path)));

    assert_eq!(schema, expected());
}

#[test]
fn the_device_list_store_opening_first_creates_the_whole_schema_and_the_triggers() {
    let schema = schema_after(|path| {
        drop(
            SqliteDeviceListStore::open(
                path,
                Arc::new(NoKeys),
                Arc::new(NoPurge),
                crate::records::verification_gate::roomy_gate_for_tests(),
            )
            .unwrap(),
        );
    });

    assert_eq!(schema, expected());
}

#[test]
fn the_profile_store_opening_first_creates_the_whole_schema() {
    let schema = schema_after(|path| {
        drop(
            SqliteProfileStore::open(
                path,
                Arc::new(NoKeys),
                crate::records::verification_gate::roomy_gate_for_tests(),
            )
            .unwrap(),
        );
    });

    assert_eq!(schema, expected());
}

#[test]
fn the_bundle_store_opening_first_creates_the_whole_schema() {
    let schema = schema_after(|path| {
        drop(
            SqliteBundleStore::open(
                path,
                Arc::new(NoKeys),
                Arc::new(NoLists),
                &libp2p::PeerId::random(),
                users_limits(),
                crate::records::verification_gate::roomy_gate_for_tests(),
            )
            .unwrap(),
        );
    });

    assert_eq!(schema, expected());
}

#[test]
fn opening_the_file_again_changes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("directory.db");
    drop(docs(&path));
    drop(
        SqliteProfileStore::open(
            &path,
            Arc::new(NoKeys),
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
        .unwrap(),
    );

    let connection = Connection::open(&path).unwrap();
    let count: i64 = connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
        .unwrap();

    assert_eq!(usize::try_from(count).unwrap(), EXPECTED_SCHEMA.len());
}

#[test]
fn a_row_for_an_account_without_a_document_aborts_with_the_unknown_account_marker() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("directory.db");
    drop(
        SqliteDeviceListStore::open(
            &path,
            Arc::new(NoKeys),
            Arc::new(NoPurge),
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
        .unwrap(),
    );
    let connection = Connection::open(&path).unwrap();

    let aborted = connection
        .execute(
            "INSERT INTO device_lists (account_id, record, format, join_state)
             VALUES (zeroblob(32), x'00', 1, x'00')",
            [],
        )
        .unwrap_err();

    assert!(RecordStoreError::from(aborted).is_missing_identity_doc());
}

#[test]
fn another_constraint_failure_is_not_taken_for_an_unknown_account() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("directory.db");
    drop(docs(&path));
    let connection = Connection::open(&path).unwrap();

    let failed = connection
        .execute(
            "INSERT INTO identity_docs (account_id, record, format) VALUES (x'00', x'00', 1)",
            [],
        )
        .unwrap_err();

    assert!(!RecordStoreError::from(failed).is_missing_identity_doc());
}
