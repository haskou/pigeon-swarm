// SPDX-License-Identifier: AGPL-3.0-only
//! The stored-account check of a linking publish over the directory:
//! it asks the `IdentityDoc` store whether a document exists, never fetches the
//! record, and fails closed when the store cannot answer.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use libp2p::PeerId;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::publish_shares::PublishShares;
use super::service::{ClientIdentityDocs, DirectoryService};
use super::test_support::{ROOMY_SHARE, roomy_limits, users_limits};
use crate::intro::CombinedPurge;
use crate::linking::{DirectoryStoredAccounts, StoredAccounts as _, StoredAccountsError};
use crate::records::bundle::SqliteBundleStore;
use crate::records::device_list::SqliteDeviceListStore;
use crate::records::handle_entry::{HandleStoreSetup, SqliteHandleStore};
use crate::records::identity_doc::{
    IdentityAdmission, IdentityDocStore, NetworkAdmission, SqliteIdentityDocStore,
};
use crate::records::profile::SqliteProfileStore;
use crate::records::{RecordPublishOutcome, RecordStoreError};

/// An `IdentityDoc` store that counts how it is asked. The record it would
/// serve is large, so a copy would show; the test asserts none is made.
struct CountingDocs {
    existence_queries: AtomicUsize,
    fetches: AtomicUsize,
    answer: fn() -> Result<bool, RecordStoreError>,
}

impl CountingDocs {
    fn answering(answer: fn() -> Result<bool, RecordStoreError>) -> Arc<Self> {
        Arc::new(Self {
            existence_queries: AtomicUsize::new(0),
            fetches: AtomicUsize::new(0),
            answer,
        })
    }
}

impl IdentityDocStore for CountingDocs {
    fn publish(&self, _record: &[u8]) -> Result<RecordPublishOutcome, RecordStoreError> {
        unreachable!("the stored-account check does not publish")
    }

    fn publish_from_client(
        &self,
        _record: &[u8],
    ) -> Result<RecordPublishOutcome, RecordStoreError> {
        unreachable!("the stored-account check does not publish")
    }

    fn fetch(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<Option<Vec<u8>>, RecordStoreError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        Ok(Some(vec![0; 64 * 1024]))
    }

    fn has_document(&self, _account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<bool, RecordStoreError> {
        self.existence_queries.fetch_add(1, Ordering::SeqCst);
        (self.answer)()
    }

    fn remove_account(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Result<bool, RecordStoreError> {
        unreachable!("the stored-account check does not remove")
    }
}

/// A directory service whose `IdentityDoc` store is `docs`; the other three
/// stores are real, on a fresh file.
fn service_over(docs: Arc<CountingDocs>) -> (DirectoryService, tempfile::TempDir) {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("directory.db");
    let gate = crate::records::verification_gate::roomy_gate_for_tests();
    let keys = Arc::new(SqliteIdentityDocStore::open(&path, gate.clone()).unwrap());
    let purge = Arc::new(CombinedPurge::new());
    let device_lists =
        Arc::new(SqliteDeviceListStore::open(&path, keys.clone(), purge, gate.clone()).unwrap());
    let profiles = Arc::new(SqliteProfileStore::open(&path, keys.clone(), gate.clone()).unwrap());
    let bundles = Arc::new(
        SqliteBundleStore::open(
            &path,
            keys,
            device_lists.clone(),
            &PeerId::random(),
            users_limits(),
            gate.clone(),
        )
        .unwrap(),
    );
    let handles = Arc::new(
        SqliteHandleStore::open(
            &path,
            NetworkAdmission::public(IdentityAdmission::Closed),
            HandleStoreSetup::for_tests(),
            gate,
        )
        .unwrap(),
    );
    let service = DirectoryService::new(
        ClientIdentityDocs::of(docs),
        device_lists,
        profiles,
        bundles,
        handles,
        PublishShares::new(roomy_limits(ROOMY_SHARE)),
    );
    (service, files)
}

const ACCOUNT: [u8; ACCOUNT_ID_BYTES] = [7; ACCOUNT_ID_BYTES];

#[test]
fn a_stored_account_is_found_without_fetching_its_record() {
    let docs = CountingDocs::answering(|| Ok(true));
    let (service, _files) = service_over(docs.clone());

    let found = DirectoryStoredAccounts::new(service).has_identity_doc(&ACCOUNT);

    assert_eq!(found, Ok(true));
    assert_eq!(docs.existence_queries.load(Ordering::SeqCst), 1);
    assert_eq!(docs.fetches.load(Ordering::SeqCst), 0);
}

#[test]
fn an_unknown_account_is_not_found_without_fetching() {
    let docs = CountingDocs::answering(|| Ok(false));
    let (service, _files) = service_over(docs.clone());

    let found = DirectoryStoredAccounts::new(service).has_identity_doc(&ACCOUNT);

    assert_eq!(found, Ok(false));
    assert_eq!(docs.fetches.load(Ordering::SeqCst), 0);
}

#[test]
fn a_store_that_cannot_answer_fails_the_lookup_closed() {
    let docs = CountingDocs::answering(|| Err(RecordStoreError::InconsistentRow));
    let (service, _files) = service_over(docs.clone());

    let found = DirectoryStoredAccounts::new(service).has_identity_doc(&ACCOUNT);

    assert_eq!(found, Err(StoredAccountsError));
    assert_eq!(docs.fetches.load(Ordering::SeqCst), 0);
}
