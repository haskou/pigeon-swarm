// SPDX-License-Identifier: AGPL-3.0-only
//! The existence-only query of the `IdentityDoc` store: the stored-account
//! check of a linking publish asks whether a document exists and must not copy,
//! decode or verify it.

use std::sync::{Arc, Mutex};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::IdentityDocStore as _;
use crate::records::RecordStoreError;
use crate::records::fixtures::Directory;
use crate::records::verification_gate::keys_of;

/// Every `(table, column)` the statements of `run` read on the reader
/// connection of the store, as `SQLite` reports it to an authorizer.
fn columns_read_by(node: &Directory, run: impl FnOnce()) -> Vec<(String, String)> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    node.docs
        .database_for_tests()
        .reader()
        .authorizer(Some(move |context: AuthContext<'_>| {
            if let AuthAction::Read {
                table_name,
                column_name,
            } = context.action
            {
                sink.lock()
                    .unwrap()
                    .push((table_name.to_owned(), column_name.to_owned()));
            }
            Authorization::Allow
        }))
        .unwrap();
    run();
    node.docs
        .database_for_tests()
        .reader()
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .unwrap();
    seen.lock().unwrap().clone()
}

#[test]
fn a_stored_document_exists_and_an_unknown_account_does_not() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();

    assert!(
        node.docs
            .has_document(&node.alice.account_id_bytes())
            .unwrap()
    );
    assert!(
        !node
            .docs
            .has_document(&node.bob.account_id_bytes())
            .unwrap()
    );
}

#[test]
fn a_removed_account_no_longer_exists() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    let alice = node.alice.account_id_bytes();

    assert!(node.docs.remove_account(&alice).unwrap());

    assert!(!node.docs.has_document(&alice).unwrap());
}

#[test]
fn the_existence_query_reads_no_column_of_the_record() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    let alice = node.alice.account_id_bytes();

    let read = columns_read_by(&node, || {
        assert!(node.docs.has_document(&alice).unwrap());
    });

    assert!(
        read.iter().all(|(_, column)| column != "record"),
        "the existence query read the record column: {read:?}"
    );
}

#[test]
fn the_fetch_control_does_read_the_record_column() {
    // Proves the authorizer above sees a read of the record: without this the
    // test above could pass because the hook never fires.
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &["public"])).unwrap();
    let alice = node.alice.account_id_bytes();

    let read = columns_read_by(&node, || {
        assert!(node.docs.fetch(&alice).unwrap().is_some());
    });

    assert!(
        read.iter().any(|(_, column)| column == "record"),
        "the hook saw no read of the record column: {read:?}"
    );
}

#[test]
fn a_row_that_does_not_decode_still_exists_because_nothing_is_decoded() {
    let node = Directory::new();
    let alice = node.alice.account_id_bytes();
    node.docs
        .database_for_tests()
        .writer()
        .execute(
            "INSERT INTO identity_docs (account_id, record, format) VALUES (?1, X'00', 1)",
            [alice.as_slice()],
        )
        .unwrap();

    assert!(node.docs.has_document(&alice).unwrap());
    // The decoding lookup refuses the same row: the two differ in what they read.
    assert!(matches!(
        keys_of(&*node.docs, &alice),
        Err(RecordStoreError::CorruptRecord)
    ));
}
