// SPDX-License-Identifier: AGPL-3.0-only
//! The re-check of the keys a record was verified under, inside a write
//! transaction: the three answers of `check_keys`, and that a newer
//! document with the same keys does not count as a change.

use super::IdentityDocStore as _;
use super::pinned::{KeyCheck, check_keys};
use crate::records::fixtures::Directory;
use crate::records::fixtures::doc_with_pq_key_of;

#[test]
fn the_keys_of_the_stored_document_are_current() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();

    let check = check_keys(&node.raw(), node.alice.keys()).unwrap();

    assert_eq!(check, KeyCheck::Current);
}

#[test]
fn a_newer_document_with_the_same_keys_is_still_current() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let _ = node.docs.publish(&node.alice.doc(2, &["main"])).unwrap();

    let check = check_keys(&node.raw(), node.alice.keys()).unwrap();

    assert_eq!(check, KeyCheck::Current);
}

#[test]
fn an_account_without_a_stored_document_is_removed() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let keys = node.alice.keys();
    let _ = node
        .docs
        .remove_account(&node.alice.account_id_bytes())
        .unwrap();

    let check = check_keys(&node.raw(), keys).unwrap();

    assert_eq!(check, KeyCheck::AccountRemoved);
}

/// No publication can store another ML-DSA key under an account (both keys
/// hash to the `AccountId`, spec section 3.13.7), so the row is written past
/// the checks: the re-check compares the keys and needs no hash to see it.
#[test]
fn a_stored_document_with_another_post_quantum_key_is_replaced() {
    let node = Directory::new();
    let _ = node.docs.publish(&node.alice.doc(1, &[])).unwrap();
    let old_keys = node.alice.keys();
    node.overwrite_stored_doc(
        &node.alice.account_id_bytes(),
        &doc_with_pq_key_of(&node.alice, &node.bob, 1),
    );

    let check = check_keys(&node.raw(), old_keys).unwrap();

    assert_eq!(check, KeyCheck::KeysReplaced);
}
