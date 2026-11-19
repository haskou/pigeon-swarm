// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep of the sessions of revoked keys when a profile opens (PS-348, ADR
//! 0011 section 2.6 point 6.5; cases B10 to B12 of the holder of the card): a
//! row under a key the stored contact holds as revoked is deleted before the
//! profile is returned, whatever left it there. The sweep verifies no
//! signature, and a contact it cannot read does not stop it.

use pigeon_crypto::{session::record::SessionRecordKeyPrefix, work_count};
use pigeon_store::sessions::held_session_keys;

use super::{revoked_support::*, *};

/// A row that a crash or an older build left under the revoked key of `of`.
fn plant_row_back(owner: &Party, of: &Party, row: &[u8]) -> String {
    let name = row_name_of(of);
    plant(owner, &name, row);
    name
}

#[tokio::test]
async fn sessions_of_revoked_keys_are_deleted_at_start_up() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    let left_over = plant_row_back(&bob, &alice, &row);
    let neighbour = row_name_under(&alice.account_id(), &key_of(&bob), 1);
    plant(&bob, &neighbour, &row);

    bob.restart();

    assert!(
        value_at(&bob, &left_over).is_none(),
        "swept before open returns"
    );
    assert!(
        value_at(&bob, &neighbour).as_deref() == Some(row.as_slice()),
        "the row of a key that is not revoked stays"
    );
}

#[tokio::test]
async fn the_sessions_of_keys_that_are_not_revoked_survive_start_up() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();

    bob.restart();

    assert!(
        bob.row_for(&alice) == Some(row),
        "the row of a key that is not revoked survives"
    );
}

#[tokio::test]
async fn the_sweep_checks_no_signature() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    let left_over = plant_row_back(&bob, &alice, &row);
    let mut empty = party("carol", 1).await;
    // An open with no contact is the baseline: whatever the open itself checks.
    work_count::reset();
    empty.restart();
    let baseline = work_count::take();

    work_count::reset();
    bob.restart();
    let swept = work_count::take();

    assert!(value_at(&bob, &left_over).is_none(), "the sweep did run");
    assert_eq!(
        swept.classical_signature_checks,
        baseline.classical_signature_checks
    );
    assert_eq!(
        swept.post_quantum_signature_checks,
        baseline.post_quantum_signature_checks
    );
}

#[tokio::test]
async fn one_malformed_contact_stops_neither_the_sweep_of_the_others_nor_the_open() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"hello carol").await.unwrap();
    let (alice_row, carol_row) = (bob.row_for(&alice).unwrap(), bob.row_for(&carol).unwrap());
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    learn(&bob, &carol, &revoking_list(&carol, FIRST_VERSION + 1)).unwrap();
    let left_overs = [
        plant_row_back(&bob, &alice, &alice_row),
        plant_row_back(&bob, &carol, &carol_row),
    ];
    // Garbage under the contact names that sort before and after the real ones.
    plant(
        &bob,
        &format!("contact.v1.{}", "00".repeat(32)),
        b"not a contact",
    );
    plant(
        &bob,
        &format!("contact.v1.{}", "ff".repeat(32)),
        &[0xff; 40],
    );

    bob.restart();

    for name in &left_overs {
        assert!(value_at(&bob, name).is_none(), "{name}");
    }
}

#[tokio::test]
async fn the_view_of_held_session_keys_names_the_accounts_and_keys_that_have_rows() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let carol = party("carol", 1).await;
    let (account, key) = (alice.account_id(), key_of(&alice));
    let held_key = SessionRecordKeyPrefix::of(&account, &key);
    // Another id of the same key still is the same key.
    plant(&bob, &row_name_under(&account, &key, 12), &[2]);

    let held = held_session_keys(&bob.profile.database).unwrap();

    assert!(held.holds_account(&account));
    assert!(held.holds_key(&held_key));
    assert!(
        !held.holds_key(&SessionRecordKeyPrefix::of(&account, &key_of(&bob))),
        "another key of the same account holds no row"
    );
    assert!(
        !held.holds_account(&carol.account_id()),
        "an account with no row"
    );
    assert!(
        !held.holds_key(&SessionRecordKeyPrefix::of(&carol.account_id(), &key)),
        "the same key under another account holds no row"
    );
}

#[tokio::test]
async fn the_view_of_held_session_keys_forgets_a_key_whose_rows_are_deleted() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let held_key = SessionRecordKeyPrefix::of(&alice.account_id(), &key_of(&alice));
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    let held = held_session_keys(&bob.profile.database).unwrap();

    assert!(!held.holds_key(&held_key));
    assert!(!held.holds_account(&alice.account_id()));
}
