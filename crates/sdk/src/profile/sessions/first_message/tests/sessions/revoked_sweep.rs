// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep of the sessions of revoked keys after a profile opens (ADR 0011
//! section 2.6 point 6.5): a row under a key the stored contact holds as revoked
//! is deleted, whatever left it there. The sweep verifies no signature, and a
//! contact it cannot read does not stop it. When it runs: `lazy_sweep`.

use pigeon_crypto::work_count;

use super::{revoked_support::*, *};

/// A row that a crash or an older build left under the revoked key of `of`.
fn plant_row_back(owner: &Party, of: &Party, row: &[u8]) -> String {
    let name = row_name_of(of);
    plant(owner, &name, row);
    name
}

#[tokio::test]
async fn sessions_of_revoked_keys_are_deleted_by_the_sweep() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    let left_over = plant_row_back(&bob, &alice, &row);
    let neighbour = row_name_under(&alice.account_id(), &key_of(&bob), 1);
    plant(&bob, &neighbour, &row);

    bob.restart();
    bob.profile.sweep_contacts().unwrap();

    assert!(
        value_at(&bob, &left_over).is_none(),
        "swept once the contacts are swept"
    );
    assert!(
        value_at(&bob, &neighbour).as_deref() == Some(row.as_slice()),
        "the row of a key that is not revoked stays"
    );
}

#[tokio::test]
async fn the_sessions_of_keys_that_are_not_revoked_survive_the_sweep() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let row = bob.row_for(&alice).unwrap();

    bob.restart();
    bob.profile.sweep_contacts().unwrap();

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
    empty.profile.sweep_contacts().unwrap();
    let baseline = work_count::take();

    work_count::reset();
    bob.restart();
    bob.profile.sweep_contacts().unwrap();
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
    bob.profile.sweep_contacts().unwrap();

    for name in &left_overs {
        assert!(value_at(&bob, name).is_none(), "{name}");
    }
}

#[tokio::test]
async fn a_contact_beside_a_tombstone_is_skipped_by_the_sweep_and_stops_neither_it_nor_the_open() {
    let (alice, mut bob) = bob_bound_alices_first_message().await;
    let mut carol = party("carol", 3).await;
    send(&bob, &mut carol, b"hello carol").await.unwrap();
    let (alice_row, carol_row) = (bob.row_for(&alice).unwrap(), bob.row_for(&carol).unwrap());
    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();
    learn(&bob, &carol, &revoking_list(&carol, FIRST_VERSION + 1)).unwrap();
    // The damaged state: the delete of alice, then her contact record written back beside the
    // tombstone, with a session row left under her revoked key.
    let contact_name = format!(
        "contact.v1.{}",
        pigeon_crypto::hex::encode(alice.account_id().as_bytes())
    );
    let contact = value_at(&bob, &contact_name).unwrap();
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    plant(&bob, &contact_name, &contact);
    let alice_left_over = plant_row_back(&bob, &alice, &alice_row);
    let carol_left_over = plant_row_back(&bob, &carol, &carol_row);

    bob.restart();
    bob.profile.sweep_contacts().unwrap();

    assert!(
        value_at(&bob, &carol_left_over).is_none(),
        "the sweep of the other contact ran"
    );
    assert!(
        value_at(&bob, &alice_left_over).is_some(),
        "the refused contact is skipped, not swept"
    );
    assert!(
        bob.profile
            .tombstone_for_a_test(&alice.account_id())
            .unwrap()
            .is_some(),
        "nothing repaired the pair"
    );
}
