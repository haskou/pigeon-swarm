// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of a newly revoked own key (point 6.5 for the own account): its session rows and the grants it gave go
//! in the transaction that commits the revocation (a keep of the own list or an
//! observed list), and at start-up for a revocation an older build or a
//! restored file left behind. Real profiles of one account; a row or a grant is
//! planted back only where the deletion already removed it.

use pigeon_core::outbox::state::{Admission, CopyKind};
use pigeon_crypto::work_count;

use pigeon_core::outbox::state::{DeliveryState, DropReason};

use super::{own_support::*, revoked_support::*, *};
use crate::profile::{CopyRoute, QueueCopy, test_mailboxes::add_own_mailbox};

/// What `one` holds after a sibling's first message was opened and the
/// sibling's key gave a grant: the sibling's session row, the grants of its key
/// and of a stranger's key (which must survive every deletion), and the row.
struct Held {
    siblings: Siblings,
    stranger: pigeon_crypto::device_auth::DeviceAuthPublicKey,
    row: Vec<u8>,
}

async fn one_holding_what_device_two_gave() -> Held {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one).await;
    open(&siblings.one, &first).unwrap();
    let row = siblings.one.row_for(&siblings.two).unwrap();
    let (account, key) = (siblings.one.account_id(), key_of(&siblings.two));
    let stranger = stranger_key();
    plant_grant(&siblings.one, &account, &key);
    plant_grant(&siblings.one, &account, &stranger);
    Held {
        siblings,
        stranger,
        row,
    }
}

/// `held.siblings.one` still holds the sibling's row and grant.
fn holds_the_rows_of_two(held: &Held) -> bool {
    let one = &held.siblings.one;
    let (account, key) = (one.account_id(), key_of(&held.siblings.two));
    one.row_for(&held.siblings.two).is_some() && holds_grant(one, &account, &key)
}

/// The grant of the stranger's key is untouched: a deletion names the key.
fn the_other_grant_survived(held: &Held) {
    let one = &held.siblings.one;
    assert!(holds_grant(one, &one.account_id(), &held.stranger));
}

#[tokio::test]
async fn a_kept_revocation_of_a_sibling_deletes_its_session_row_and_its_grant() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    assert!(holds_the_rows_of_two(&held));

    keep_revoking(
        one,
        3,
        &revoking(both(one, two), 2, &key_of(two)),
        &key_of(two),
    );

    assert!(one.row_for(two).is_none(), "the session row is gone");
    assert!(!holds_grant(one, &one.account_id(), &key_of(two)));
    the_other_grant_survived(&held);
}

#[tokio::test]
async fn a_learned_revocation_of_a_sibling_deletes_its_session_row_and_its_grant() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;

    learn_own(
        one,
        &list_of(one, 3, &revoking(both(one, two), 2, &key_of(two))),
    );

    assert!(one.row_for(two).is_none(), "the session row is gone");
    assert!(!holds_grant(one, &one.account_id(), &key_of(two)));
    the_other_grant_survived(&held);
}

#[tokio::test]
async fn a_list_that_revokes_this_device_too_still_deletes_the_rows_of_the_sibling() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    let devices = revoking(both(one, two), 2, &key_of(two));

    learn_own(one, &list_of(one, 3, &revoking(devices, 1, &key_of(one))));

    assert!(one.row_for(two).is_none(), "the session row is gone");
    assert!(!holds_grant(one, &one.account_id(), &key_of(two)));
}

#[tokio::test]
async fn a_replayed_list_deletes_nothing_for_a_key_that_is_not_newly_revoked() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    let revoked = list_of(one, 3, &revoking(both(one, two), 2, &key_of(two)));
    learn_own(one, &revoked);
    // A row the deletion did not see appears under the key revoked long ago.
    plant_row_back(one, two, &held.row);

    learn_own(one, &revoked);

    assert!(
        one.row_for(two).is_some(),
        "the diff is by key: a replay deletes nothing"
    );
}

#[tokio::test]
async fn a_failing_step_of_the_observation_rolls_the_deletion_back_with_the_revocation() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    // The schedule step reads the stored rotation mark after the rows went: one
    // that does not decode fails the step, and the transaction with it.
    add_own_mailbox(&one.profile, b"public");
    one.profile
        .database
        .put("own.rotation_mark.v1", b"not a mark")
        .unwrap();
    let revoked = list_of(one, 3, &revoking(both(one, two), 2, &key_of(two)));
    let before = snapshot(one);

    let refused = one.profile.observe_received_own_list(
        &one.account_id(),
        one.account.keys().unwrap(),
        &revoked,
    );

    assert!(refused.is_err(), "the step failed");
    assert!(
        snapshot(one) == before,
        "neither the revocation nor the deletion"
    );
    assert!(holds_the_rows_of_two(&held));
}

/// Queues a copy for the device of `to` in the store of `owner`, the way a seal leaves it.
fn plant_copy(owner: &Party, to: &Party) -> QueueCopy {
    let queue = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    let now = owner.profile.outbox_now().unwrap();
    owner
        .profile
        .database
        .transaction(|transaction| {
            owner.profile.enqueue_in(
                transaction,
                &to.remote(),
                &queue,
                Admission::Control,
                &[9; 64],
                now,
            )
        })
        .unwrap();
    queue
}

fn copy_state(owner: &Party, to: &Party, queue: &QueueCopy) -> Option<DeliveryState> {
    let address = SessionRecordAddress::of(&to.remote()).unwrap();
    owner.profile.queue_state(&address, &queue.id).unwrap()
}

#[tokio::test]
async fn a_kept_revocation_of_a_sibling_drops_the_copies_queued_for_its_key() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    let copy = plant_copy(one, two);
    assert_eq!(
        copy_state(one, two, &copy),
        Some(DeliveryState::Queued(CopyKind::Control))
    );

    keep_revoking(
        one,
        3,
        &revoking(both(one, two), 2, &key_of(two)),
        &key_of(two),
    );

    assert!(one.row_for(two).is_none(), "the session row is gone");
    assert_eq!(
        copy_state(one, two, &copy),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
}

#[tokio::test]
async fn a_learned_revocation_of_a_sibling_drops_the_copies_queued_for_its_key() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    let copy = plant_copy(one, two);

    learn_own(
        one,
        &list_of(one, 3, &revoking(both(one, two), 2, &key_of(two))),
    );

    assert_eq!(
        copy_state(one, two, &copy),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
}

#[tokio::test]
async fn a_failing_observation_keeps_the_copies_queued_with_the_rows() {
    let held = one_holding_what_device_two_gave().await;
    let Siblings { one, two } = &held.siblings;
    let copy = plant_copy(one, two);
    add_own_mailbox(&one.profile, b"public");
    one.profile
        .database
        .put("own.rotation_mark.v1", b"not a mark")
        .unwrap();
    let revoked = list_of(one, 3, &revoking(both(one, two), 2, &key_of(two)));

    let refused = one.profile.observe_received_own_list(
        &one.account_id(),
        one.account.keys().unwrap(),
        &revoked,
    );

    assert!(refused.is_err(), "the step failed");
    assert_eq!(
        copy_state(one, two, &copy),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[tokio::test]
async fn start_up_drops_the_copies_of_a_key_the_own_lists_revoke() {
    let held = one_holding_what_device_two_gave().await;
    let Held {
        siblings: Siblings { mut one, two },
        row,
        ..
    } = held;
    learn_own(
        &one,
        &list_of(&one, 3, &revoking(both(&one, &two), 2, &key_of(&two))),
    );
    plant_row_back(&one, &two, &row);
    let copy = plant_copy(&one, &two);

    one.restart();

    assert_eq!(
        copy_state(&one, &two, &copy),
        Some(DeliveryState::Dropped(DropReason::Revoked))
    );
}

// The start-up sweep (case F6).

#[tokio::test]
async fn start_up_sweeps_the_rows_of_a_key_the_kept_list_revokes_when_no_baseline_exists() {
    // No anchor: a kept list that revokes the key is the one source.
    let mut one = party_as_device("sweep", 3, 1).await;
    let two = party_as_device("sweep", 3, 2).await;
    let (account, key) = (one.account_id(), key_of(&two));
    keep(
        &one,
        &list_of(&one, 2, &revoking(both(&one, &two), 2, &key)),
    );
    let name = plant_row_back(&one, &two, &[2]);
    plant_grant(&one, &account, &key);

    one.restart();

    assert!(value_at(&one, &name).is_none(), "the row is swept");
    assert!(!holds_grant(&one, &account, &key), "the grant is swept");
}

#[tokio::test]
async fn start_up_sweeps_the_rows_of_a_key_the_observed_set_revokes_while_the_kept_list_lists_it() {
    let held = one_holding_what_device_two_gave().await;
    let Held {
        siblings: Siblings { mut one, two },
        row,
        ..
    } = held;
    let (account, key) = (one.account_id(), key_of(&two));
    learn_own(
        &one,
        &list_of(&one, 3, &revoking(both(&one, &two), 2, &key)),
    );
    let name = plant_row_back(&one, &two, &row);
    plant_grant(&one, &account, &key);
    plant(&one, "contact.v1.not-a-contact", b"an undecodable record");

    work_count::reset();
    one.restart();
    let swept = work_count::take();

    assert!(value_at(&one, &name).is_none(), "the row is swept");
    assert!(!holds_grant(&one, &account, &key), "the grant is swept");
    assert_eq!(
        swept.post_quantum_signature_checks, 0,
        "no signature checked"
    );
}

/// `one` after a learned list revoked `two`: the rows `two` left are gone, and
/// the observed set holds the revocation, so a planted row or grant is what the
/// next start-up must sweep.
async fn one_that_learned_the_revocation_of_two(
    stranger_grant: bool,
) -> (
    Party,
    Party,
    pigeon_crypto::device_auth::DeviceAuthPublicKey,
) {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one).await;
    open(&siblings.one, &first).unwrap();
    let Siblings { one, two } = siblings;
    let key = key_of(&two);
    if stranger_grant {
        plant_grant(&one, &one.account_id(), &stranger_key());
    }
    learn_own(
        &one,
        &list_of(&one, 3, &revoking(both(&one, &two), 2, &key)),
    );
    (one, two, key)
}

#[tokio::test]
async fn start_up_sweeps_a_session_row_of_a_revoked_key_when_no_grant_exists() {
    let (mut one, two, _) = one_that_learned_the_revocation_of_two(false).await;
    let name = plant_row_back(&one, &two, &[2]);

    one.restart();

    assert!(value_at(&one, &name).is_none(), "the row is swept");
}

#[tokio::test]
async fn start_up_sweeps_a_grant_of_a_revoked_key_when_no_session_row_exists() {
    let (mut one, two, key) = one_that_learned_the_revocation_of_two(false).await;
    plant_grant(&one, &one.account_id(), &key);
    assert_eq!(one.session_row_count(), 0);
    let _ = &two;

    one.restart();

    assert!(
        !holds_grant(&one, &one.account_id(), &key),
        "the grant is swept"
    );
}

#[tokio::test]
async fn start_up_sweeps_the_grant_of_a_revoked_key_beside_a_grant_it_cannot_list() {
    let (mut one, two, key) = one_that_learned_the_revocation_of_two(true).await;
    plant_grant(&one, &one.account_id(), &key);
    plant(
        &one,
        "grant.v1.not-a-canonical-name",
        b"an undecodable record",
    );
    let _ = &two;

    one.restart();

    assert!(
        !holds_grant(&one, &one.account_id(), &key),
        "the grant is swept"
    );
}

#[tokio::test]
async fn a_keep_of_a_profile_with_no_baseline_that_revokes_a_sibling_deletes_its_rows() {
    let mut siblings = unanchored_siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one).await;
    open(&siblings.one, &first).unwrap();
    let Siblings { one, two } = &siblings;
    let (account, key) = (one.account_id(), key_of(two));
    plant_grant(one, &account, &key);
    let stranger = stranger_key();
    plant_grant(one, &account, &stranger);
    assert!(one.row_for(two).is_some() && holds_grant(one, &account, &key));

    keep_revoking(one, 3, &revoking(both(one, two), 2, &key), &key);

    assert!(one.row_for(two).is_none(), "the session row is gone");
    assert!(!holds_grant(one, &account, &key), "the grant is gone");
    assert!(
        holds_grant(one, &account, &stranger),
        "another key's grant stays"
    );
}

#[tokio::test]
async fn start_up_sweeps_through_the_kept_list_when_the_stored_observed_set_does_not_decode() {
    let held = one_holding_what_device_two_gave().await;
    let Held {
        siblings: Siblings { mut one, two },
        row,
        ..
    } = held;
    let key = key_of(&two);
    keep_revoking(&one, 3, &revoking(both(&one, &two), 2, &key), &key);
    let name = plant_row_back(&one, &two, &row);
    plant(&one, "own.observed_set.v1", b"not an observed set");

    one.restart();

    assert!(
        value_at(&one, &name).is_none(),
        "the open went on and the kept list revoked the key"
    );
}

#[tokio::test]
async fn start_up_reads_no_own_list_when_no_own_row_or_grant_exists() {
    // No anchor, so a list read would verify the kept list: the bound is that
    // with no row and no grant of the own account nothing is read at all.
    let mut one = party_as_device("sweep", 3, 1).await;
    let two = party_as_device("sweep", 3, 2).await;
    keep(
        &one,
        &list_of(&one, 2, &revoking(both(&one, &two), 2, &key_of(&two))),
    );
    assert_eq!(one.session_row_count(), 0);

    work_count::reset();
    one.restart();
    let opened = work_count::take();

    assert_eq!(
        opened.post_quantum_signature_checks, 0,
        "no own list was read"
    );
}

#[tokio::test]
async fn start_up_keeps_the_rows_of_a_sibling_nothing_revokes() {
    let held = one_holding_what_device_two_gave().await;
    let Held {
        siblings: Siblings { mut one, two },
        row,
        ..
    } = held;

    one.restart();

    assert_eq!(one.row_for(&two), Some(row));
    assert!(holds_grant(&one, &one.account_id(), &key_of(&two)));
}

// The same deletion for a contact (`directory/stored_contacts.rs`).

#[tokio::test]
async fn a_revocation_drops_the_grant_the_revoked_device_gave() {
    let (alice, bob) = bob_bound_alices_first_message().await;
    let alice_key = key_of(&alice);
    plant_grant(&bob, &alice.account_id(), &alice_key);
    assert!(holds_grant(&bob, &alice.account_id(), &alice_key));

    learn(&bob, &alice, &revoking_list(&alice, FIRST_VERSION + 1)).unwrap();

    assert!(
        !holds_grant(&bob, &alice.account_id(), &alice_key),
        "the grant of the revoked key is gone"
    );
}
