// SPDX-License-Identifier: AGPL-3.0-only
//! A message that names the own account (point 6 for an owner device; spec
//! sections 3.10.4 point 6 and 3.11.3 step 1; cases F1 to F4 and F7 to F10 of
//! the holder of the card): the holder is read from the own lists, never from a
//! contact row; a revoked, standby or unknown sibling is refused and stores
//! nothing; the own key under a foreign claim is refused before any decrypt.
//! Real profiles of one account, real signed lists, real sessions; a row or a
//! contact is planted only where an older build or a restored file would have
//! left it.

use super::{own_support::*, revoked_support::*, *};

/// The notices a profile holds, answered or not.
fn notice_count(party: &Party) -> usize {
    party.profile.pending_own_device_notices().unwrap().len()
}

/// `blob` refused as the holder of its id is not an active, unrevoked sibling:
/// the profile still holds what it held, and no session was opened.
fn assert_refused_with_nothing_stored(party: &Party, blob: &[u8], before: &[(String, Vec<u8>)]) {
    let refused = open(party, blob);
    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert!(snapshot(party) == before, "nothing was stored");
}

#[tokio::test]
async fn an_active_sibling_is_accepted_and_the_own_account_gets_no_contact_row() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"from device two").await;

    let received = open(&siblings.one, &first).unwrap();

    assert_eq!(received.as_slice(), b"from device two");
    assert_eq!(siblings.one.session_row_count(), 1, "the session is stored");
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn a_sibling_is_accepted_on_its_first_message_and_on_an_established_one() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"one").await;
    assert_eq!(open(&siblings.one, &first).unwrap().as_slice(), b"one");
    // The reply opens a state of the other device; the next message of the
    // sibling then continues a state it holds and is not session-starting.
    let reply = send(&siblings.one, &mut siblings.two, b"reply")
        .await
        .unwrap();
    assert_eq!(open(&siblings.two, &reply).unwrap().as_slice(), b"reply");
    let established = send(&siblings.two, &mut siblings.one, b"two")
        .await
        .unwrap();
    assert!(!starts_session(&established), "an established message");

    let received = open(&siblings.one, &established).unwrap();

    assert_eq!(received.as_slice(), b"two");
    assert_no_own_contact_or_trust(&siblings.one);
    assert_no_own_contact_or_trust(&siblings.two);
}

#[tokio::test]
async fn a_first_message_from_a_revoked_sibling_is_refused_and_stores_nothing_even_with_an_own_contact_row()
 {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"from the revoked").await;
    let both = both(&siblings.one, &siblings.two);
    // An older build left an own contact row that still shows the key active.
    plant_own_contact(&siblings.one, &list_of(&siblings.one, 2, &both));
    keep(
        &siblings.one,
        &list_of(&siblings.one, 3, &revoking(both, 2, &key_of(&siblings.two))),
    );
    let before = snapshot(&siblings.one);

    assert_refused_with_nothing_stored(&siblings.one, &first, &before);
    assert_eq!(siblings.one.session_row_count(), 0);
}

#[tokio::test]
async fn a_first_message_from_a_sibling_revoked_only_by_a_learned_list_is_refused() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"from the revoked").await;
    let revoked = list_of(
        &siblings.one,
        3,
        &revoking(
            both(&siblings.one, &siblings.two),
            2,
            &key_of(&siblings.two),
        ),
    );
    // The kept list still lists the key as active; only the observed set knows.
    learn_own(&siblings.one, &revoked);
    let before = snapshot(&siblings.one);

    assert_refused_with_nothing_stored(&siblings.one, &first, &before);
}

#[tokio::test]
async fn what_the_attached_list_of_a_refused_sibling_taught_stays_stored() {
    let mut siblings = siblings().await;
    let devices = both(&siblings.one, &siblings.two);
    // The sibling's kept list also carries the removal of a third device.
    let third = stranger_key();
    keep(
        &siblings.two,
        &list_of(&siblings.two, 4, &revoking(devices.clone(), 3, &third)),
    );
    let first = first_message_to(&siblings.two, &mut siblings.one, b"carries evidence").await;
    keep(
        &siblings.one,
        &list_of(
            &siblings.one,
            3,
            &revoking(devices, 2, &key_of(&siblings.two)),
        ),
    );
    let (notices, held) = (notice_count(&siblings.one), held_ids(&siblings.one));

    let refused = open(&siblings.one, &first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(
        notice_count(&siblings.one),
        notices + 1,
        "the removal is noticed"
    );
    assert_eq!(held_ids(&siblings.one), held, "no one-time prekey spent");
    assert_eq!(siblings.one.session_row_count(), 0);
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn a_message_from_a_standby_sibling_is_refused_and_stores_nothing() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"from standby").await;
    keep(&siblings.one, &standby_list(&siblings.two, 3));
    let before = snapshot(&siblings.one);

    // The id has another active key, so the message is bound to that one and
    // does not bind (as for a contact's standby device).
    let refused = open(&siblings.one, &first);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Core(CoreError::Binding(
                BindingError::Invalid
            )))
        ),
        "{refused:?}"
    );
    assert!(snapshot(&siblings.one) == before, "nothing was stored");
    assert_no_own_contact_or_trust(&siblings.one);
}

#[tokio::test]
async fn an_established_message_from_a_revoked_sibling_is_refused_and_its_row_is_kept() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"one").await;
    open(&siblings.one, &first).unwrap();
    let reply = send(&siblings.one, &mut siblings.two, b"reply")
        .await
        .unwrap();
    open(&siblings.two, &reply).unwrap();
    let established = send(&siblings.two, &mut siblings.one, b"two")
        .await
        .unwrap();
    assert!(!starts_session(&established));
    let name = row_name_of(&siblings.two);
    let row = siblings.one.row_for(&siblings.two).unwrap();
    let devices = both(&siblings.one, &siblings.two);
    plant_own_contact(&siblings.one, &list_of(&siblings.one, 2, &devices));
    keep(
        &siblings.one,
        &list_of(
            &siblings.one,
            3,
            &revoking(devices, 2, &key_of(&siblings.two)),
        ),
    );
    // The keep deleted the row; a restored file brings it back.
    plant(&siblings.one, &name, &row);
    let before = snapshot(&siblings.one);

    assert_refused_with_nothing_stored(&siblings.one, &established, &before);
    assert_eq!(
        value_at(&siblings.one, &name),
        Some(row),
        "the row is untouched"
    );
}

#[tokio::test]
async fn a_sibling_the_kept_list_does_not_list_is_refused_even_when_the_attached_list_lists_it() {
    let mut siblings = unlisted_siblings().await;
    let joint = list_of(&siblings.two, 2, &both(&siblings.one, &siblings.two));
    keep(&siblings.two, &joint);
    // `one` kept nothing that names device 2; the attached list does.
    let first = first_message_to(&siblings.two, &mut siblings.one, b"newly linked").await;
    let held = held_ids(&siblings.one);

    let refused = open(&siblings.one, &first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(siblings.one.session_row_count(), 0);
    assert_eq!(held_ids(&siblings.one), held, "no one-time prekey spent");
    assert_no_own_contact_or_trust(&siblings.one);
}

/// A sibling's first message with the own identity key and a foreign claim,
/// opened by `one`: the typed refusal and an unchanged store.
fn assert_foreign_claim_refused(one: &Party, blob: &[u8]) {
    let before = snapshot(one);

    let refused = open(one, blob);

    assert!(
        matches!(refused, Err(ReceiveError::OwnKeyForeignClaim)),
        "{refused:?}"
    );
    assert!(
        snapshot(one) == before,
        "no contact, session, notice or spent prekey"
    );
    assert_no_own_contact_or_trust(one);
}

#[tokio::test]
async fn the_own_key_with_a_foreign_claim_is_refused_before_any_decrypt() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"claims another account").await;
    let held = held_ids(&siblings.one);

    assert_foreign_claim_refused(&siblings.one, &with_a_foreign_claim(&first));

    assert_eq!(
        held_ids(&siblings.one),
        held,
        "the prekey it named is unspent"
    );
    assert_eq!(siblings.one.session_row_count(), 0);
}

#[tokio::test]
async fn the_own_key_with_a_foreign_claim_is_refused_with_a_ciphertext_that_cannot_open() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"garbage follows").await;
    let mut envelope = Envelope::decode(&with_a_foreign_claim(&first)).unwrap();
    // Nothing is read from the ciphertext: it would be refused as malformed.
    envelope.ciphertext = vec![0xff; 40];
    assert!(Inbox::starts_session(&envelope.encode()).is_err());

    assert_foreign_claim_refused(&siblings.one, &envelope.encode());
}

#[tokio::test]
async fn an_established_blob_with_the_own_key_and_a_foreign_claim_is_refused_the_same_way() {
    let mut siblings = siblings().await;
    let first = first_message_to(&siblings.two, &mut siblings.one, b"one").await;
    open(&siblings.one, &first).unwrap();
    let reply = send(&siblings.one, &mut siblings.two, b"reply")
        .await
        .unwrap();
    open(&siblings.two, &reply).unwrap();
    let established = send(&siblings.two, &mut siblings.one, b"two")
        .await
        .unwrap();
    assert!(!starts_session(&established));

    assert_foreign_claim_refused(&siblings.one, &with_a_foreign_claim(&established));
}

#[tokio::test]
async fn a_message_of_a_contact_is_not_taken_for_the_own_account() {
    let mut siblings = siblings().await;
    let carol = party("carol", 3).await;
    let hello = send(&carol, &mut siblings.one, b"hello from a contact")
        .await
        .unwrap();

    let received = open(&siblings.one, &hello).unwrap();

    assert_eq!(received.as_slice(), b"hello from a contact");
    assert!(
        siblings
            .one
            .profile
            .contact(&carol.account_id())
            .unwrap()
            .is_some(),
        "the contact path stored the contact"
    );
}
