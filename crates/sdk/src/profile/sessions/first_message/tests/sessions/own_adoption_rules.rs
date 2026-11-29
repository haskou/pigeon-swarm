// SPDX-License-Identifier: AGPL-3.0-only
//! The rule of the adoption of a served own list (spec section 3.10.4 point 4;
//! card PS-1309, tests L7 to L12 and L17 of the holder note): the own key holds
//! its id, a signature that fails adopts nothing, the swap is retried as a
//! whole, the adoption commits with its observation, and a publication fetch
//! never adopts. The scene is the one of `own_adoption`.

use std::{cell::Cell, rc::Rc};

use pigeon_crypto::identity_records::device_list::observation::observed_set::ObservedKeyState;
use pigeon_store::error::{OwnRecordError, StoreError};

use super::{
    confirmation::serve_list,
    own_adoption::{
        all_three, first_listed, held_list, learn_list, learn_served, notice_count, observed_state,
        third_version, trio, with_a_bad_classical_signature, with_a_bad_post_quantum_signature,
    },
    own_support::{both, first_message_to, learn_own, revoking},
    revoked_support::key_of,
    *,
};
use crate::{
    own_list::OwnListSubject, profile::devices::own_observation::set_before_adoption_swap,
};

// L7

#[tokio::test]
async fn no_adoption_unless_the_own_key_holds_its_id() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let own = key_of(&trio.one);

    // (a) The served list revokes the own key.
    let revoked_own = revoking(all_three(&trio), 1, &own);
    learn_list!(trio.one, first_listed(&trio.one, 3, &revoked_own))
        .await
        .unwrap();
    assert_eq!(
        held_list(&trio.one),
        before,
        "(a) revoked in the served list"
    );
}

#[tokio::test]
async fn a_served_list_that_makes_the_own_key_a_standby_key_is_not_adopted() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let own = key_of(&trio.one);
    // A larger key holds the id of the own key, which stays listed: standby.
    let newcomer = loop {
        let candidate = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        if candidate.serialize() > own.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(trio.one.account.device_id(), newcomer).unwrap();
    let standby = all_three(&trio).merge(&other).unwrap();

    learn_list!(trio.one, first_listed(&trio.one, 3, &standby))
        .await
        .unwrap();

    assert_eq!(held_list(&trio.one), before, "(b) standby");
}

#[tokio::test]
async fn a_served_list_that_lists_the_own_key_under_another_id_is_not_adopted() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let mut elsewhere = DeviceSet::new();
    elsewhere
        .add(DeviceId::new(9).unwrap(), key_of(&trio.one))
        .unwrap();
    elsewhere
        .add(trio.two.account.device_id(), key_of(&trio.two))
        .unwrap();

    learn_list!(trio.one, first_listed(&trio.one, 3, &elsewhere))
        .await
        .unwrap();

    assert_eq!(held_list(&trio.one), before, "(c) another id");
}

#[tokio::test]
async fn a_key_the_observed_set_holds_as_revoked_adopts_nothing_even_when_a_list_lists_it_active() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    // Only the observed set knows: a list one learned revokes the own key.
    let revoked_own = revoking(all_three(&trio), 1, &key_of(&trio.one));
    learn_own(&trio.one, &first_listed(&trio.one, 3, &revoked_own));

    learn_list!(trio.one, first_listed(&trio.one, 4, &all_three(&trio)))
        .await
        .unwrap();

    assert_eq!(
        held_list(&trio.one),
        before,
        "(d) revoked in the observed set"
    );
}

// L8

#[tokio::test]
async fn a_served_list_whose_signature_fails_is_not_adopted() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let (state, notices) = (
        observed_state(&trio.one, &key_of(&trio.three)),
        notice_count(&trio.one),
    );
    let v3 = third_version(&trio);

    for forged in [
        with_a_bad_classical_signature(&v3),
        with_a_bad_post_quantum_signature(&v3),
    ] {
        // The answer is observed as it always was: a list that carries evidence
        // under a bad signature teaches nothing, and is not an error.
        learn_list!(trio.one, forged).await.unwrap();

        assert_eq!(held_list(&trio.one), before, "nothing is adopted");
        assert_eq!(observed_state(&trio.one, &key_of(&trio.three)), state);
        assert_eq!(notice_count(&trio.one), notices);
        assert!(
            !trio.one.profile.lists_fetched.served(),
            "not a verified answer"
        );
    }
}

// L9

#[tokio::test]
async fn a_lost_swap_is_retried_with_the_whole_observation() {
    let mut trio = trio().await;
    let attempts = Rc::new(Cell::new(0));
    let seen = Rc::clone(&attempts);
    let _hook = set_before_adoption_swap(move || {
        seen.set(seen.get() + 1);
        if seen.get() == 1 {
            Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
        } else {
            Ok(())
        }
    });
    let v3 = third_version(&trio);

    learn_list!(trio.one, v3.clone()).await.unwrap();

    assert_eq!(attempts.get(), 2, "the transaction ran again");
    assert_eq!(held_list(&trio.one), v3, "adopted by the second attempt");
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.three)),
        Some(ObservedKeyState::Listed),
        "the observation of the list is kept"
    );
}

#[tokio::test]
async fn a_keep_below_the_adopted_version_is_refused() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    learn_list!(trio.one, v3.clone()).await.unwrap();
    let below = first_listed(&trio.one, 2, &all_three(&trio));

    let refused = trio.one.profile.keep_published_records(
        &trio.one.account_id(),
        &trio.one.identity_doc,
        &below,
    );

    assert!(matches!(
        refused,
        Err(SdkError::Store(StoreError::OwnRecord(
            OwnRecordError::OwnRecordsNotNewer
        )))
    ));
    assert_eq!(held_list(&trio.one), v3);
}

// L10

#[tokio::test]
async fn the_adopted_bytes_are_handed_out_and_the_next_list_is_signed_above_them() {
    let mut trio = trio().await;
    let v3 = third_version(&trio);
    learn_list!(trio.one, v3.clone()).await.unwrap();

    let id = trio.one.account_id();
    let records = trio.one.profile.published_records(&id).unwrap().unwrap();
    let (doc, list) = records.records_to_hand_out().unwrap();
    assert_eq!(
        doc,
        trio.one.identity_doc.as_slice(),
        "the IdentityDoc is never replaced"
    );
    assert_eq!(list, v3.as_slice());
    let base = trio.one.profile.next_list_base(&id, &[], None).unwrap();
    assert_eq!(base.version_floor(), 3, "the next list is signed above it");
}

// L11

#[tokio::test]
async fn the_adopt_commits_with_its_observation() {
    let mut trio = trio().await;
    let first = first_message_to(&trio.two, &mut trio.one).await;
    open(&trio.one, &first).unwrap();
    assert!(
        trio.one.row_for(&trio.two).is_some(),
        "a session with `two`"
    );
    let before = held_list(&trio.one);
    // The served list adds `three` and revokes `two`.
    let served = first_listed(
        &trio.one,
        3,
        &revoking(all_three(&trio), 2, &key_of(&trio.two)),
    );

    // A store failure right before the swap leaves neither the observation nor
    // the adoption: the list was not even observed.
    let hook = set_before_adoption_swap(|| {
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
    });
    let failed = learn_list!(trio.one, served.clone()).await;
    assert!(failed.is_err());
    drop(hook);
    assert_eq!(held_list(&trio.one), before);
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.two)),
        Some(ObservedKeyState::Listed),
        "the observation did not commit alone"
    );
    assert!(trio.one.row_for(&trio.two).is_some(), "the row is intact");

    let notices = notice_count(&trio.one);
    learn_list!(trio.one, served.clone()).await.unwrap();

    assert_eq!(held_list(&trio.one), served);
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.two)),
        Some(ObservedKeyState::Revoked)
    );
    assert!(
        trio.one.row_for(&trio.two).is_none(),
        "the row of the revoked key is deleted"
    );
    assert!(
        notice_count(&trio.one) > notices,
        "the notices of the list are raised"
    );
}

// L12

#[tokio::test]
async fn a_publication_fetch_observes_and_never_adopts() {
    let mut trio = trio().await;
    let before = held_list(&trio.one);
    let v3 = third_version(&trio);
    serve_list(&mut trio.one, v3).await;
    let id = trio.one.account_id();
    let subject = OwnListSubject {
        account: &trio.one.account,
        account_id: &id,
        keys: trio.one.account.keys().unwrap(),
        identity_doc_bytes: &trio.one.identity_doc,
    };

    let served = crate::own_list::fetch_served(&mut trio.one.served, &trio.one.profile, &subject)
        .await
        .unwrap();

    assert_eq!(served.version(), 3);
    assert_eq!(
        held_list(&trio.one),
        before,
        "the publication reads it, never keeps it"
    );
    assert_eq!(
        observed_state(&trio.one, &key_of(&trio.three)),
        Some(ObservedKeyState::Listed),
        "the observation ran"
    );
    assert!(!trio.one.profile.lists_fetched.served());
}

// L17

#[tokio::test]
async fn the_served_flag_is_set_only_by_a_verified_learning_answer() {
    let mut trio = trio().await;
    assert!(!trio.one.profile.lists_fetched.served(), "empty at open");
    // An unverified answer does not set it.
    let forged = with_a_bad_post_quantum_signature(&third_version(&trio));
    learn_list!(trio.one, forged).await.unwrap();
    assert!(!trio.one.profile.lists_fetched.served());

    // A verified answer sets it, even when it teaches nothing.
    learn_list!(
        trio.one,
        first_listed(&trio.one, 2, &both(&trio.one, &trio.two))
    )
    .await
    .unwrap();
    assert!(trio.one.profile.lists_fetched.served());

    // It is never stored: the next open starts with it empty.
    trio.one.restart();
    assert!(
        !trio.one.profile.lists_fetched.served(),
        "empty after a reopen"
    );
}
