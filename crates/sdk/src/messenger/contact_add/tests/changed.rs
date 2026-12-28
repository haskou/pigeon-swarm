// SPDX-License-Identifier: AGPL-3.0-only
//! The two adds of the user for an account whose own keys are marked changed: an account that was
//! never accepted is refused before any node is asked, with an error that says what to do, and is
//! added once the user reconfirmed its number. How the mark is decided inside the add is tested in
//! `profile/directory/stored_contacts/tests/accept.rs`.

use super::*;
use crate::identifiers::AccountId as SdkAccountId;

/// Bob as a contact that was only looked up, then marked changed; the records he is served with
/// at each node are the ones the profile holds.
fn looked_up_and_marked(scene: &Scene, bob: &Peer) -> Served {
    let served = bob.served(1);
    scene
        .profile
        .accept_contact_crypto(&bob.account_id(), &served.identity_doc, &served.device_list)
        .unwrap();
    let change = bob.served_with_pq_key_of(&Peer::new(CAROL_SEED));
    let refused = scene.profile.accept_contact_crypto(
        &bob.account_id(),
        &change.identity_doc,
        &change.device_list,
    );
    assert!(refused.is_err());
    served
}

#[tokio::test]
async fn an_account_marked_changed_is_refused_by_both_adds_before_any_node_is_asked() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let served = looked_up_and_marked(&scene, &bob);
    let node = address(1);
    let mesh = serving(&node, &bob.account_id(), &served);
    let messenger = messenger(mesh.clone(), &scene);

    let by_card = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await;
    let by_entry = messenger
        .add_contact_from_entry(
            &crate::NetworkId::public(),
            &found(&bob.account_id()),
            &roles_at(&node),
        )
        .await;

    for refused in [by_card, by_entry] {
        assert_eq!(refused.err(), Some(SdkError::ChangedIdentityNotAccepted));
    }
    assert_eq!(mesh.directory_connections(), Vec::<String>::new());
    assert_eq!(mesh.asks(), []);
    assert!(
        !scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
}

#[tokio::test]
async fn the_number_of_a_refused_account_is_read_and_reconfirmed_and_then_the_add_goes_on() {
    let scene = device_of_an_account();
    let bob = Peer::new(BOB_SEED);
    let served = looked_up_and_marked(&scene, &bob);
    let node = address(1);
    let messenger = messenger(serving(&node, &bob.account_id(), &served), &scene);
    let own = scene.profile.device_account().unwrap();
    let account = SdkAccountId::from_crypto(bob.account_id());
    let number = scene.profile.contact_safety_number(&own, &account).unwrap();
    scene
        .profile
        .reconfirm_contact(&own, &account, number.digits())
        .unwrap();

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

    assert!(added.trust().verified() && !added.trust().changed());
    assert_eq!(added.safety_number().digits(), number.digits());
}

#[test]
fn the_refusal_says_to_compare_the_number_and_reconfirm_and_is_not_the_one_of_a_verified_contact() {
    let text = SdkError::ChangedIdentityNotAccepted.to_string();

    let compare = text.find("compare its safety number").expect(&text);
    let reconfirm = text.find("reconfirm it").expect(&text);
    assert!(compare < reconfirm, "{text}");
    assert_ne!(text, SdkError::VerifiedIdentityChanged.to_string());
    assert!(!text.contains("verified contact"), "{text}");
}
