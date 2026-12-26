// SPDX-License-Identifier: AGPL-3.0-only
//! The user adds an account again after deleting it (ADR 0011 section 2.6.7, "The re-add of a
//! deleted account"): the records a node serves are checked against the tombstone in the
//! transaction that stores the contact. An older list, also one that only teaches a revocation, is
//! refused with nothing written; a list that goes forward is stored and removes the tombstone; a
//! key the tombstone holds as revoked is never active in the contact added again. Real profiles
//! and signed records; only the nodes are scripted.

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceStatus,
};
use pigeon_store::{
    contacts::Tombstone,
    error::{ContactError, StoreError},
};

use super::*;
use crate::error::StoreCause;

/// The scene of a profile that held `bob` with the second device `second` active in the list
/// version 2 and revoked in the list version 3, and deleted him: the tombstone holds the floors
/// 1 and 3 and the revoked `second`.
async fn deleted_with_a_revoked_second_device(
    bob: &Peer,
    doc: &[u8],
    second: &DeviceAuthPublicKey,
) -> (Scene, String) {
    let scene = device_of_an_account();
    let node = address(1);
    for (version, revoked) in [(2, false), (3, true)] {
        let list = bob.device_list(version, &bob.with_second_device(second, revoked));
        let messenger = messenger(serving_list(bob, doc, &node, list), &scene);
        messenger
            .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
            .await
            .unwrap();
    }
    scene.profile.delete_contact(&bob.account_id()).unwrap();
    (scene, node)
}

/// A node that serves the identity doc `doc` of `bob` and `list`. The doc is signed once by the
/// caller: a second signature over the same version would be another record, a fork.
fn serving_list(bob: &Peer, doc: &[u8], node: &str, list: Vec<u8>) -> Mesh {
    let served = Served {
        identity_doc: doc.to_vec(),
        device_list: list,
    };
    serving(node, &bob.account_id(), &served)
}

fn tombstone_of(scene: &Scene, bob: &Peer) -> Option<Tombstone> {
    scene
        .profile
        .tombstone_for_a_test(&bob.account_id())
        .unwrap()
}

#[tokio::test]
async fn a_node_that_serves_a_list_below_the_floor_of_the_tombstone_stores_nothing() {
    let bob = Peer::new(BOB_SEED);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let doc = bob.identity_doc();
    let (scene, node) = deleted_with_a_revoked_second_device(&bob, &doc, &second).await;
    let before = tombstone_of(&scene, &bob).unwrap();
    let older = bob.device_list(2, &bob.with_second_device(&second, false));
    let messenger = messenger(serving_list(&bob, &doc, &node, older), &scene);

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await;

    assert!(
        matches!(&added, Err(SdkError::Store(StoreCause(error)))
            if *error == StoreError::Contact(ContactError::ContactNotNewer)),
        "{:?}",
        added.err()
    );
    nothing_stored(&scene, &[&bob]);
    assert!(
        tombstone_of(&scene, &bob).unwrap() == before,
        "the tombstone is as it was"
    );
}

#[tokio::test]
async fn an_older_list_that_only_teaches_a_revocation_is_refused_and_teaches_the_tombstone_nothing()
{
    let bob = Peer::new(BOB_SEED);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let (node, doc) = (address(1), bob.identity_doc());
    // The profile held the list version 3 with the second device active, and deleted bob.
    let scene = device_of_an_account();
    let held = bob.device_list(3, &bob.with_second_device(&second, false));
    let messenger_at_three = messenger(serving_list(&bob, &doc, &node, held), &scene);
    messenger_at_three
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();
    scene.profile.delete_contact(&bob.account_id()).unwrap();
    let before = tombstone_of(&scene, &bob).unwrap();
    assert_eq!(before.revoked_keys(), []);
    // A node serves the list version 2 that revokes the second device.
    let older = bob.device_list(2, &bob.with_second_device(&second, true));
    let messenger = messenger(serving_list(&bob, &doc, &node, older), &scene);

    let added = messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await;

    assert!(
        matches!(&added, Err(SdkError::Store(StoreCause(error)))
            if *error == StoreError::Contact(ContactError::ContactNotNewer)),
        "{:?}",
        added.err()
    );
    nothing_stored(&scene, &[&bob]);
    let after = tombstone_of(&scene, &bob).unwrap();
    assert_eq!(after.revoked_keys(), [], "the revocation is not learned");
    assert!(after == before);
}

#[tokio::test]
async fn a_list_at_the_floor_of_the_tombstone_is_stored_and_removes_it() {
    let bob = Peer::new(BOB_SEED);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let doc = bob.identity_doc();
    let (scene, node) = deleted_with_a_revoked_second_device(&bob, &doc, &second).await;
    let at_the_floor = bob.device_list(3, &bob.with_second_device(&second, true));
    let messenger = messenger(serving_list(&bob, &doc, &node, at_the_floor), &scene);

    messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

    let contact = scene
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(contact.device_list_crypto().version(), 3);
    assert!(tombstone_of(&scene, &bob).is_none());
    assert!(
        scene
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
}

#[tokio::test]
async fn a_list_that_lists_the_revoked_device_again_holds_it_as_revoked() {
    let bob = Peer::new(BOB_SEED);
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let doc = bob.identity_doc();
    let (scene, node) = deleted_with_a_revoked_second_device(&bob, &doc, &second).await;
    // The list version 4 of the account lists the second device as active again.
    let again = bob.device_list(4, &bob.with_second_device(&second, false));
    let messenger = messenger(serving_list(&bob, &doc, &node, again), &scene);

    messenger
        .add_contact(&crate::NetworkId::public(), &bob.card(&[&node]))
        .await
        .unwrap();

    let contact = scene
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    let devices = contact.device_list_crypto().devices();
    assert!(matches!(
        devices.status(&second),
        Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(
        contact
            .device_list_crypto()
            .active_device(DeviceId::new(2).unwrap()),
        None
    );
    assert!(tombstone_of(&scene, &bob).is_none());
}
