// SPDX-License-Identifier: AGPL-3.0-only
//! A device whose own key is on standby links nothing (ADR 0011 section 2.6, merge list,
//! point 4; ADR 0027 section 2.3; card PS-804): refused with a typed error
//! before anything is signed, kept or sent.

use pigeon_crypto::identity_records::device_list::DeviceSet;

use super::{StepFourError, confirmed, device, grants_held, own_key, publishes};
use crate::{error::SdkError, linking::existing_side::existing::tests::scene::permanent_key};

#[tokio::test]
async fn a_standby_device_refuses_to_link_and_signs_publishes_and_stores_nothing() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let existing_key = own_key(&scene);
    let profile_key = scene.profile.device().auth_key().public_key().unwrap();
    let account_id = scene.existing.account.account_id().unwrap();
    // The profile kept a list that holds its own key at id 2 ...
    let mut kept = DeviceSet::new();
    kept.add(device(1), existing_key).unwrap();
    kept.add(device(2), profile_key).unwrap();
    scene
        .profile
        .keep_published_records(
            &account_id,
            &scene.existing.identity_doc,
            &scene.existing.signed_list(2, &kept),
        )
        .unwrap();
    // ... and the node serves one in which a larger key holds that id.
    let larger = loop {
        let candidate = permanent_key();
        if candidate.serialize() > profile_key.serialize() {
            break candidate;
        }
    };
    let mut served = DeviceSet::new();
    served.add(device(1), existing_key).unwrap();
    served.add(device(2), larger).unwrap();
    scene.node.serve(scene.existing.signed_list(3, &served));

    let refused = scene.apply().await;

    assert!(matches!(
        refused,
        Err(StepFourError::Sdk(SdkError::OwnKeyStandby))
    ));
    assert_eq!(publishes(&scene), 0, "no list was signed and published");
    assert_eq!(grants_held(&scene), 0, "no grant was stored");
    assert!(scene.device.pending().is_none(), "the linking is over");
}

#[tokio::test]
async fn an_active_device_still_links() {
    let key = permanent_key();
    let mut scene = confirmed(&key).await;

    let linked = scene.apply().await.expect("applied");

    assert!(linked.is_some());
}
