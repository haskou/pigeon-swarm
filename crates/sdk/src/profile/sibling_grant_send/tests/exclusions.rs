// SPDX-License-Identifier: AGPL-3.0-only
//! The step "to each sibling the verified own list lists as active" (spec
//! section 3.2.1): who gets no blob. Each test has an active sibling that still
//! gets its blob, so a step that sends nothing is red, and the sibling that
//! must not get one is checked by its bundle: the step fetches no bundle
//! (spends no one-time prekey) for a device it does not send to.

use std::{cell::Cell, rc::Rc};

use pigeon_core::payload::SizeClass;
use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet};

use super::scene::{Household, NODE, clock, key_below, stored_devices};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    port::DirectoryConnector as _,
    profile::{
        sessions::device_send::{ServedHolder, SiblingMessage},
        test_hook,
    },
};

/// A revocation of sibling 2 that the step knows from the served list, from
/// the observed set (a stale node lists the sibling active) or from the kept
/// list leaves the sibling without a blob and without a one-time prekey spent,
/// and the active sibling gets its blob.
#[tokio::test]
async fn a_sibling_the_account_revokes_gets_no_blob_and_the_active_one_does() {
    type Learn = fn(&Household, Vec<u8>);
    let cases: [(&str, Learn); 3] = [
        (
            "a_sibling_the_served_list_revokes_gets_no_blob_and_the_active_one_does",
            |home, list| home.serve(list),
        ),
        (
            "a_sibling_the_observed_set_revokes_gets_no_blob_when_a_stale_node_lists_it_active",
            |home, list| home.learn(&list),
        ),
        (
            "a_sibling_the_kept_list_revokes_gets_no_blob_when_a_stale_node_lists_it_active",
            |home, list| home.keep(&list),
        ),
    ];
    for (case, learn) in cases {
        let home = Household::new(3);
        learn(&home, home.sign_list(3, &home.listing_without(2)));

        let report = home.run().await.unwrap();

        assert_eq!(stored_devices(&home), [3], "{case}");
        assert_eq!(
            home.bundle_fetches_of(2),
            0,
            "{case}: no one-time prekey spent"
        );
        assert_eq!(report.sent, 1, "{case}");
    }
}

/// A full list that dropped sibling 2 below its floor revokes it (ADR 0011
/// point 7.2), though the observation step dropped it from the observed set at
/// once and the kept list or a stale node still lists it active: no blob, no
/// one-time prekey spent, and the active sibling gets its blob. The floor 3 is
/// above the version 2 that listed the sibling; a floor of 2 is not.
#[tokio::test]
async fn a_sibling_a_full_list_dropped_below_its_floor_gets_no_blob_and_the_active_one_does() {
    type Learn = fn(&Household, Vec<u8>);
    let cases: [(&str, Learn); 2] = [
        (
            "the_observed_set_dropped_it_and_the_kept_list_lists_it_active",
            |home, list| home.learn(&list),
        ),
        (
            "the_kept_list_adopted_the_full_list_and_a_stale_node_lists_it_active",
            |home, list| {
                home.learn(&list);
                home.keep(&list);
            },
        ),
    ];
    for (case, learn) in cases {
        let home = Household::new(3);
        learn(&home, home.sign_full_list(50, 3, &[1, 3]));

        let report = home.run().await.unwrap();

        assert_eq!(stored_devices(&home), [3], "{case}");
        assert_eq!(
            home.bundle_fetches_of(2),
            0,
            "{case}: no one-time prekey spent"
        );
        assert_eq!(report.sent, 1, "{case}");
    }
}

/// The twin of the test above, with the floor at the version that listed the
/// sibling: the floor does not cover it, so it still gets its blob.
#[tokio::test]
async fn a_sibling_listed_at_the_floor_of_a_full_list_still_gets_its_blob() {
    let home = Household::new(3);
    home.learn(&home.sign_full_list(50, 2, &[1, 3]));

    home.run().await.unwrap();

    assert_eq!(stored_devices(&home), [2, 3]);
}

#[tokio::test]
async fn a_standby_key_of_a_sibling_id_gets_nothing_and_the_active_holder_gets_the_blob() {
    let home = Household::new(2);
    // Two keys under id 2, as when two devices were linked at once: the larger
    // one is the holder (spec section 3.10.4 point 4), the smaller is standby.
    let mut standby = DeviceSet::new();
    standby
        .add(DeviceId::new(2).unwrap(), key_below(&home.device(2).key))
        .unwrap();
    let devices = home.listing().merge(&standby).unwrap();
    let list = home.sign_list(3, &devices);
    home.keep(&list);
    home.serve(list);

    home.run().await.unwrap();

    let stored = home.mesh.stored_intros();
    assert_eq!(stored.len(), 1, "one blob for the id 2");
    assert_eq!(
        stored[0].key,
        home.device(2).key_hash(),
        "the active holder"
    );
}

#[tokio::test]
async fn the_own_key_of_the_rotating_device_gets_no_blob() {
    let home = Household::new(2);

    home.run().await.unwrap();

    let stored = home.mesh.stored_intros();
    assert_eq!(stored.len(), 1, "the sibling got its blob");
    assert!(
        stored
            .iter()
            .all(|intro| intro.key != home.rotating().key_hash()),
        "no blob for the own key"
    );
    assert_eq!(home.bundle_fetches_of(1), 0, "no bundle of the own key");
}

#[tokio::test]
async fn a_sibling_bundle_below_the_session_floor_gets_no_blob_and_the_other_sibling_does() {
    let home = Household::new(3);
    home.mesh
        .serve_a_bundle_below_the_floor(home.account_bytes(), 2);

    let report = home.run().await.unwrap();

    assert_eq!(stored_devices(&home), [3]);
    assert_eq!((report.sent, report.pending), (1, 1));
}

#[tokio::test]
async fn a_removed_device_sends_nothing_and_asks_no_node() {
    let home = Household::new(2);
    home.learn(&home.sign_list(3, &home.listing_without(1)));

    let refused = home.run().await;

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert_eq!(home.mesh.node_connections(), 0, "no connection opened");
    assert_eq!(home.mesh.asks().len(), 0, "no directory request");
}

#[tokio::test]
async fn a_sibling_bundle_of_another_account_gets_no_blob_and_the_other_sibling_does() {
    let home = Household::new(3);
    home.serve_a_bundle_of_another_account(2);

    let report = home.run().await.unwrap();

    assert_eq!(
        stored_devices(&home),
        [3],
        "no session to the other account"
    );
    assert_eq!(home.bundle_fetches_of(2), 1, "the bundle was asked for");
    assert_eq!((report.sent, report.pending), (1, 1));
}

#[tokio::test]
async fn a_removal_the_own_list_fetch_of_the_step_learns_sends_nothing() {
    let home = Household::new(3);
    home.serve(home.sign_list(3, &home.listing_without(1)));

    let refused = home.run().await;

    assert_eq!(refused.err(), Some(SdkError::OwnDeviceRemoved));
    assert!(home.mesh.intro_addresses().is_empty(), "no intro send");
    assert_eq!(home.mesh.bundle_fetches(), 0, "no one-time prekey spent");
}

/// The seal of a message to sibling 2, called with no refusal of the send
/// before it, and how often the hook between the seal and the commit ran. With
/// `removed`, this device learns of its removal after it read what it needs.
async fn seal_to_sibling(removed: bool) -> (Option<SdkError>, usize) {
    let home = Household::new(2);
    let rotating = home.rotating();
    let mut directory = DirectoryClient::new(
        home.mesh
            .connect_directory(crate::port::NetworkEntry::public(), NODE)
            .await
            .unwrap(),
    );
    let list = rotating
        .profile
        .served_own_list(&rotating.account, &mut directory)
        .await
        .unwrap();
    let sibling = rotating
        .profile
        .own_holder_in(list.list(), DeviceId::new(2).unwrap())
        .unwrap()
        .unwrap();
    let records = rotating.profile.sibling_records().unwrap();
    if removed {
        home.learn(&home.sign_list(3, &home.listing_without(1)));
    }
    let seals = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let seals = Rc::clone(&seals);
        move || seals.set(seals.get() + 1)
    });

    let refused = rotating
        .profile
        .seal_grant_to_holder(
            &rotating.account,
            &mut directory,
            ServedHolder {
                holder: sibling,
                list: &list,
            },
            SiblingMessage {
                grant: &Household::new_grant(),
                used: &rotating.profile.use_for_tests(b"public"),
                class: SizeClass::IntroQueue,
            },
            &records,
            &clock(),
        )
        .await
        .err();

    (refused, seals.get())
}

/// The refusal is at the seal, before the signature: the commit returns the
/// same error, so the hook between the two tells them apart. A listed device
/// seals once.
#[tokio::test]
async fn sibling_seal_signs_nothing_for_a_removed_device() {
    assert_eq!(seal_to_sibling(false).await, (None, 1));

    assert_eq!(
        seal_to_sibling(true).await,
        (Some(SdkError::OwnDeviceRemoved), 0)
    );
}
