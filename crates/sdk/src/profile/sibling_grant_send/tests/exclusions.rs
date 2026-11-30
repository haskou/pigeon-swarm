// SPDX-License-Identifier: AGPL-3.0-only
//! Row W9, "to each sibling the verified own list lists as active": who gets
//! no blob. Each test has an active sibling that still gets its blob, so a step
//! that sends nothing is red, and the sibling that must not get one is checked
//! by its bundle: the step fetches no bundle (spends no one-time prekey) for a
//! device it does not send to.

use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet};

use super::scene::{Household, key_below};
use crate::error::SdkError;

/// The device ids a stored blob was for, ascending.
fn stored_devices(home: &Household) -> Vec<u8> {
    let mut devices: Vec<u8> = home
        .mesh
        .stored_intros()
        .iter()
        .map(|intro| intro.device_id)
        .collect();
    devices.sort_unstable();
    devices
}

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
        assert_eq!(report.sent(), 1, "{case}");
    }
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
    assert_eq!((report.sent(), report.pending()), (1, 1));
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
    assert_eq!((report.sent(), report.pending()), (1, 1));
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
