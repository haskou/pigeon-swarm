// SPDX-License-Identifier: AGPL-3.0-only
//! Row W9, "on an own-device session `0x02` started from the sibling's verified
//! bundle": which stored record the step continues and which it replaces.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::size_class::SizeClass;
use pigeon_crypto::{device::DeviceId, session::record::SessionRecordAddress};
use pigeon_store::sessions::row_name;

use super::scene::{Device, Household, NODE, clock};
use crate::{directory::DirectoryClient, port::DirectoryConnector as _};

/// The provenance byte of a session started here from a bundle, or confirmed.
const SEND_READY: u8 = 0x02;
/// The provenance byte of a session `bind` made and nothing confirmed.
const BOUND_NOT_CONFIRMED: u8 = 0x01;

/// The first byte of the row `device` holds for the device `other`, as stored.
fn provenance(device: &Device, other: &Device) -> Option<u8> {
    let holder = device
        .profile
        .own_holder(DeviceId::new(other.id).unwrap())
        .unwrap()
        .expect("the holder of the sibling id");
    device
        .profile
        .database
        .get(&row_name(&SessionRecordAddress::of(&holder).unwrap()))
        .unwrap()
        .map(|row| row[0])
}

/// Sibling 2 sent its first message to the rotating device 1, and device 1
/// opened it: device 1 holds a `0x01` record of device 2.
async fn sibling_two_bound_by_its_first_message(home: &Household) {
    let sibling = home.device(2);
    let handle = sibling.profile.device_account().unwrap();
    let mut directory = DirectoryClient::new(
        home.mesh
            .connect_directory(crate::port::NetworkEntry::public(), "b-node")
            .await
            .unwrap(),
    );
    let blob = sibling
        .profile
        .seal_grant_for_sibling(
            &handle,
            &mut directory,
            SdkDeviceId::from_crypto(DeviceId::new(1).unwrap()),
            &Household::new_grant(),
            SizeClass::MailboxPut,
            clock(),
        )
        .await
        .unwrap();
    assert!(home.opens_as_control(1, &blob));
    assert_eq!(
        provenance(home.rotating(), sibling),
        Some(BOUND_NOT_CONFIRMED)
    );
}

#[tokio::test]
async fn a_first_run_starts_a_send_ready_record_from_one_bundle_and_one_prekey() {
    let home = Household::new(2);
    assert_eq!(provenance(home.rotating(), home.device(2)), None);
    let prekeys = home.one_time_prekeys_left(2);

    home.run().await.unwrap();

    assert_eq!(
        provenance(home.rotating(), home.device(2)),
        Some(SEND_READY)
    );
    assert_eq!(home.bundle_fetches_of(2), 1);
    assert_eq!(home.one_time_prekeys_left(2), prekeys - 1);
}

#[tokio::test]
async fn a_second_run_continues_the_send_ready_record_and_fetches_no_second_bundle() {
    let home = Household::new(2);
    home.run().await.unwrap();
    let prekeys = home.one_time_prekeys_left(2);

    home.run_with(NODE, &Household::new_grant()).await.unwrap();

    assert_eq!(home.mesh.stored_intros().len(), 2, "a blob in each run");
    assert_eq!(home.bundle_fetches_of(2), 1, "one bundle in all");
    assert_eq!(home.one_time_prekeys_left(2), prekeys);
}

#[tokio::test]
async fn a_bound_record_that_is_not_send_ready_starts_a_new_state_from_the_bundle() {
    let home = Household::new(2);
    sibling_two_bound_by_its_first_message(&home).await;
    let prekeys = home.one_time_prekeys_left(2);

    home.run().await.unwrap();

    assert_eq!(home.mesh.stored_intros().len(), 1);
    assert_eq!(home.bundle_fetches_of(2), 1, "the bundle of the sibling");
    assert_eq!(home.one_time_prekeys_left(2), prekeys - 1);
    assert_eq!(
        provenance(home.rotating(), home.device(2)),
        Some(SEND_READY),
        "the new state is send-ready, never a promotion of the bound record"
    );
}
