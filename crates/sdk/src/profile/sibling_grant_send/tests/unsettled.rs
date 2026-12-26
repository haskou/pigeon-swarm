// SPDX-License-Identifier: AGPL-3.0-only
//! A send to the own devices stops before any request while the own list is not
//! settled: the seal would refuse to hand the records out, but only after the
//! list and a bundle were fetched, which spends the one-time prekey of a
//! sibling and turns the refusal into a pending one.

use pigeon_crypto::{device::DeviceId, error::RecordError};

use super::scene::{Household, clock};
use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    identifiers::DeviceId as SdkDeviceId,
    port::DirectoryConnector as _,
    size_class::SizeClass as SdkSizeClass,
};

fn not_settled() -> SdkError {
    SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState))
}

#[tokio::test]
async fn a_grant_for_a_sibling_is_refused_before_any_request_while_the_own_list_is_unsettled() {
    let home = Household::new(2);
    home.keep_an_unsettled_list();
    let rotating = home.rotating();
    let handle = rotating.profile.device_account().unwrap();
    let mut directory = DirectoryClient::new(
        home.mesh
            .connect_directory(crate::port::NetworkEntry::public(), "class-n-node")
            .await
            .unwrap(),
    );

    let refused = rotating
        .profile
        .seal_grant_for_sibling(
            &handle,
            &mut directory,
            SdkDeviceId::from_crypto(DeviceId::new(2).unwrap()),
            &Household::new_grant(),
            SdkSizeClass::IntroQueue,
            clock(),
        )
        .await;

    assert_eq!(refused.err(), Some(not_settled()));
    assert_eq!(home.mesh.asks().len(), 0, "no directory request");
    assert_eq!(
        home.bundle_fetches_of(2),
        0,
        "no bundle, no one-time prekey"
    );
}

#[tokio::test]
async fn the_sibling_step_reports_the_refusal_and_asks_for_no_bundle_while_the_own_list_is_unsettled()
 {
    let home = Household::new(2);
    home.keep_an_unsettled_list();

    let refused = home.run().await;

    assert_eq!(refused.err(), Some(not_settled()));
    assert_eq!(home.mesh.asks().len(), 0, "no directory request");
    assert_eq!(
        home.bundle_fetches_of(2),
        0,
        "no bundle, no one-time prekey"
    );
    assert!(home.mesh.intro_addresses().is_empty(), "no intro send");
}
