// SPDX-License-Identifier: AGPL-3.0-only
//! The seal of the one reply (card PS-730; review SL-PS712): the reply of kind
//! "confirmed" is sealed on the `DeviceList` that R3 fetched, carried by the
//! `FreshDeviceList` token, and on nothing else; the reply of kind "refused"
//! takes no list. That a confirmed seal without the token does not compile is
//! proven by the compile-fail tests in `tests/linking_state_ui.rs`; here the
//! token is made the only way there is, by the R3 fetch, against a scripted
//! directory that serves the list the test chooses.

use pigeon_crypto::{
    device_auth::DeviceAuthKey, identity_records::device_list::DeviceStatus,
    session::linking::error::ProvisioningError, write_grant::WriteGrant,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};

use super::{
    super::{FreshDeviceList, Stage, listing::fetch_verified, rotation::NodeRotation},
    Scene,
};
use crate::{
    error::TransportError,
    linking::{SealReplyError, test_support::Existing},
    peer::HeldDeviceList,
    port::{DirectoryConnector, DirectoryNode},
};

/// A directory that serves one `DeviceList` record to every fetch.
struct ServesList(Vec<u8>);

struct ListConnection(Vec<u8>);

impl DirectoryConnector for ServesList {
    type Node = ListConnection;

    async fn connect_directory(&self, _address: &str) -> Result<ListConnection, TransportError> {
        Ok(ListConnection(self.0.clone()))
    }
}

impl DirectoryNode for ListConnection {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
    ) -> Result<DirectoryResponse, TransportError> {
        Ok(DirectoryResponse::FetchRecord {
            record: self.0.clone(),
        })
    }
}

/// The token of an R3 fetch that returned `served`, for the provisioning the
/// scene accepted.
async fn r3_fetch(scene: &Scene, served: Vec<u8>) -> FreshDeviceList {
    let Stage::Accepted(held) = &scene.linking.stage else {
        panic!("the scene accepted a provisioning");
    };
    let provisioning = &held.provisioning;
    let mut rotation = NodeRotation::new(&["directory".to_owned()]);
    let (fresh, _bytes) = fetch_verified(
        &ServesList(served),
        &mut rotation,
        provisioning.identity_doc().keys(),
        *provisioning.account_id().as_bytes(),
        HeldDeviceList::new(provisioning.device_list(), provisioning.device_list_bytes()),
    )
    .await
    .expect("the scripted directory serves a list that verifies");
    fresh
}

fn the_new_key_and_no_grants() -> (
    pigeon_crypto::device_auth::DeviceAuthPublicKey,
    [WriteGrant; 0],
) {
    (
        DeviceAuthKey::generate_for_tests()
            .expect("key")
            .public_key()
            .expect("public key"),
        [],
    )
}

/// The list the existing device signed at `version` with its own key revoked.
fn list_revoking_the_initiator(existing: &Existing, version: u64) -> Vec<u8> {
    let mut devices = existing.verified_list.devices().clone();
    let own_key = existing.device_key.public_key().expect("public key");
    devices.revoke(&own_key).expect("revoked");
    assert_eq!(
        devices.status(&own_key),
        Some(DeviceStatus::Revoked(existing.account.device_id()))
    );
    existing.signed_list(version, &devices)
}

#[tokio::test]
async fn a_confirmed_reply_is_sealed_when_the_fresh_list_shows_the_initiator_active() {
    let mut scene = Scene::accepted().await;
    let fresh = r3_fetch(&scene, scene.existing.device_list.clone()).await;
    let (key, grants) = the_new_key_and_no_grants();
    let Stage::Accepted(held) = &mut scene.linking.stage else {
        panic!("accepted");
    };

    let sealed = held
        .provisioning
        .seal_confirmed_reply(&fresh, &key, &grants);

    assert!(
        sealed.is_ok(),
        "the fresh list lists the initiator: {sealed:?}"
    );
}

#[tokio::test]
async fn a_confirmed_reply_is_refused_when_the_fresh_list_shows_the_initiator_revoked() {
    // The provisioning carried a list in which the existing device is active.
    // Sealed on that list the reply would go out; sealed on the list R3 fetched
    // it must not, so a seal that ignored the token would pass this scene.
    let mut scene = Scene::accepted().await;
    let revoking = list_revoking_the_initiator(&scene.existing, 2);
    let fresh = r3_fetch(&scene, revoking).await;
    let (key, grants) = the_new_key_and_no_grants();
    let Stage::Accepted(held) = &mut scene.linking.stage else {
        panic!("accepted");
    };

    let sealed = held
        .provisioning
        .seal_confirmed_reply(&fresh, &key, &grants);

    assert_eq!(
        sealed,
        Err(SealReplyError::Session(
            ProvisioningError::InitiatorNotActive
        ))
    );
}

#[tokio::test]
async fn a_refused_reply_is_sealed_on_the_carried_list_and_takes_no_list() {
    let mut scene = Scene::accepted().await;
    let Stage::Accepted(held) = &mut scene.linking.stage else {
        panic!("accepted");
    };

    let sealed = held.provisioning.seal_refused_reply();

    assert!(sealed.is_ok(), "{sealed:?}");
}

#[tokio::test]
async fn the_session_seals_one_reply_only() {
    let mut scene = Scene::accepted().await;
    let fresh = r3_fetch(&scene, scene.existing.device_list.clone()).await;
    let (key, grants) = the_new_key_and_no_grants();
    let Stage::Accepted(held) = &mut scene.linking.stage else {
        panic!("accepted");
    };
    held.provisioning.seal_refused_reply().expect("first seal");

    let confirmed_after = held
        .provisioning
        .seal_confirmed_reply(&fresh, &key, &grants);
    let refused_after = held.provisioning.seal_refused_reply();

    let already = Err(SealReplyError::Session(ProvisioningError::AlreadySealed));
    assert_eq!(confirmed_after, already);
    assert_eq!(refused_after, already);
}
