// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the wait (ADR 0025 section 2.8.5, spec section 3.8.10): the
//! device that a served `DeviceList` lists as active holds that list exactly as
//! the node served it, because the activation keeps those bytes as the device's
//! own `DeviceList`. The scene is the accepted provisioning of `tests`, a real
//! draft (real keys, the unit-test Argon2id cost) and lists the existing device
//! really signed; only the directory is scripted.

use pigeon_crypto::{device::DeviceId, identity_records::device_list::VerifiedDeviceList};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};

use super::{
    super::{
        Stage,
        listing::fetch_verified,
        rotation::NodeRotation,
        wait::{WaitEnd, WaitStep, Waiting},
    },
    Scene,
};
use crate::{
    error::TransportError,
    linking::{DeviceDrafter, ProvisionedSeed},
    new_device_draft::{DraftEnvironment, MemoryDrafter},
    peer::HeldDeviceList,
    port::{DirectoryConnector, DirectoryNode},
};

/// The password the drafted device protects its profile with.
const PASSWORD: &str = "a password for the new device";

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
        _via: &crate::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        Ok(DirectoryResponse::FetchRecord {
            record: self.0.clone(),
        })
    }
}

/// A scene whose reply is sent: the device is waiting for its listing, and
/// `listing` is the list that the existing device signs for it (version 2).
async fn waiting_for_its_listing() -> (Scene, Vec<u8>) {
    let mut scene = Scene::accepted().await;
    let Stage::Accepted(held) = std::mem::replace(&mut scene.linking.stage, Stage::Over) else {
        panic!("the scene accepted a provisioning");
    };
    let drafter = MemoryDrafter::new(PASSWORD, DraftEnvironment::for_open())
        .expect("a password that can be set");
    let draft = drafter
        .draft(&ProvisionedSeed::new(held.provisioning.seed()))
        .expect("a draft");
    let mut rotation = NodeRotation::new(&["directory".to_owned()]);
    let (fresh, bytes) = fetch_verified(
        &ServesList(scene.existing.device_list.clone()),
        &mut rotation,
        &held.provisioning,
        HeldDeviceList::new(
            held.provisioning.device_list(),
            held.provisioning.device_list_bytes(),
        ),
    )
    .await
    .expect("the scripted directory serves the list the provisioning carried");
    let mut devices = scene.existing.verified_list.devices().clone();
    devices
        .add(DeviceId::new(2).unwrap(), *draft.device_key())
        .expect("the new key is listed");
    let listing = scene.existing.signed_list(2, &devices);
    let waiting = Waiting::new(*held, draft, fresh.into_list(), bytes, rotation);
    scene.linking.stage = Stage::Waiting(Box::new(waiting));
    (scene, listing)
}

#[tokio::test]
async fn the_linked_device_holds_the_list_that_listed_it_exactly_as_the_node_served_it() {
    let (mut scene, listing) = Box::pin(waiting_for_its_listing()).await;

    let step = scene
        .linking
        .wait_step(&ServesList(listing.clone()))
        .await
        .expect("the wait is in order");

    let WaitStep::Ended(WaitEnd::Linked(linked)) = step else {
        panic!("a verified newer list that lists the key as active ends the wait linked");
    };
    assert_eq!(linked.device_list_bytes(), listing);
    let verified =
        VerifiedDeviceList::verify(linked.device_list_bytes(), scene.existing.doc.keys(), None)
            .expect("the kept bytes verify as the list that listed the device");
    assert_eq!(verified.version(), linked.device_list().version());
    assert_eq!(linked.device_id(), DeviceId::new(2).unwrap());
}

#[tokio::test]
async fn a_served_list_that_does_not_list_the_key_leaves_the_device_waiting() {
    let (mut scene, _listing) = Box::pin(waiting_for_its_listing()).await;
    let not_listing = scene
        .existing
        .signed_list(2, scene.existing.verified_list.devices());

    let step = scene
        .linking
        .wait_step(&ServesList(not_listing))
        .await
        .expect("the wait is in order");

    assert!(matches!(step, WaitStep::Waiting));
}
