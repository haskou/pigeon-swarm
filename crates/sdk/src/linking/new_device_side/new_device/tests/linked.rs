// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the wait (ADR 0025 section 2.8.5, spec section 3.8.10): the
//! device that a served `DeviceList` lists as active holds that list exactly as
//! the node served it, because the activation keeps those bytes as the device's
//! own `DeviceList`. The scene is the accepted provisioning of `tests`, a real
//! draft (real keys, the unit-test Argon2id cost) and lists the existing device
//! really signed; only the directory is scripted.

use std::{sync::Mutex, time::Duration};

use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::device_list::VerifiedDeviceList, mothers,
};
use pigeon_new_device::{Held, NodeRotation, ProvisioningPort as _, Waiting};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use super::{
    super::{
        DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed, ReplyOutcome,
        draft::SdkDraft,
        ports::PORT,
        wait::{WaitEnd, WaitStep},
    },
    Scene, addresses,
    scripted::ScriptedOwnNodes,
};
use crate::{
    error::TransportError,
    linking::{
        CarriedGrant, GrantSender,
        test_support::{
            Existing, NewDevice, accepted_provisioning, manual_clock, millis_now, write_grant,
        },
    },
    new_device_draft::{DraftEnvironment, MemoryDrafter},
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

/// A drafter that makes the draft of a [`MemoryDrafter`] and keeps the device
/// key of that draft, so the list that lists the new device can name it.
struct RecordingDrafter {
    inner: MemoryDrafter,
    device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl DeviceDrafter for RecordingDrafter {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let draft = self.inner.draft(seed)?;
        *self.device_key.lock().expect("lock") = Some(*draft.device_key());
        Ok(draft)
    }
}

/// A scene whose reply is sent: the device is waiting for its listing, and
/// `listing` is the list that the existing device signs for it (version 2).
/// The reply is sent by the product path: the account number is confirmed, R3
/// is served the list the provisioning carried, the keys are real, and the
/// class N node accepts the one `Put`.
async fn waiting_for_its_listing() -> (Scene, Vec<u8>) {
    let mut scene = Scene::confirmed().await;
    let drafter = RecordingDrafter {
        inner: MemoryDrafter::new(PASSWORD, DraftEnvironment::for_open())
            .expect("a password that can be set"),
        device_key: Mutex::new(None),
    };
    let nodes = ScriptedOwnNodes::answering(Vec::new())
        .serving_list(scene.existing.device_list.clone())
        .accepting_puts();
    let sent = scene
        .linking
        .send_reply(&nodes, &drafter, &addresses())
        .await
        .expect("the scripted nodes serve the list the provisioning carried");
    assert_eq!(sent, ReplyOutcome::Sent);
    let device_key = drafter
        .device_key
        .lock()
        .expect("lock")
        .expect("the reply made a draft");
    let mut devices = scene.existing.verified_list.devices().clone();
    devices
        .add(DeviceId::new(2).unwrap(), device_key)
        .expect("the new key is listed");
    let listing = scene.existing.signed_list(2, &devices);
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

/// A waiting device over a provisioning that carries two grants, one per
/// network, the one number the count cannot guess (zero and one are the
/// values a mutant returns).
#[test]
fn a_waiting_device_counts_the_grants_its_provisioning_carried() {
    let clock = manual_clock();
    let existing = Existing::listing_networks(
        &[b'a'; 64],
        &[b"public".to_vec(), b"other".to_vec()],
        clock.as_ref(),
    );
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let sender = GrantSender::of_device(
        &existing.account.account_id().expect("account id"),
        &existing.device_key.public_key().expect("public key"),
    );
    let grants = vec![
        CarriedGrant::new(sender, write_grant(b"public")),
        CarriedGrant::new(sender, write_grant(b"other")),
    ];
    let provisioning = accepted_provisioning(&existing, &new, grants, &clock);
    let draft = MemoryDrafter::new(PASSWORD, DraftEnvironment::for_open())
        .expect("a password that can be set")
        .draft(&ProvisionedSeed::new(crate::test_seed::accepted_seed(
            &provisioning,
        )))
        .expect("the seed makes a draft");
    let held = Held {
        temporary_identity_key: *mothers::account_keys_a()
            .expect("account keys")
            .identity_public_key(),
        provisioning,
        accepted_at: Duration::ZERO,
        confirmed: true,
        draft: None,
        unsent: None,
    };

    let waiting = Waiting::new(
        held,
        SdkDraft::new(draft),
        existing.verified_list.clone(),
        existing.device_list.clone(),
        NodeRotation::new(&[]),
    );

    assert_eq!(PORT.carried_grant_count(&waiting.provisioning), 2);
}
