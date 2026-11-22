// SPDX-License-Identifier: AGPL-3.0-only
//! The seal of the one reply (card PS-730; review SL-PS712): the reply of kind
//! "confirmed" is sealed on the `DeviceList` that R3 fetched, carried by the
//! `FreshDeviceList` token, and on nothing else; the reply of kind "refused"
//! takes no list. That a confirmed seal without the token does not compile is
//! proven by the compile-fail tests in `tests/linking_state_ui.rs`; here the
//! token is made the only way there is, by the R3 fetch, against a scripted
//! directory that serves the list the test chooses.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::Clock, device_auth::DeviceAuthKey, identity_records::device_list::DeviceStatus,
    local_protection::MonotonicClock, session::linking::error::ProvisioningError,
    write_grant::WriteGrant,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_new_device::{
    CancelHandle, LinkingError as PortError, NodeRotation, ProvisioningPort as _, PutOutcome,
    ReplyContext, fetch_verified,
};

use super::{
    super::{
        FreshDeviceList,
        ports::{PORT, SdkDirectory, SdkReply},
    },
    addresses,
    scripted::ScriptedOwnNodes,
};
use crate::{
    error::TransportError,
    linking::{
        AcceptedProvisioning, CarriedGrant, GrantSender, SealReplyError,
        test_support::{
            Existing, ManualMonotonic, NewDevice, accepted_provisioning, manual_clock, millis_now,
            write_grant,
        },
    },
    port::{DirectoryConnector, DirectoryNode},
};

/// What the linking holds once it accepted a provisioning, owned: the seal
/// tests need the provisioning and not the linking around it.
struct Held {
    provisioning: AcceptedProvisioning,
}

/// An accepted provisioning of a real existing device, with that device.
struct Scene {
    existing: Existing,
    held: Held,
}

impl Scene {
    fn accepted() -> Self {
        let clock = manual_clock();
        let existing = Existing::new(clock.as_ref());
        let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
        let provisioning = accepted_provisioning(&existing, &new, Vec::new(), &clock);
        Self {
            existing,
            held: Held { provisioning },
        }
    }
}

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

/// The token of an R3 fetch that returned `served`, for the provisioning the
/// scene accepted.
async fn r3_fetch(scene: &Scene, served: Vec<u8>) -> FreshDeviceList {
    let provisioning = &scene.held.provisioning;
    let mut rotation = NodeRotation::new(&["directory".to_owned()]);
    let (fresh, _bytes) = fetch_verified(
        &SdkDirectory::new(&ServesList(served)),
        &PORT,
        &mut rotation,
        provisioning,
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
    let mut scene = Scene::accepted();
    let fresh = r3_fetch(&scene, scene.existing.device_list.clone()).await;
    let (key, grants) = the_new_key_and_no_grants();
    let held = &mut scene.held;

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
    let mut scene = Scene::accepted();
    let revoking = list_revoking_the_initiator(&scene.existing, 2);
    let fresh = r3_fetch(&scene, revoking).await;
    let (key, grants) = the_new_key_and_no_grants();
    let held = &mut scene.held;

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

#[test]
fn a_refused_reply_is_sealed_on_the_carried_list_and_takes_no_list() {
    let mut scene = Scene::accepted();
    let held = &mut scene.held;

    let sealed = held.provisioning.seal_refused_reply();

    assert!(sealed.is_ok(), "{sealed:?}");
}

#[tokio::test]
async fn the_session_seals_one_reply_only() {
    let mut scene = Scene::accepted();
    let fresh = r3_fetch(&scene, scene.existing.device_list.clone()).await;
    let (key, grants) = the_new_key_and_no_grants();
    let held = &mut scene.held;
    held.provisioning.seal_refused_reply().expect("first seal");

    let confirmed_after = held
        .provisioning
        .seal_confirmed_reply(&fresh, &key, &grants);
    let refused_after = held.provisioning.seal_refused_reply();

    let already = Err(SealReplyError::Session(ProvisioningError::AlreadySealed));
    assert_eq!(confirmed_after, already);
    assert_eq!(refused_after, already);
}

/// X3 of `ServedDeviceList` (ADR 0027 section 2.2): the wait of a new device
/// takes a served list only for the account its accepted provisioning names,
/// so a list fetched for another account never seals a reply.
#[tokio::test]
async fn the_new_device_exit_refuses_a_list_of_another_account() {
    const OTHER_SEED: &[u8; 64] =
        b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
    let scene = Scene::accepted();
    let held = &scene.held;
    let other = pigeon_core::account::Account::from_seed_bytes(
        OTHER_SEED,
        pigeon_crypto::registration_id::RegistrationId::generate(),
    )
    .expect("account")
    .account_id()
    .expect("account id");
    let mut directory =
        crate::directory::DirectoryClient::new(ListConnection(scene.existing.device_list.clone()));
    let served = directory
        .fetch_device_list(*other.as_bytes())
        .await
        .expect("the scripted directory serves a list");

    let taken = served.for_new_device(&held.provisioning);

    assert_eq!(
        taken,
        Err(crate::error::SdkError::ServedListOfAnotherAccount)
    );
}

/// The reply goes to the grant the provisioning carries for its initiator, and
/// nowhere else. The provisioning of the scene carries no grant, so the put
/// has no place to go.
#[tokio::test]
async fn a_reply_with_no_grant_for_the_initiator_dials_no_node() {
    let scene = Scene::accepted();
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();

    let outcome = reply_context()
        .put_reply(
            &PORT,
            &SdkReply::new(&nodes),
            &scene.held.provisioning,
            Duration::ZERO,
            b"a reply",
            &addresses(),
        )
        .await;

    assert!(matches!(outcome, Err(PortError::NoGrantForTheInitiator)));
    assert_eq!(
        nodes.outbound_dials(),
        0,
        "the grant is checked before the dial"
    );
    assert_eq!(nodes.puts(), 0);
}

#[tokio::test]
async fn a_reply_with_a_grant_for_the_initiator_is_put_once() {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let sender = GrantSender::of_device(
        &existing.account.account_id().expect("account id"),
        &existing.device_key.public_key().expect("public key"),
    );
    let grants = vec![CarriedGrant::new(sender, write_grant(b"public"))];
    let provisioning = accepted_provisioning(&existing, &new, grants, &clock);
    let nodes = ScriptedOwnNodes::answering(Vec::new()).accepting_puts();

    let outcome = reply_context()
        .put_reply(
            &PORT,
            &SdkReply::new(&nodes),
            &provisioning,
            Duration::ZERO,
            b"a reply",
            &addresses(),
        )
        .await;

    assert!(matches!(outcome, Ok(PutOutcome::Put)));
    assert_eq!(nodes.puts(), 1);
}

/// The context of a reply that nothing cuts off: the clocks are stopped and
/// nobody cancels.
fn reply_context() -> ReplyContext {
    let clock = manual_clock();
    ReplyContext {
        clock: clock as Arc<dyn Clock>,
        monotonic: Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
        cancel: CancelHandle::default(),
    }
}

/// The port ends the temporary session: the provisioning seals nothing after
/// it, so an ended linking cannot answer (the same refusal as a second seal).
#[test]
fn an_ended_session_seals_no_reply() {
    let mut open = Scene::accepted();
    let mut ended = Scene::accepted();
    PORT.end_session(&mut ended.held.provisioning);

    let open_seal = open.held.provisioning.seal_refused_reply();
    let ended_seal = ended.held.provisioning.seal_refused_reply();

    assert!(open_seal.is_ok(), "{open_seal:?}");
    assert_eq!(
        ended_seal,
        Err(SealReplyError::Session(ProvisioningError::AlreadySealed))
    );
}
