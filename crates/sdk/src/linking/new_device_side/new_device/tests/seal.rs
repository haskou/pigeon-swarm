// SPDX-License-Identifier: AGPL-3.0-only
//! The seal of the one reply: the reply of kind "confirmed" is sealed only with
//! the confirmation that R3 on every answer of the rotation returned
//! (`SdkDirectory::fetch_every_answer`, then `ProvisioningPort::decide_reply`),
//! against a scripted directory that serves the list the test chooses; the
//! reply of kind "refused" takes neither a list nor a confirmation.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::scripted::{ServesRecord, ServesRecordNodes};
use std::{sync::Arc, time::Duration};

use pigeon_core::envelope::{Envelope, TEMPORARY_SENDER_CLAIM};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    identity::IdentityPublicKey,
    identity_records::{device_list::DeviceStatus, linking_bundle::verified::LINKING_DEVICE_ID},
    local_protection::MonotonicClock,
    session::{
        linking::error::ProvisioningError,
        send_ready::{R3Outcome, SendReadyConfirmation},
    },
    write_grant::WriteGrant,
};
use pigeon_new_device::{
    CancelHandle, DeviceListSource as _, LinkingError as PortError, ProvisioningPort as _,
    PutOutcome, ReplyContext,
};
use pigeon_platform::timer::TokioTimer;

use super::{
    super::ports::{PORT, RegisteredGrants, SdkDirectory, SdkReply},
    addresses,
    scripted::ScriptedOwnNodes,
};
use crate::linking::{
    AcceptedProvisioning, CarriedGrant, GrantSender,
    new_device_side::SealReplyError,
    test_support::{
        Existing, ManualMonotonic, NewDevice, accepted_provisioning, manual_clock, millis_now,
        write_grant,
    },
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

/// R3 on a rotation of one node that serves `served`, for the provisioning
/// the scene accepted.
async fn r3_decide(scene: &Scene, served: Vec<u8>) -> R3Outcome {
    let provisioning = &scene.held.provisioning;
    let answers = SdkDirectory::new(&ServesRecordNodes(served), &TokioTimer)
        .fetch_every_answer(
            provisioning,
            &["directory".to_owned()],
            Duration::from_secs(1),
            &|| false,
        )
        .await
        .expect("the scripted directory serves a list");
    PORT.decide_reply(provisioning, &answers)
        .expect("the answers are decided on")
}

/// The confirmation of a rotation that confirms.
async fn confirmation(scene: &Scene) -> SendReadyConfirmation {
    match r3_decide(scene, scene.existing.device_list.clone()).await {
        R3Outcome::Confirmed(confirmation) => confirmation,
        other @ (R3Outcome::AnotherHolder | R3Outcome::NotConfirmed) => {
            panic!("the carried list confirms the initiator: {other:?}")
        }
    }
}

fn the_new_key_and_no_grants() -> (
    pigeon_crypto::device_auth::DeviceAuthPublicKey,
    [WriteGrant; 0],
) {
    (pigeon_crypto::mothers::device_auth_public_key(), [])
}

/// The list the existing device signed at `version` with its own key revoked.
fn list_revoking_the_initiator(existing: &Existing, version: u64) -> Vec<u8> {
    let mut devices = existing.verified_list.devices().clone();
    let own_key = existing.device_public_key();
    devices.revoke(&own_key).expect("revoked");
    assert_eq!(
        devices.status(&own_key),
        Some(DeviceStatus::Revoked(existing.account.device_id()))
    );
    existing.signed_list(version, &devices)
}

#[tokio::test]
async fn a_confirmed_reply_is_sealed_when_the_rotation_confirms_the_initiator() {
    let mut scene = Scene::accepted();
    let confirmation = confirmation(&scene).await;
    let (key, grants) = the_new_key_and_no_grants();
    let held = &mut scene.held;

    let sealed = held.provisioning.seal_confirmed_reply(
        confirmation,
        &SdkDeviceAuthPublicKey::from_crypto(key),
        &grants,
    );

    assert!(sealed.is_ok(), "the rotation confirms: {sealed:?}");
}

#[tokio::test]
async fn a_list_that_revokes_the_initiator_makes_no_confirmation_to_seal_with() {
    // The provisioning carried a list in which the existing device is active.
    // Sealed on that list the reply would go out; the rotation serves a newer
    // list that revokes it, so R3 names another holder and returns nothing to
    // seal with.
    let scene = Scene::accepted();
    let revoking = list_revoking_the_initiator(&scene.existing, 2);

    let outcome = r3_decide(&scene, revoking).await;

    assert_eq!(outcome, R3Outcome::AnotherHolder);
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
    let confirmation = confirmation(&scene).await;
    let (key, grants) = the_new_key_and_no_grants();
    let held = &mut scene.held;
    held.provisioning.seal_refused_reply().expect("first seal");

    let confirmed_after = held.provisioning.seal_confirmed_reply(
        confirmation,
        &SdkDeviceAuthPublicKey::from_crypto(key),
        &grants,
    );
    let refused_after = held.provisioning.seal_refused_reply();

    let already = Err(SealReplyError::Session(ProvisioningError::AlreadySealed));
    assert_eq!(confirmed_after, already);
    assert_eq!(refused_after, already);
}

/// The envelope of the reply the port makes: the temporary identity, the fixed
/// temporary claim, the linking device id and a ciphertext that is no stub.
fn assert_reply_envelope(blob: &[u8], temporary: &IdentityPublicKey) {
    let envelope = Envelope::decode(blob).expect("an envelope");
    assert_eq!(&envelope.sender_identity, temporary);
    assert_eq!(envelope.sender_claim, TEMPORARY_SENDER_CLAIM);
    assert_eq!(
        envelope.sender_device,
        DeviceId::new(LINKING_DEVICE_ID).unwrap()
    );
    assert!(
        envelope.ciphertext.len() > 100,
        "a sealed reply, not a stub: {} bytes",
        envelope.ciphertext.len()
    );
}

#[tokio::test]
async fn the_port_puts_the_confirmed_reply_in_the_envelope_of_the_temporary_identity() {
    let mut scene = Scene::accepted();
    let confirmation = confirmation(&scene).await;
    let temporary = *scene
        .existing
        .account
        .keys()
        .expect("keys")
        .identity_public_key();
    let key = pigeon_crypto::mothers::device_auth_public_key();

    let blob = PORT
        .seal_confirmed_reply(
            &mut scene.held.provisioning,
            &temporary,
            confirmation,
            &key,
            &RegisteredGrants::new(Vec::new()),
        )
        .expect("sealed");

    assert_reply_envelope(&blob, &temporary);
}

#[test]
fn the_port_puts_the_refused_reply_in_the_envelope_of_the_temporary_identity() {
    let mut scene = Scene::accepted();
    let temporary = *scene
        .existing
        .account
        .keys()
        .expect("keys")
        .identity_public_key();

    let blob = PORT
        .seal_refused_reply(&mut scene.held.provisioning, &temporary)
        .expect("sealed");

    assert_reply_envelope(&blob, &temporary);
}

/// X3 of `ServedDeviceList` (ADR 0027 section 2.2): the wait of a new device
/// takes a served list only for the account its accepted provisioning names,
/// so a list fetched for another account never seals a reply.
#[tokio::test]
async fn the_new_device_exit_refuses_a_list_of_another_account() {
    const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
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
        crate::directory::DirectoryClient::new(ServesRecord(scene.existing.device_list.clone()));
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
        &SdkDeviceAuthPublicKey::from_crypto(existing.device_public_key()),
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
        timer: Arc::new(TokioTimer),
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
