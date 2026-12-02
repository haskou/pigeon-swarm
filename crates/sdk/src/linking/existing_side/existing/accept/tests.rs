// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's acceptance of the reply, rules A1 to A8 of ADR 0025
//! section 2.8.4, with real signed records and real libsignal sessions: the
//! provisioning is sent through `ExistingDevice::send`, the new device opens it
//! and answers on the session, and the reply comes back as a blob. Each
//! refusal is asserted by the rule that fired.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use std::{sync::Arc, time::Duration};

use pigeon_core::envelope::Envelope;
use pigeon_core::padding;
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    clock::Clock,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        device_list::VerifiedDeviceList, linking_bundle::temporary::LINKING_NONCE_BYTES,
    },
    local_protection::MonotonicClock,
    mothers,
    secret_payload::SecretPayload,
    session::linking::responder::BoundProvisioning,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_platform::clock::ManualClock;

use super::*;
use crate::linking::{
    PENDING_LINKING_TIMEOUT, ReplyBody, ReplyError,
    test_support::{
        Existing, ManualMonotonic, NewDevice, ScriptedConnector, code_text, manual_clock,
        millis_now, node_address, reply_blob, reply_blob_claiming, seal_payload_bytes, write_grant,
    },
    write_reply,
};
use crate::profile::UserAuthorization;
use crate::test_seed::permanent_key;

const NONCE: [u8; LINKING_NONCE_BYTES] = [8; LINKING_NONCE_BYTES];
const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

struct Scene {
    clock: Arc<ManualClock>,
    monotonic: Arc<ManualMonotonic>,
    existing: Existing,
    new: NewDevice,
    device: ExistingDevice,
    /// The provisioning as the new device opened it: it holds the session the
    /// one reply is sealed on.
    bound: BoundProvisioning,
}

/// A device that sent a provisioning to a new device that opened it.
async fn linking() -> Scene {
    let clock = manual_clock();
    let monotonic = Arc::new(ManualMonotonic::stopped());
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (address, peer) = node_address();
    let code = code_text(&address, &new.bundle, NONCE);
    let connector = ScriptedConnector::serving(&peer, &new.bundle);
    let mut device = ExistingDevice::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
    );
    let offer = device.offer(&connector, &code).await.expect("offer");
    let shown = offer.check_code().to_display_text();
    let confirmed = offer.confirm_typed(&shown).expect("confirmed");
    let (_profile_directory, profile) = existing.profile();
    device
        .send(
            confirmed,
            UserAuthorization::for_test(&existing.account),
            &profile,
            &existing.own(),
            Vec::new(),
        )
        .await
        .expect("sent");
    let blobs = connector.put_blobs();
    let [blob] = blobs.as_slice() else {
        panic!("one provisioning must be put");
    };
    let bound = new.receive(&existing, blob, Arc::clone(&clock) as Arc<dyn Clock>);
    Scene {
        clock,
        monotonic,
        existing,
        new,
        device,
        bound,
    }
}

impl Scene {
    /// The blob of the one reply, sealed on the session of the provisioning.
    fn blob_of(&mut self, body: &ReplyBody<'_>) -> Vec<u8> {
        let payload = write_reply(body).expect("written");
        self.blob_of_payload(&payload)
    }

    fn blob_of_payload(&mut self, payload: &SecretPayload) -> Vec<u8> {
        let ciphertext = self
            .bound
            .seal_reply(&self.existing.verified_list, payload)
            .expect("sealed");
        reply_blob(&self.new, ciphertext)
    }

    fn confirmed_blob(&mut self, key: &DeviceAuthPublicKey, grants: &[WriteGrant]) -> Vec<u8> {
        self.blob_of(&ReplyBody::Confirmed {
            device_key: &SdkDeviceAuthPublicKey::from_crypto(*key),
            grants,
        })
    }

    fn handle(&mut self, blob: &[u8]) -> Result<ReplyEvent, LinkingError> {
        self.device.handle_reply_blob(blob)
    }

    /// Holds a valid reply and confirms the account number.
    fn held_and_confirmed(&mut self, key: &DeviceAuthPublicKey, grants: &[WriteGrant]) {
        let blob = self.confirmed_blob(key, grants);
        assert_eq!(self.handle(&blob), Ok(ReplyEvent::Held));
        self.device
            .pending()
            .expect("pending")
            .confirm_account_number();
    }

    fn accept(&mut self) -> Result<Option<AcceptedReply>, LinkingError> {
        let join = self.existing.verified_list.clone();
        let doc = self.existing.doc.clone();
        self.device.accept_reply(&join, &doc)
    }

    fn accept_against(
        &mut self,
        join: &VerifiedDeviceList,
    ) -> Result<Option<AcceptedReply>, LinkingError> {
        let doc = self.existing.doc.clone();
        self.device.accept_reply(join, &doc)
    }
}

/// `bytes` as the reply of a plain ratchet message: the header that
/// `padding::ratchet_header` writes (padding version 2), never one by hand, so
/// the refusal under test is the reply's and not the padding's.
fn raw_payload(bytes: &[u8]) -> SecretPayload {
    let size = padding::ratchet_padded_size(bytes.len()).expect("size");
    let mut payload = SecretPayload::with_capacity(size).expect("capacity");
    let header = padding::ratchet_header(bytes.len()).expect("header");
    payload.extend_from_slice(&header).expect("header");
    payload.extend_from_slice(bytes).expect("reply");
    payload.pad_with_zeros_to(size).expect("padded");
    payload
}

#[tokio::test]
async fn a_valid_confirmed_reply_is_held_then_accepted_after_the_local_confirmation() {
    let mut scene = linking().await;
    let key = permanent_key();
    let grant = write_grant(b"public");
    scene.held_and_confirmed(&key, std::slice::from_ref(&grant));
    let accepted = scene.accept().expect("accepted").expect("ready");
    assert_eq!(
        accepted.device_key(),
        &SdkDeviceAuthPublicKey::from_crypto(key)
    );
    assert_eq!(accepted.grants().len(), 1);
    assert_eq!(accepted.grants()[0].network_id(), grant.network_id());
}

#[tokio::test]
async fn a_reply_without_a_pending_linking_is_dropped() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut idle = ExistingDevice::new(
        Arc::clone(&scene.clock) as Arc<dyn Clock>,
        Arc::clone(&scene.monotonic) as Arc<dyn MonotonicClock>,
    );
    assert_eq!(idle.handle_reply_blob(&blob), Ok(ReplyEvent::Dropped));
    assert!(idle.pending().is_none());
}

#[tokio::test]
async fn a_blob_whose_header_names_another_identity_or_device_is_not_for_the_linking_handler() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut other_identity = Envelope::decode(&blob).expect("envelope");
    other_identity.sender_identity = scene
        .existing
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    let mut other_device = Envelope::decode(&blob).expect("envelope");
    other_device.sender_device = pigeon_crypto::device::DeviceId::new(2).expect("device 2");
    for forged in [other_identity.encode(), other_device.encode()] {
        assert_eq!(scene.handle(&forged), Ok(ReplyEvent::Dropped));
    }
    assert!(scene.device.pending().is_some());
    assert_eq!(
        scene.handle(&blob),
        Ok(ReplyEvent::Held),
        "the real reply still lands"
    );
}

#[tokio::test]
async fn bytes_that_are_no_envelope_are_dropped_and_the_wait_goes_on() {
    let mut scene = linking().await;
    assert_eq!(scene.handle(&[0; 7]), Ok(ReplyEvent::Dropped));
    assert!(scene.device.pending().is_some());
}

#[tokio::test]
async fn a_reply_from_a_grant_holder_that_does_not_decrypt_on_the_pending_session_is_dropped() {
    let mut scene = linking().await;
    // A real reply, sealed on another real provisioning session, under a
    // header that names the pending temporary identity: what a holder of a
    // write grant to this mailbox could store.
    let other_new = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
    let (_, mut other_bound) = crate::linking::test_support::provision(
        &scene.existing,
        &other_new,
        &NONCE,
        vec![],
        &scene.clock,
    );
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: &SdkDeviceAuthPublicKey::from_crypto(permanent_key()),
        grants: &[],
    })
    .expect("written");
    let foreign = other_bound
        .seal_reply(&scene.existing.verified_list, &payload)
        .expect("sealed");
    let blob = reply_blob(&scene.new, foreign);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Dropped));
    assert!(scene.device.pending().is_some());
    let genuine = scene.confirmed_blob(&permanent_key(), &[]);
    assert_eq!(
        scene.handle(&genuine),
        Ok(ReplyEvent::Held),
        "the wait went on"
    );
}

#[tokio::test]
async fn a_prekey_message_naming_the_temporary_identity_is_refused() {
    let mut scene = linking().await;
    // A session start from another account to the temporary identity: a
    // `PreKeySignalMessage`, with a header that names the pending identity.
    let stranger = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let (start, _) = seal_payload_bytes(&stranger, &scene.new, &[1], &scene.clock);
    let ciphertext = Envelope::decode(&start).expect("envelope").ciphertext;
    let blob = reply_blob(&scene.new, ciphertext);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Dropped));
    assert!(scene.device.pending().is_some());
    let genuine = scene.confirmed_blob(&permanent_key(), &[]);
    assert_eq!(
        scene.handle(&genuine),
        Ok(ReplyEvent::Held),
        "no state was created or spent"
    );
}

#[tokio::test]
async fn a_reply_whose_header_claims_a_pq_key_hash_is_taken_by_the_linking_handler_and_refused() {
    let mut scene = linking().await;
    // A real reply on the pending session, under a header that claims the
    // `pq_key_hash` of a real account instead of the all-zero claim of a
    // temporary identity (ADR 0025 section 2.8.4).
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: &SdkDeviceAuthPublicKey::from_crypto(permanent_key()),
        grants: &[],
    })
    .expect("written");
    let ciphertext = scene
        .bound
        .seal_reply(&scene.existing.verified_list, &payload)
        .expect("sealed");
    let claimed = mothers::account_keys_b().expect("account keys");
    let claim = ClaimedPqKeyHash::from_bytes(*claimed.pq_key_hash().as_bytes());
    let blob = reply_blob_claiming(&scene.new, claim, ciphertext);
    assert!(
        scene.device.names_the_pending_identity(&blob),
        "A1 reads the key and the device only: the blob is the linking handler's"
    );
    assert_eq!(
        scene.handle(&blob),
        Err(LinkingError::ReplyClaimNotTemporary)
    );
    assert!(scene.device.pending().is_none(), "the linking ended");
}

#[tokio::test]
async fn a_blob_naming_the_pending_identity_with_a_pq_claim_that_does_not_decrypt_is_dropped_and_the_wait_goes_on()
 {
    let mut scene = linking().await;
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: &SdkDeviceAuthPublicKey::from_crypto(permanent_key()),
        grants: &[],
    })
    .expect("written");
    let ciphertext = scene
        .bound
        .seal_reply(&scene.existing.verified_list, &payload)
        .expect("sealed");
    // What any writer to this mailbox can put: the temporary identity key of
    // the bundle, device 1, the claim of a real account and a ciphertext that
    // does not open on the pending session (the real one, one byte changed).
    let mut tampered = ciphertext.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let claimed = mothers::account_keys_b().expect("account keys");
    let claim = ClaimedPqKeyHash::from_bytes(*claimed.pq_key_hash().as_bytes());
    let forged = reply_blob_claiming(&scene.new, claim, tampered);
    assert_eq!(
        scene.handle(&forged),
        Ok(ReplyEvent::Dropped),
        "A2 drops it before the claim is read"
    );
    assert!(scene.device.pending().is_some(), "the wait goes on");
    let genuine = reply_blob(&scene.new, ciphertext);
    assert_eq!(scene.handle(&genuine), Ok(ReplyEvent::Held));
}

#[tokio::test]
async fn a_second_or_replayed_reply_is_ignored() {
    let mut scene = linking().await;
    let key = permanent_key();
    let blob = scene.confirmed_blob(&key, &[]);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Held));
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Dropped));
    scene
        .device
        .pending()
        .expect("pending")
        .confirm_account_number();
    let accepted = scene.accept().expect("accepted").expect("ready");
    assert_eq!(
        accepted.device_key(),
        &SdkDeviceAuthPublicKey::from_crypto(key),
        "the first reply is the one kept"
    );
}

#[tokio::test]
async fn a_confirmed_reply_waits_for_the_local_account_number_confirmation() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Held));
    assert!(scene.accept().expect("no error").is_none(), "A6: not yet");
    assert!(scene.device.pending().expect("pending").holds_reply());
    scene
        .device
        .pending()
        .expect("pending")
        .confirm_account_number();
    assert!(scene.accept().expect("accepted").is_some());
}

#[tokio::test]
async fn the_local_confirmation_without_a_reply_accepts_nothing() {
    let mut scene = linking().await;
    scene
        .device
        .pending()
        .expect("pending")
        .confirm_account_number();
    assert!(scene.accept().expect("no error").is_none());
}

#[tokio::test]
async fn a_local_mismatch_wipes_the_pending_linking_and_signs_nothing() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Held));
    scene.device.cancel_pending();
    assert!(scene.device.pending().is_none());
    assert!(scene.accept().expect("no error").is_none());
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Dropped));
}

#[tokio::test]
async fn a_refused_reply_cancels_the_linking() {
    let mut scene = linking().await;
    let blob = scene.blob_of(&ReplyBody::Refused);
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Cancelled));
    assert!(scene.device.pending().is_none());
    assert!(scene.accept().expect("no error").is_none());
}

#[tokio::test]
async fn a_reply_that_decrypts_but_does_not_parse_ends_the_linking() {
    let mut scene = linking().await;
    let blob = scene.blob_of_payload(&raw_payload(&[9, 1]));
    assert_eq!(
        scene.handle(&blob),
        Err(LinkingError::ReplyUnreadable(ReplyError::UnknownVersion))
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_non_canonical_reply_key_is_refused_and_ends_the_linking() {
    let mut scene = linking().await;
    let mut reply = vec![1, 1, 0x04];
    reply.extend_from_slice(&[7; 32]);
    reply.push(0);
    let blob = scene.blob_of_payload(&raw_payload(&reply));
    assert_eq!(
        scene.handle(&blob),
        Err(LinkingError::ReplyUnreadable(ReplyError::KeyNotCanonical))
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_with_the_temporary_device_key_is_refused() {
    let mut scene = linking().await;
    let temporary = *scene.new.identity.device_auth_public_key();
    scene.held_and_confirmed(&temporary, &[]);
    assert_eq!(
        scene.accept().err(),
        Some(LinkingError::ReplyKeyIsTemporary)
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_key_held_in_the_join_is_refused() {
    let mut scene = linking().await;
    let listed = scene.existing.device_key.public_key().expect("public key");
    scene.held_and_confirmed(&listed, &[]);
    assert_eq!(scene.accept().err(), Some(LinkingError::ReplyKeyKnown));
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_key_revoked_in_the_join_is_refused() {
    let mut scene = linking().await;
    let revoked = scene.existing.device_key.public_key().expect("public key");
    let list = scene.existing.device_list_revoking_this_device(2);
    let join = VerifiedDeviceList::verify(&list, scene.existing.doc.keys(), None).expect("list");
    scene.held_and_confirmed(&revoked, &[]);
    assert_eq!(
        scene.accept_against(&join).err(),
        Some(LinkingError::ReplyKeyKnown)
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_grant_for_a_network_outside_the_identity_doc_is_refused() {
    let mut scene = linking().await;
    let outside = write_grant(b"elsewhere");
    scene.held_and_confirmed(&permanent_key(), std::slice::from_ref(&outside));
    assert_eq!(
        scene.accept().err(),
        Some(LinkingError::ReplyGrantForUnknownNetwork)
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn the_new_device_replies_only_after_r3_confirms_the_initiator() {
    let mut scene = linking().await;
    let revoked_list = scene.existing.device_list_revoking_this_device(2);
    let join =
        VerifiedDeviceList::verify(&revoked_list, scene.existing.doc.keys(), None).expect("list");
    let payload = write_reply(&ReplyBody::Confirmed {
        device_key: &SdkDeviceAuthPublicKey::from_crypto(permanent_key()),
        grants: &[],
    })
    .expect("written");
    let refused = scene.bound.seal_reply(&join, &payload);
    assert!(matches!(
        refused,
        Err(pigeon_crypto::session::linking::error::ProvisioningError::InitiatorNotActive)
    ));
}

#[tokio::test]
async fn the_pending_linking_ends_at_the_timeout_and_a_late_reply_is_dropped() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    scene
        .monotonic
        .advance(PENDING_LINKING_TIMEOUT.saturating_sub(Duration::from_secs(1)));
    assert!(scene.device.pending().is_some());
    scene.monotonic.advance(Duration::from_secs(1));
    assert_eq!(scene.handle(&blob), Ok(ReplyEvent::Dropped));
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_held_reply_is_wiped_with_the_timeout() {
    let mut scene = linking().await;
    // Confirmed locally too, so only the timeout can stop the acceptance.
    scene.held_and_confirmed(&permanent_key(), &[]);
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    scene.clock.advance(Duration::from_secs(1));
    assert!(scene.accept().expect("no error").is_none());
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_key_on_standby_in_the_join_is_refused() {
    let mut scene = linking().await;
    let (list, standby) = scene.existing.device_list_with_a_standby_key(2);
    let join = VerifiedDeviceList::verify(&list, scene.existing.doc.keys(), None).expect("list");
    scene.held_and_confirmed(&standby, &[]);
    assert_eq!(
        scene.accept_against(&join).err(),
        Some(LinkingError::ReplyKeyKnown)
    );
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn a_reply_after_a_restart_is_dropped_and_accepts_nothing() {
    let mut scene = linking().await;
    let blob = scene.confirmed_blob(&permanent_key(), &[]);
    let mut restarted = ExistingDevice::new(
        Arc::clone(&scene.clock) as Arc<dyn Clock>,
        Arc::clone(&scene.monotonic) as Arc<dyn MonotonicClock>,
    );
    assert!(restarted.pending().is_none());
    assert_eq!(restarted.handle_reply_blob(&blob), Ok(ReplyEvent::Dropped));
    let accepted = restarted.accept_reply(&scene.existing.verified_list, &scene.existing.doc);
    assert!(matches!(accepted, Ok(None)));
    assert!(
        scene.device.pending().is_some(),
        "the device that sent it is untouched"
    );
}

/// The marker on `AcceptedReply` is its grants' wipe (a `WriteGrant`); the
/// destructuring names every field.
#[test]
fn the_secret_fields_of_an_accepted_reply_are_wiped_holders() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    const _: fn(AcceptedReply) -> Vec<ReceivedWriteGrant> =
        |AcceptedReply {
             device_key: _,
             grants,
         }| grants;
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}
