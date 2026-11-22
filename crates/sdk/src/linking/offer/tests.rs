// SPDX-License-Identifier: AGPL-3.0-only
//! The checks E1 to E7 of the existing device, each with a refusing test (ADR
//! 0025 section 2.7). The bundles are real and really signed; the node is
//! scripted to be the wrong or hostile node that the check is for.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    clock::Clock,
    identity_records::linking_bundle::{bundle::LinkingBundle, error::LinkingBundleError},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{ErrorCode, LinkingBundleBytes};
use zeroize::Zeroizing;

use super::*;
use crate::linking::test_support::{
    NewDevice, ScriptedConnector, code_text, manual_clock, millis_now, node_address,
};

const NONCE: [u8; LINKING_NONCE_BYTES] = [3; LINKING_NONCE_BYTES];

/// A fresh invitation on a scripted node: the new device, its code text and the
/// connector that serves its bundle.
struct Scene {
    clock: Arc<ManualClock>,
    new: NewDevice,
    peer: PeerId,
    code: Zeroizing<String>,
    connector: ScriptedConnector,
}

fn scene() -> Scene {
    scene_created_at(0)
}

/// Like [`scene`], with the bundle dated `offset_ms` after the clock's now.
fn scene_created_at(offset_ms: i64) -> Scene {
    let clock = manual_clock();
    let created = millis_now(clock.as_ref()).saturating_add_signed(offset_ms);
    let new = NewDevice::new(clock.as_ref(), created);
    let (address, peer) = node_address();
    let code = code_text(&address, &new.bundle, NONCE);
    let connector = ScriptedConnector::serving(&peer, &new.bundle);
    Scene {
        clock,
        new,
        peer,
        code,
        connector,
    }
}

async fn offer_of(
    scene: &Scene,
    code: &str,
    sent: &mut SentAccounts,
) -> Result<LinkingOffer<crate::linking::test_support::ScriptedNode>, LinkingError> {
    fetch_offer(
        &scene.connector,
        code,
        CodeOrigin::Pasted,
        scene.clock.as_ref(),
        sent,
    )
    .await
}

fn error_of<N>(result: Result<LinkingOffer<N>, LinkingError>) -> LinkingError {
    match result {
        Ok(_) => panic!("the offer was made"),
        Err(error) => error,
    }
}

#[tokio::test]
async fn a_good_code_gives_an_offer_with_the_check_code_of_the_derived_temporary_id() {
    let scene = scene();
    let offer = offer_of(&scene, &scene.code, &mut SentAccounts::default())
        .await
        .expect("offer");
    assert_eq!(offer.temporary_id(), scene.new.bundle.temporary_id());
    assert_eq!(
        offer.check_code(),
        &CheckCode::of_temporary_id(scene.new.bundle.temporary_id())
    );
}

#[tokio::test]
async fn e1_text_that_is_not_a_code_is_refused_before_the_node_is_dialled() {
    let scene = scene();
    let refused = error_of(offer_of(&scene, "hello", &mut SentAccounts::default()).await);
    assert!(matches!(refused, LinkingError::Code(_)));
}

#[tokio::test]
async fn e2_a_node_that_proves_another_peer_id_is_refused() {
    let mut scene = scene();
    scene.connector.proven_peer = PeerId::random().to_bytes();
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert_eq!(refused, LinkingError::PeerIdMismatch);
    assert_ne!(scene.connector.proven_peer, scene.peer.to_bytes());
}

#[tokio::test]
async fn e3_a_denied_fetch_means_the_code_expired_or_is_unknown() {
    let mut scene = scene();
    scene.connector.served = Err(TransportError::Rejected(ErrorCode::Denied));
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert_eq!(refused, LinkingError::CodeUnknownOrExpired);
}

#[tokio::test]
async fn e4_a_node_that_serves_other_bytes_than_the_fingerprint_names_is_refused() {
    let mut scene = scene();
    // A genuine, correctly signed bundle of another temporary identity.
    let other = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
    scene.connector.served = Ok(other.bundle.to_wire());
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert_eq!(
        refused,
        LinkingError::Bundle(LinkingBundleError::FingerprintMismatch)
    );
}

#[tokio::test]
async fn e4_a_response_that_is_not_a_bundle_is_refused_before_any_key_work() {
    let mut scene = scene();
    let mut bytes = *scene.new.bundle.as_bytes();
    bytes[0] = 9;
    scene.connector.served = Ok(LinkingBundleBytes::new(bytes));
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert!(matches!(refused, LinkingError::Bundle(_)));
}

#[tokio::test]
async fn e5_a_code_whose_temporary_id_is_not_the_hash_of_the_bundle_key_is_refused() {
    let scene = scene();
    // The fingerprint names the genuine bundle, but the code names the
    // temporary id of another identity: the derived id differs from the code's.
    let other = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
    let (address, peer) = node_address();
    let forged = crate::linking_code::LinkingCode::new(
        &address,
        other.bundle.temporary_id(),
        scene.new.bundle.fingerprint(),
        NONCE,
    )
    .expect("code")
    .to_text();
    let connector = ScriptedConnector::serving(&peer, &scene.new.bundle);
    let refused = error_of(
        fetch_offer(
            &connector,
            &forged,
            CodeOrigin::Pasted,
            scene.clock.as_ref(),
            &mut SentAccounts::default(),
        )
        .await,
    );
    assert_eq!(
        refused,
        LinkingError::Bundle(LinkingBundleError::AccountMismatch)
    );
}

#[tokio::test]
async fn e5_a_bundle_with_a_broken_signature_is_refused_even_when_the_fingerprint_matches() {
    let scene = scene();
    // The attacker signs nothing valid, then writes the fingerprint of its own
    // bytes in the code: E4 passes, the three signatures (E5) do not.
    let mut bytes = *scene.new.bundle.as_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = LinkingBundle::parse(&bytes).expect("structure is intact");
    let (address, peer) = node_address();
    let code = crate::linking_code::LinkingCode::new(
        &address,
        scene.new.bundle.temporary_id(),
        tampered.fingerprint(),
        NONCE,
    )
    .expect("code")
    .to_text();
    let mut connector = ScriptedConnector::serving(&peer, &scene.new.bundle);
    connector.served = Ok(LinkingBundleBytes::new(bytes));
    let refused = error_of(
        fetch_offer(
            &connector,
            &code,
            CodeOrigin::Pasted,
            scene.clock.as_ref(),
            &mut SentAccounts::default(),
        )
        .await,
    );
    assert_eq!(
        refused,
        LinkingError::Bundle(LinkingBundleError::InvalidSignature)
    );
}

#[test]
fn e6_the_age_window_has_its_edges_exactly_at_w_and_at_the_invitation_grace_and_w() {
    let now = 10_000_000_u64;
    let window = 300_000;
    let oldest = 120_000 + 60_000 + window;
    assert_eq!(check_bundle_age(now + window, now), Ok(()));
    assert_eq!(
        check_bundle_age(now + window + 1, now),
        Err(LinkingError::BundleFromTheFuture)
    );
    assert_eq!(check_bundle_age(now - oldest, now), Ok(()));
    assert_eq!(
        check_bundle_age(now - oldest - 1, now),
        Err(LinkingError::BundleTooOld)
    );
}

#[tokio::test]
async fn e6_a_bundle_dated_beyond_w_in_the_future_is_refused() {
    let scene = scene_created_at(301_000);
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert_eq!(refused, LinkingError::BundleFromTheFuture);
}

#[tokio::test]
async fn e6_a_stale_bundle_served_by_a_node_is_refused() {
    let scene = scene_created_at(-481_000);
    let refused = error_of(offer_of(&scene, &scene.code, &mut SentAccounts::default()).await);
    assert_eq!(refused, LinkingError::BundleTooOld);
}

#[tokio::test]
async fn e6_the_bundle_of_a_minute_ago_is_accepted() {
    let scene = scene_created_at(-60_000);
    assert!(
        offer_of(&scene, &scene.code, &mut SentAccounts::default())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn e7_a_temporary_id_already_provisioned_is_refused() {
    let scene = scene();
    let mut sent = SentAccounts::default();
    sent.record(scene.new.bundle.temporary_id(), scene.clock.now());
    let refused = error_of(offer_of(&scene, &scene.code, &mut sent).await);
    assert_eq!(refused, LinkingError::AlreadyProvisioned);
}

#[tokio::test]
async fn e8_the_typed_check_code_must_be_the_one_of_the_fetched_bundle() {
    let scene = scene();
    let offer = offer_of(&scene, &scene.code, &mut SentAccounts::default())
        .await
        .expect("offer");
    let shown = offer.check_code().to_display_text();
    assert!(offer.confirm_typed(&shown.to_lowercase()).is_ok());

    let offer = offer_of(&scene, &scene.code, &mut SentAccounts::default())
        .await
        .expect("offer");
    let other = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
    let another = CheckCode::of_temporary_id(other.bundle.temporary_id()).to_display_text();
    assert!(matches!(
        offer.confirm_typed(&another),
        Err(LinkingError::CheckCodeMismatch)
    ));
}

async fn offer_from(
    scene: &Scene,
    origin: CodeOrigin,
) -> LinkingOffer<crate::linking::test_support::ScriptedNode> {
    fetch_offer(
        &scene.connector,
        &scene.code,
        origin,
        scene.clock.as_ref(),
        &mut SentAccounts::default(),
    )
    .await
    .expect("offer")
}

/// Spec section 3.2, step 2: on the paste path the user answers yes to the
/// check code shown beside the new device's; the user is not made to type it.
/// The yes confirms the very offer whose bundle the code named, and the shown
/// code is the one of that fetched bundle, never one read from the pasted text.
#[tokio::test]
async fn e8_a_pasted_code_is_confirmed_by_the_users_yes_to_the_shown_check_code() {
    let scene = scene();
    let offer = offer_from(&scene, CodeOrigin::Pasted).await;
    assert_eq!(offer.origin(), CodeOrigin::Pasted);
    assert_eq!(
        offer.check_code(),
        &CheckCode::of_temporary_id(scene.new.bundle.temporary_id()),
        "the code the question shows is the fetched bundle's"
    );

    let confirmed = offer.confirm_displayed_match();

    assert_eq!(
        confirmed.bundle.temporary_id(),
        scene.new.bundle.temporary_id(),
        "the yes confirms the offer of the pasted code"
    );
}

#[tokio::test]
async fn e8_a_pasted_code_is_confirmed_by_typing_the_check_code() {
    let scene = scene();
    let offer = offer_from(&scene, CodeOrigin::Pasted).await;
    let shown = offer.check_code().to_display_text();
    assert!(offer.confirm_typed(&shown).is_ok());
}

#[tokio::test]
async fn e8_a_scanned_code_is_confirmed_by_the_users_yes_too() {
    let scene = scene();
    let offer = offer_from(&scene, CodeOrigin::Scanned).await;
    assert_eq!(offer.origin(), CodeOrigin::Scanned);

    let confirmed = offer.confirm_displayed_match();

    assert_eq!(
        confirmed.bundle.temporary_id(),
        scene.new.bundle.temporary_id()
    );
}
