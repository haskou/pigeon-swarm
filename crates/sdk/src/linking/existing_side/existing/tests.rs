// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device end to end up to the wire: E1 to E9, the pending
//! linking and its timeout (ADR 0025 sections 2.7 and 2.8.4), with real
//! signed bundles and real libsignal sessions. The node is scripted so the
//! tests can read what was put; the wire against a real node is in
//! `tests/it/linking_provisioning.rs` of `pigeon-libp2p-client`.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use std::{sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    local_protection::MonotonicClock,
};
use pigeon_platform::clock::ManualClock;
use zeroize::Zeroizing;

use super::*;
use crate::error::TransportError;
use crate::linking::{
    CarriedGrant, ConfirmedOffer, GrantError, PENDING_LINKING_TIMEOUT, SendError,
    test_support::{
        Existing, ManualMonotonic, NewDevice, SEED, ScriptedConnector, code_text, early_grants,
        full_account_networks, grant, manual_clock, millis_now, node_address, parse_bound,
    },
};
use crate::profile::{Profile, UserAuthorization};

mod account_number;
mod authorization;
mod clock;
mod correspondents;
mod put_retry;
mod removed;
pub(in crate::linking) mod scene;
mod standby;

const NONCE: [u8; LINKING_NONCE_BYTES] = [8; LINKING_NONCE_BYTES];

struct Scene {
    clock: Arc<ManualClock>,
    monotonic: Arc<ManualMonotonic>,
    existing: Existing,
    new: NewDevice,
    code: Zeroizing<String>,
    connector: ScriptedConnector,
    device: ExistingDevice,
    /// The profile of the existing device (the account of `SEED`, device 1):
    /// `send` runs its removed-state refusal (ADR 0027 section 2.4).
    profile: Profile,
    _profile_dir: tempfile::TempDir,
}

fn scene() -> Scene {
    scene_listing(&[b"public".to_vec()])
}

/// A scene whose existing device lists exactly `listed` in its `IdentityDoc`.
fn scene_listing(listed: &[Vec<u8>]) -> Scene {
    scene_with_bundle_at(listed, 0)
}

/// A scene whose new device signed its bundle `offset_secs` after the clock of
/// the existing device (negative: before it). E6 takes a bundle up to
/// `BUNDLE_CLOCK_WINDOW` ahead and up to the invitation, the grace and that
/// window behind.
fn scene_with_bundle_at(listed: &[Vec<u8>], offset_secs: i64) -> Scene {
    let clock = manual_clock();
    let mut existing = Existing::listing_networks(SEED, listed, clock.as_ref());
    let created_ms = millis_now(clock.as_ref())
        .checked_add_signed(offset_secs * 1_000)
        .expect("a time after the epoch");
    let new = NewDevice::new(clock.as_ref(), created_ms);
    let (address, peer) = node_address();
    let code = code_text(&address, &new.bundle, NONCE);
    let connector = ScriptedConnector::serving(&peer, &new.bundle);
    let monotonic = Arc::new(ManualMonotonic::stopped());
    let device = ExistingDevice::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&monotonic) as Arc<dyn MonotonicClock>,
    );
    let (profile_dir, profile) = existing.take_profile();
    Scene {
        clock,
        monotonic,
        existing,
        new,
        code,
        connector,
        device,
        profile,
        _profile_dir: profile_dir,
    }
}

impl Scene {
    async fn confirmed(&mut self) -> ConfirmedOffer<crate::linking::test_support::ScriptedNode> {
        let offer = self
            .device
            .offer(&self.connector, &self.code)
            .await
            .expect("offer");
        let shown = offer.check_code().to_display_text();
        offer.confirm_typed(&shown).expect("confirmed")
    }

    async fn send(&mut self, grants: Vec<CarriedGrant>) -> Result<ProvisioningReceipt, SendError> {
        let offer = self.confirmed().await;
        self.device
            .send(
                offer,
                UserAuthorization::for_test(&self.existing.account),
                &self.profile,
                &self.existing.own(),
                grants,
            )
            .await
    }
}

#[tokio::test]
async fn a_confirmed_offer_puts_one_provisioning_the_new_device_opens() {
    let mut scene = scene();
    let grants = vec![grant(1, b"public"), grant(2, b"public")];
    let receipt = scene.send(grants).await.expect("sent");
    assert_eq!(
        receipt,
        ProvisioningReceipt {
            grants_sent: 2,
            grants_pending: 0,
            grants_total: 2,
            correspondents_sent: 0,
            correspondents_not_carried: 0
        }
    );
    assert_eq!(scene.connector.reserved(), 1);
    let blobs = scene.connector.put_blobs();
    let [blob] = blobs.as_slice() else {
        panic!("exactly one blob must be put");
    };
    let bound = scene.new.receive(
        &scene.existing,
        blob,
        Arc::clone(&scene.clock) as Arc<dyn Clock>,
    );
    let parsed = parse_bound(&bound).expect("strict reader");
    // N4: the nonce is the one of the code the user scanned.
    assert_eq!(parsed.nonce(), &NONCE);
    assert_eq!(parsed.grants().len(), 2);
}

#[tokio::test]
async fn sending_starts_the_pending_linking_with_the_temporary_id() {
    let mut scene = scene();
    assert!(scene.device.pending().is_none());
    scene.send(Vec::new()).await.expect("sent");
    let pending = scene.device.pending().expect("pending");
    assert_eq!(
        pending.temporary_id().as_crypto(),
        scene.new.bundle.temporary_id()
    );
    assert_eq!(
        pending.temporary_identity_key(),
        scene.new.bundle.identity_public_key()
    );
    assert_eq!(
        pending.temporary_device_key(),
        &SdkDeviceAuthPublicKey::from_crypto(*scene.new.bundle.device_auth_public_key())
    );
    assert!(!pending.account_number_confirmed());
    pending.confirm_account_number();
    assert!(pending.account_number_confirmed());
}

#[tokio::test]
async fn a_second_linking_is_refused_while_one_is_pending() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    let refused = scene.device.offer(&scene.connector, &scene.code).await;
    assert!(matches!(refused, Err(LinkingError::LinkingInProgress)));
}

#[tokio::test]
async fn an_offer_made_before_another_linking_began_cannot_send_after_it() {
    let mut scene = scene();
    let first = scene.confirmed().await;
    let second_code = {
        let other = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
        let (address, peer) = node_address();
        let text = code_text(&address, &other.bundle, NONCE);
        (other, peer, text)
    };
    let other_connector = ScriptedConnector::serving(&second_code.1, &second_code.0.bundle);
    let second = {
        let offer = scene
            .device
            .offer(&other_connector, &second_code.2)
            .await
            .expect("offer");
        let shown = offer.check_code().to_display_text();
        offer.confirm_typed(&shown).expect("confirmed")
    };
    scene
        .device
        .send(
            first,
            UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await
        .expect("first send");
    let refused = scene
        .device
        .send(
            second,
            UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await;
    assert!(matches!(
        refused,
        Err(SendError::Linking(LinkingError::LinkingInProgress))
    ));
    assert_eq!(other_connector.put_blobs(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_pending_linking_ends_at_the_timeout() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene
        .monotonic
        .advance(PENDING_LINKING_TIMEOUT.saturating_sub(Duration::from_secs(1)));
    assert!(scene.device.pending().is_some(), "still waiting at 9m59s");
    scene.monotonic.advance(Duration::from_secs(1));
    assert!(scene.device.pending().is_none(), "over at 10 minutes");
}

#[tokio::test]
async fn a_wall_clock_set_forward_does_not_end_the_pending_linking() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene.clock.advance(PENDING_LINKING_TIMEOUT * 3);
    assert!(scene.device.pending().is_some());
}

#[tokio::test]
async fn a_wall_clock_set_back_does_not_extend_the_pending_linking() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene.clock.set_back(Duration::from_hours(1));
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn after_the_timeout_the_old_code_is_refused_for_its_age() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene.clock.advance(PENDING_LINKING_TIMEOUT);
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    // The pending state is gone, so a new linking may begin; the old code is
    // refused on its own: the bundle is 10 minutes old, past the 8 of E6 and E7.
    let refused = scene.device.offer(&scene.connector, &scene.code).await;
    assert!(matches!(refused, Err(LinkingError::BundleTooOld)));
}

#[tokio::test]
async fn a_restart_ends_the_pending_linking() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    assert!(scene.device.pending().is_some());
    let mut restarted = ExistingDevice::new(
        Arc::clone(&scene.clock) as Arc<dyn Clock>,
        Arc::clone(&scene.monotonic) as Arc<dyn MonotonicClock>,
    );
    assert!(restarted.pending().is_none());
}

#[tokio::test]
async fn cancelling_wipes_the_pending_linking_and_lets_a_new_one_begin() {
    let mut scene = scene();
    scene.send(Vec::new()).await.expect("sent");
    scene.device.cancel_pending();
    assert!(scene.device.pending().is_none());
    // The same code is still refused: it was provisioned (E7).
    let refused = scene.device.offer(&scene.connector, &scene.code).await;
    assert!(matches!(refused, Err(LinkingError::AlreadyProvisioned)));
}

#[tokio::test]
async fn a_code_confirmed_twice_before_sending_is_provisioned_once() {
    let mut scene = scene();
    let first = scene.confirmed().await;
    let second = scene.confirmed().await;
    scene
        .device
        .send(
            first,
            UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await
        .expect("first send");
    scene.device.cancel_pending();
    let refused = scene
        .device
        .send(
            second,
            UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await;
    assert!(matches!(
        refused,
        Err(SendError::Linking(LinkingError::AlreadyProvisioned))
    ));
    assert_eq!(scene.connector.put_blobs().len(), 1);
}

#[tokio::test]
async fn a_confirmed_offer_that_waited_past_the_bundle_age_is_refused_at_the_send() {
    let mut scene = scene();
    let offer = scene.confirmed().await;
    scene.clock.advance(Duration::from_secs(481));
    let refused = scene
        .device
        .send(
            offer,
            UserAuthorization::for_test(&scene.existing.account),
            &scene.profile,
            &scene.existing.own(),
            Vec::new(),
        )
        .await;
    assert!(matches!(
        refused,
        Err(SendError::Linking(LinkingError::BundleTooOld))
    ));
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_grants_that_do_not_fit_wait_in_the_pending_state_in_order() {
    let listed = full_account_networks();
    let mut scene = scene_listing(&listed);
    let grants = early_grants(700, &listed);
    let receipt = scene.send(grants).await.expect("sent");
    assert_eq!(receipt.grants_total, 700);
    assert_eq!(receipt.grants_sent + receipt.grants_pending, 700);
    assert!(receipt.grants_pending > 0);
    let pending = scene.device.pending().expect("pending");
    assert_eq!(pending.total_grants(), 700);
    assert_eq!(pending.overflow_grants().len(), receipt.grants_pending);
    let taken = pending.take_overflow_grants();
    assert_eq!(taken.len(), receipt.grants_pending);
    assert!(pending.overflow_grants().is_empty());
}

#[tokio::test]
async fn a_put_that_fails_after_the_ticket_leaves_no_pending_and_the_code_stays_spent() {
    let mut scene = scene();
    scene.connector.put_error = Some(TransportError::UnexpectedResponse);
    let refused = scene.send(Vec::new()).await;
    assert!(matches!(
        refused,
        Err(SendError::Linking(LinkingError::Transport(
            TransportError::UnexpectedResponse
        )))
    ));
    assert_eq!(scene.connector.reserved(), 1);
    assert!(scene.device.pending().is_none());
    // The node may have taken the blob before the answer was lost: E7 keeps the
    // code spent, so the same code is never provisioned twice.
    let again = scene.device.offer(&scene.connector, &scene.code).await;
    assert!(matches!(again, Err(LinkingError::AlreadyProvisioned)));
}

#[tokio::test]
async fn a_payload_that_cannot_be_sealed_reserves_no_ticket_and_spends_no_code() {
    let mut scene = scene();
    let duplicated = vec![grant(1, b"public"), grant(1, b"public")];
    let refused = scene.send(duplicated).await;
    assert!(matches!(
        refused,
        Err(SendError::Grants(GrantError::Duplicate))
    ));
    assert_eq!(scene.connector.reserved(), 0);
    assert!(scene.device.pending().is_none());
    let again = scene.device.offer(&scene.connector, &scene.code).await;
    assert!(again.is_ok());
}
