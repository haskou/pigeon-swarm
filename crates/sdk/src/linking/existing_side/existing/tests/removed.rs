// SPDX-License-Identifier: AGPL-3.0-only
//! A device that its account removed sends no provisioning (ADR 0027 section
//! 2.4): `send` runs the profile's one removed-state
//! refusal right after the authorization, before a ticket is reserved or a
//! blob put. A profile that is not the one of the sending device is refused
//! too, so a fresh profile cannot stand in for a removed one. The retry of a put
//! refused as full asks the profile again after every wait.

use pigeon_crypto::clock::timeout;
use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{
        device_list::DeviceSet,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes};

use super::*;
use crate::linking::existing_side::existing::put_retry::put_until_stored;

/// How long the test waits for the first refused put: it comes at once, so the
/// wait is long only when the put never happens.
const FIRST_REFUSAL_WAIT: Duration = Duration::from_secs(10);

const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

/// Makes the scene's device a removed one: its profile keeps the first
/// records of the account with its own key listed, then observes a received
/// list, signed by the account, that revokes that key and lists a second
/// device.
fn remove_the_existing_device(scene: &Scene) {
    let account_id = scene.existing.account.account_id().expect("account id");
    let own_key = scene
        .profile
        .device()
        .auth_key()
        .public_key()
        .expect("own key");
    let mut devices = DeviceSet::new();
    devices
        .add(scene.profile.device_id().to_crypto(), own_key)
        .expect("own key listed");
    let first = scene.existing.signed_list(1, &devices);
    scene
        .profile
        .keep_created_records(
            &account_id,
            &scene.existing.identity_doc,
            &first,
            &crate::identity::AccountCreation::for_tests(),
        )
        .expect("first records kept");
    let sibling = DeviceAuthKey::generate_for_tests()
        .expect("sibling key")
        .public_key()
        .expect("sibling public key");
    devices
        .add(DeviceId::new(2).expect("device id"), sibling)
        .expect("sibling listed");
    devices.revoke(&own_key).expect("own key revoked");
    let removing = scene.existing.signed_list(2, &devices);
    scene
        .profile
        .observe_received_own_list(&account_id, scene.existing.doc.keys(), &removing)
        .expect("removing list observed");
}

#[tokio::test]
async fn a_removed_existing_device_puts_no_provisioning_and_reserves_no_ticket() {
    let mut scene = scene();
    remove_the_existing_device(&scene);

    let refused = scene.send(Vec::new()).await;

    assert_eq!(refused.err(), Some(SendError::OwnDeviceRemoved));
    assert_eq!(scene.connector.reserved(), 0);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
    assert!(scene.device.pending().is_none());
}

#[tokio::test]
async fn the_retry_asks_the_profile_before_it_puts_or_reserves_anything() {
    // A device removed while the retry waits sends no more: the profile is asked
    // before every attempt, the first one included.
    let scene = scene();
    remove_the_existing_device(&scene);
    let mut node = crate::port::LinkingConnector::connect_linking(&scene.connector, "unused")
        .await
        .expect("node");

    let outcome = put_until_stored(
        &mut node,
        &scene.new.bundle,
        pigeon_proto::mailbox_v1::IntroTicket::new([7; 32]),
        b"blob",
        &scene.profile,
        scene.clock.as_ref(),
        Duration::from_millis(1),
    )
    .await;

    assert_eq!(outcome.err(), Some(SendError::OwnDeviceRemoved));
    assert_eq!(scene.connector.put_attempts(), Vec::<Vec<u8>>::new());
    assert_eq!(scene.connector.reserved(), 0);
}

/// A node that tells the test when the put it forwards is refused, so the test
/// can remove this device while the retry waits (the profile is not `Sync`, so
/// the removal cannot run inside the node).
struct SignalsRefusal {
    inner: crate::linking::test_support::ScriptedNode,
    refused: tokio::sync::mpsc::UnboundedSender<()>,
}

impl crate::port::LinkingNode for SignalsRefusal {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        self.inner.publish_linking_bundle(bundle).await
    }

    async fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        self.inner.fetch_linking_bundle(account_id).await
    }

    async fn close_linking(&mut self, identity: &TemporaryIdentity) -> Result<(), TransportError> {
        self.inner.close_linking(identity).await
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: crate::port::SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        self.inner.reserve_linking_intro(bundle, permit).await
    }

    async fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: crate::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        let outcome = self
            .inner
            .put_linking_intro(bundle, ticket, blob, permit)
            .await;
        if outcome.is_err() {
            // The receiver outlives the retry in the test; a closed channel is
            // not an error of the node.
            let _ = self.refused.send(());
        }
        outcome
    }

    async fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.inner.read_linking_intro(identity).await
    }

    async fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        self.inner.confirm_linking_intro(identity, names).await
    }
}

#[tokio::test]
async fn a_device_removed_while_the_retry_waits_reserves_no_new_ticket() {
    let scene = scene();
    scene.connector.refuse_puts(1_000);
    let (refused, mut refusals) = tokio::sync::mpsc::unbounded_channel();
    let inner = crate::port::LinkingConnector::connect_linking(&scene.connector, "unused")
        .await
        .expect("node");
    let mut node = SignalsRefusal { inner, refused };
    let permit = scene
        .profile
        .refuse_sending_when_removed()
        .expect("an active device");
    let first =
        crate::port::LinkingNode::reserve_linking_intro(&mut node, &scene.new.bundle, permit)
            .await
            .expect("first ticket");

    // The wait is long enough that the removal below always lands inside it.
    let retry = put_until_stored(
        &mut node,
        &scene.new.bundle,
        first,
        b"blob",
        &scene.profile,
        scene.clock.as_ref(),
        Duration::from_millis(200),
    );
    let removal = async {
        // Bounded, so that a retry that never puts ends this test in a failure
        // and not in a hang: the sender of the signal lives in `node`.
        timeout(&TokioTimer, FIRST_REFUSAL_WAIT, refusals.recv())
            .await
            .expect("the first put is refused in time")
            .expect("the first put is refused");
        remove_the_existing_device(&scene);
    };
    let (outcome, ()) = tokio::join!(retry, removal);

    assert_eq!(outcome.err(), Some(SendError::OwnDeviceRemoved));
    assert_eq!(scene.connector.put_attempts().len(), 1, "no second put");
    assert_eq!(scene.connector.reserved(), 1, "and no second ticket");
}

#[tokio::test]
async fn a_device_that_was_not_removed_sends_through_the_refusal() {
    let mut scene = scene();

    scene.send(Vec::new()).await.expect("sent");

    assert_eq!(scene.connector.put_blobs().len(), 1);
}

#[tokio::test]
async fn a_profile_of_another_account_is_refused_and_nothing_is_put() {
    let mut scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let offer = scene.confirmed().await;

    let refused = scene
        .device
        .send(
            offer,
            UserAuthorization::for_test(&other.account),
            &scene.profile,
            &other.own(),
            Vec::new(),
        )
        .await;

    assert_eq!(refused.err(), Some(SendError::ProfileOfAnotherDevice));
    assert_eq!(scene.connector.reserved(), 0);
    assert_eq!(scene.connector.put_blobs(), Vec::<Vec<u8>>::new());
}
