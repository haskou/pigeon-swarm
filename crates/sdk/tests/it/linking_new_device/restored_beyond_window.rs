// SPDX-License-Identifier: AGPL-3.0-only
//! The exit of a linked new device whose bundle is stuck beyond the re-sign
//! window (card PS-1098; ADR 0025 2.8.4, "Recovery from the seed"): the `sdk`
//! against a real `pigeon-node`. The linking, the listing, the profile, the
//! signatures and the node's checks are the real ones, and so is the floor: the
//! first publication reaches the node (its batch answer is lost, so the profile
//! keeps it), the key of the profile then signs the same bundle at version 2 001
//! and the real node takes it, as a copy of the key that went on after a backup
//! would, so the real node answers the kept bundle `STALE` with that floor. A
//! linked device keeps no list of its own, yet its key is listed and its bundle
//! left the device, so the exit revokes it through the served list and never
//! removes the profile as one that sent nothing.

use pigeon_net::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::directory::DeviceBundle;
use pigeon_sdk::{
    ProfileError,
    directory::FetchKind,
    new_device_draft::{publish_new_device_keys, resume_new_device_keys},
    port::{DirectoryNode, ViaClient},
    profile::NodeFaultCause,
    recovery::{GateResult, Removal, StuckExit, begin_recovery_in},
};

use super::{memory_draft::Capturing, *};

/// The floor a node reports for the bundle: beyond `1 + 1 024`.
const BEYOND_THE_WINDOW: u64 = 2_001;

/// A connection to the real node that remembers the bundles that went through
/// it and loses the answer to the first batch, so the publication stays kept.
struct CapturingNode<N> {
    inner: N,
    bundles: Arc<Mutex<Vec<DeviceBundle>>>,
}

impl<N: pigeon_sdk::port::DirectoryNode> DirectoryNode for CapturingNode<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        if let DirectoryRequest::PublishBundle(bundle) = &request {
            self.bundles.lock().unwrap().push((**bundle).clone());
        }
        let lose_the_answer = matches!(request, DirectoryRequest::PublishPrekeys(_));
        let response = self.inner.request(request, via).await?;
        if lose_the_answer {
            return Err(TransportError::TimedOut);
        }
        Ok(response)
    }
}

#[derive(Clone, Default)]
struct CapturingBundles {
    bundles: Arc<Mutex<Vec<DeviceBundle>>>,
}

impl DirectoryConnector for CapturingBundles {
    type Node = CapturingNode<<Libp2pConnector as DirectoryConnector>::Node>;

    async fn connect_directory(&self, address: &str) -> Result<Self::Node, TransportError> {
        Ok(CapturingNode {
            inner: Libp2pConnector.connect_directory(address).await?,
            bundles: Arc::clone(&self.bundles),
        })
    }
}

/// The `DeviceList` the node serves for the account, verified.
async fn served_list(address: &str, account: &Account) -> VerifiedDeviceList {
    let account_id = account.account_id().unwrap();
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
    let doc = directory
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
        .unwrap();
    let doc = VerifiedIdentityDoc::verify(&doc, &account_id, None, None).unwrap();
    let list = directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .for_recovery(&crate::support::test_seed::from_provisioning(SEED_TEXT).unwrap())
        .unwrap();
    VerifiedDeviceList::verify(&list, doc.keys(), None).unwrap()
}

/// The key published after the backup: the bundle the profile sent, signed again
/// at a floor beyond the window by the key of the profile, and taken by the real
/// node.
async fn the_key_goes_on_beyond_the_window(
    profile: &Profile,
    capturing: &CapturingBundles,
    address: &str,
) {
    let kept = capturing.bundles.lock().unwrap().remove(0);
    let mut beyond = kept;
    beyond.version = BEYOND_THE_WINDOW;
    beyond.signature = *profile
        .device_for_test()
        .auth_key()
        .sign(&beyond.signed_message())
        .unwrap()
        .as_bytes();
    let sender = support::TestSender::new();
    let version = DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
        .publish_bundle(beyond, sender.permit())
        .await
        .unwrap();
    assert_eq!(version, BEYOND_THE_WINDOW);
}

/// The candidate of the account of the seed, found at `address`.
async fn found_candidate(address: &str) -> pigeon_sdk::recovery::RecoveryCandidate {
    begin_recovery_in(
        &Libp2pConnector,
        address,
        std::str::from_utf8(SEED_TEXT).unwrap(),
        support::test_cost_environment(),
    )
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn linked_new_device_restored_beyond_the_window_exits_and_recovers() {
    let drafter = Capturing::new();
    let mut scene =
        super::memory_draft::replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let linked_key = drafter.device_key();
    super::memory_draft::the_existing_device_lists_the_new_key(&mut scene, &linked_key).await;
    let WaitEnd::Linked(linked) = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap())
    else {
        panic!("the verified listing lists the device");
    };
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("new-device.db");
    let profile = tokio::task::block_in_place(|| drafter.inner.activate(&linked, &database))
        .expect("activation");
    let address = scene.world.addresses[0].clone();
    let account = &scene.world.existing.account;
    let capturing = CapturingBundles::default();

    // The publication reaches the node and its batch answer is lost: the
    // profile keeps it.
    let published =
        publish_new_device_keys(&linked, &profile, &capturing, &address, 2, &SystemClock).await;
    assert!(published.is_err());
    the_key_goes_on_beyond_the_window(&profile, &capturing, &address).await;
    // The resend now meets the real floor and refuses with the cause.
    let resumed = resume_new_device_keys(
        &crate::support::test_seed::from_provisioning(SEED_TEXT).unwrap(),
        &profile,
        &Libp2pConnector,
        &address,
        2,
        &SystemClock,
    )
    .await;
    assert!(
        matches!(
            resumed,
            Err(pigeon_sdk::new_device_draft::PublishKeysError::Profile(
                ProfileError::PublicationNodeFault {
                    cause: NodeFaultCause::BeyondWindow,
                    ..
                }
            ))
        ),
        "a floor beyond the window is a node fault"
    );
    drop(linked);
    drop(profile);

    let candidate = found_candidate(&address).await;
    let preview = candidate
        .preview_stuck_publication(&database, super::memory_draft::PASSWORD.as_bytes())
        .unwrap();
    assert_eq!(preview.device_id(), id(2));

    let exit = candidate
        .give_up_stuck_publication(
            &Libp2pConnector,
            &database,
            super::memory_draft::PASSWORD.as_bytes(),
            GateResult::PasswordVerified,
            preview,
            &SystemClock,
        )
        .await
        .unwrap();

    // The linked profile holds no list of its own, and its key is listed: the
    // exit revokes it and never takes the profile for one that sent nothing.
    assert_eq!(exit, StuckExit::Removed(Removal::KeyRevoked));
    assert!(!database.exists(), "the profile is removed");
    let list = served_list(&address, account).await;
    assert!(
        list.devices().active_key(id(1)).is_some(),
        "the first device stays"
    );
    assert!(
        list.devices().active_key(id(2)).is_none(),
        "the served list revokes the linked key"
    );

    // The user recovers on the same path: a fresh key.
    let recovered = found_candidate(&address)
        .await
        .activate(
            &Libp2pConnector,
            &database,
            super::memory_draft::PASSWORD.as_bytes(),
            2,
            &SystemClock,
        )
        .await
        .unwrap();
    let list = served_list(&address, account).await;
    let fresh = (2..=4)
        .map(id)
        .find_map(|candidate| list.devices().active_key(candidate))
        .expect("the new device is listed");
    assert_ne!(fresh.serialize(), linked_key.serialize(), "a fresh key");
    assert_eq!(recovered.published.one_time_prekeys_stored, 2);
    drop(drafter);
}
