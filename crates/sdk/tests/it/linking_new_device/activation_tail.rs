// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of the activation against real nodes (card PS-817, ADR 0025 section
//! 2.8.5): after the verified listing and the profile write, the new device
//! publishes its bundle and one-time prekeys and stores the grants the
//! provisioning carried. The retry after a stop is proven against the real
//! node's own answers (`Identical` for the same signed bytes).

use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_sdk::{
    error::SdkError,
    new_device_draft::{PublishKeysError, publish_new_device_keys, resume_new_device_keys},
    port::DirectoryNode,
    profile::GrantsPending,
};

use super::{memory_draft::Capturing, *};

/// What goes wrong with a request on its way to the node.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loss {
    /// The node never sees it.
    BeforeTheNode,
    /// The node answers and the answer is lost.
    TheAnswer,
}

/// Which request, and how it is lost, once.
type Plan = Arc<Mutex<Option<(&'static str, Loss)>>>;

/// A connection to the real node that loses one request.
struct Lossy<N> {
    inner: N,
    plan: Plan,
}

fn name_of(request: &pigeon_net::directory::DirectoryRequest) -> &'static str {
    use pigeon_net::directory::DirectoryRequest::{PublishBundle, PublishPrekeys};
    match request {
        PublishBundle(_) => "bundle",
        PublishPrekeys(_) => "prekeys",
        _ => "other",
    }
}

impl<N: DirectoryNode> DirectoryNode for Lossy<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    fn request(
        &mut self,
        request: pigeon_net::directory::DirectoryRequest,
        via: &pigeon_sdk::port::ViaClient,
    ) -> impl std::future::Future<
        Output = Result<pigeon_net::directory::DirectoryResponse, TransportError>,
    > + Send {
        let loss = {
            let mut plan = self.plan.lock().unwrap();
            match *plan {
                Some((name, loss)) if name == name_of(&request) => {
                    *plan = None;
                    Some(loss)
                }
                _ => None,
            }
        };
        async move {
            match loss {
                Some(Loss::BeforeTheNode) => Err(TransportError::TimedOut),
                Some(Loss::TheAnswer) => {
                    let _ = self.inner.request(request, via).await;
                    Err(TransportError::TimedOut)
                }
                None => self.inner.request(request, via).await,
            }
        }
    }
}

/// The real connector, with one request lost on a plan.
struct LossyConnector {
    plan: Plan,
}

impl LossyConnector {
    fn losing(name: &'static str, loss: Loss) -> Self {
        Self {
            plan: Arc::new(Mutex::new(Some((name, loss)))),
        }
    }
}

impl DirectoryConnector for LossyConnector {
    type Node = Lossy<<Libp2pConnector as DirectoryConnector>::Node>;

    async fn connect_directory(&self, address: &str) -> Result<Self::Node, TransportError> {
        Ok(Lossy {
            inner: Libp2pConnector.connect_directory(address).await?,
            plan: Arc::clone(&self.plan),
        })
    }
}

/// A linked, activated device: the reply sent, `DeviceList` v2 published by
/// the existing device, the wait ended, the profile written.
struct Activated {
    scene: Scene,
    drafter: Arc<Capturing>,
    linked: Box<pigeon_sdk::linking::Linked>,
    profile: Profile,
    database: PathBuf,
    _directory: tempfile::TempDir,
}

async fn activated() -> Activated {
    activated_after(false).await
}

/// As [`activated`]; with `revoked_before_activation` the account's list is
/// replaced by a higher one that revokes the new key after the wait ended and
/// before the profile is written (the `Linked` still holds the list that
/// listed the device, so the activation itself succeeds).
async fn activated_after(revoked_before_activation: bool) -> Activated {
    let drafter = Capturing::new();
    let mut scene =
        super::memory_draft::replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    super::memory_draft::the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    let WaitEnd::Linked(linked) = ended(scene.linking.wait_step(&Libp2pConnector).await.unwrap())
    else {
        panic!("the verified listing lists the device");
    };
    if revoked_before_activation {
        let existing = &scene.world.existing;
        let revoked = existing.signed_list(3, &existing.list_with(Some((device_key, true))));
        scene.world.publish_list(revoked).await;
    }
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("new-device.db");
    let profile = tokio::task::block_in_place(|| drafter.inner.activate(&linked, &database))
        .expect("activation");
    Activated {
        scene,
        drafter,
        linked,
        profile,
        database,
        _directory: directory,
    }
}

impl Activated {
    fn account_id(&self) -> [u8; 32] {
        *self
            .scene
            .world
            .existing
            .account
            .account_id()
            .unwrap()
            .as_bytes()
    }

    fn node(&self) -> &str {
        &self.scene.world.addresses[0]
    }

    async fn publish_with<C: DirectoryConnector>(
        &self,
        connector: &C,
        one_time_prekeys: usize,
    ) -> Result<pigeon_sdk::new_device_draft::PublishedKeys, PublishKeysError> {
        publish_new_device_keys(
            &self.linked,
            &self.profile,
            connector,
            self.node(),
            one_time_prekeys,
            &SystemClock,
        )
        .await
    }

    /// The bundle the node serves for the new device, as a contact fetches it
    /// (it hands out one one-time prekey).
    async fn fetch_bundle(&self) -> Result<pigeon_sdk::directory::FetchedBundle, TransportError> {
        DirectoryClient::new(
            Libp2pConnector
                .connect_directory(self.node())
                .await
                .unwrap(),
        )
        .fetch_bundle(self.account_id(), 2)
        .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_linked_device_publishes_a_bundle_that_a_contact_verifies_under_the_listing() {
    let device = activated().await;

    let published = device.publish_with(&Libp2pConnector, 3).await.unwrap();

    assert!(!published.resumed);
    assert_eq!(published.device_list_version, 2);
    assert_eq!(published.one_time_prekeys_stored, 3);
    let fetched = device
        .fetch_bundle()
        .await
        .expect("the node serves the bundle");
    assert!(
        fetched.one_time_prekey.is_some(),
        "a one-time prekey is served"
    );
    let remote = device.linked.device_list().active_device(id(2)).unwrap();
    VerifiedDeviceBundle::verify(
        &fetched.bundle,
        device.scene.world.existing.verified_doc.keys(),
        &remote,
    )
    .expect("the bundle verifies for the key the listing gives device 2");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_the_bundle_is_finished_and_the_real_node_answers_the_same_bytes_as_applied()
 {
    let device = activated().await;
    let connector = LossyConnector::losing("bundle", Loss::TheAnswer);

    let first = device.publish_with(&connector, 2).await;
    assert!(matches!(
        first,
        Err(PublishKeysError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        )))
    ));
    let retried = device.publish_with(&Libp2pConnector, 2).await.unwrap();

    assert!(retried.resumed);
    assert_eq!(retried.one_time_prekeys_stored, 2);
    assert!(device.fetch_bundle().await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_the_prekeys_is_finished_and_the_real_node_answers_the_same_batch_as_applied()
 {
    let device = activated().await;
    let connector = LossyConnector::losing("prekeys", Loss::TheAnswer);

    let first = device.publish_with(&connector, 4).await;
    assert!(first.is_err());
    let retried = device.publish_with(&Libp2pConnector, 4).await.unwrap();

    assert!(retried.resumed);
    assert_eq!(
        retried.one_time_prekeys_stored, 4,
        "one pool of four, not eight"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_revoked_before_activation_publishes_nothing_and_the_node_holds_no_bundle() {
    let device = activated_after(true).await;

    let outcome = device.publish_with(&Libp2pConnector, 3).await;

    assert!(matches!(outcome, Err(PublishKeysError::DeviceNotListed)));
    assert!(
        matches!(
            device.fetch_bundle().await,
            Err(TransportError::DirectoryRefused { .. })
        ),
        "the node holds no bundle for the revoked device"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_the_seed_finishes_a_publication_whose_answer_was_lost() {
    let device = activated().await;
    let first = device
        .publish_with(&LossyConnector::losing("prekeys", Loss::TheAnswer), 3)
        .await;
    assert!(first.is_err());
    let Activated {
        scene,
        linked,
        profile,
        database,
        drafter,
        ..
    } = device;
    // The process ends: the `Linked` and the open profile are gone; the
    // profile file stays.
    drop(linked);
    drop(profile);

    let reopened = tokio::task::block_in_place(|| {
        Profile::open_or_create_as_device_in(
            &database,
            memory_draft::PASSWORD.as_bytes(),
            SEED_TEXT,
            id(2),
            &support::test_cost_environment(),
        )
    })
    .expect("the profile opens again with the seed");
    let seed = crate::support::test_seed::from_provisioning(SEED_TEXT).unwrap();
    let resumed = resume_new_device_keys(
        &seed,
        &reopened,
        &Libp2pConnector,
        &scene.world.addresses[0],
        3,
        &SystemClock,
    )
    .await
    .unwrap();

    assert!(resumed.resumed);
    assert_eq!(resumed.one_time_prekeys_stored, 3);
    let account_id = *scene
        .world
        .existing
        .account
        .account_id()
        .unwrap()
        .as_bytes();
    let fetched = DirectoryClient::new(
        Libp2pConnector
            .connect_directory(&scene.world.addresses[0])
            .await
            .unwrap(),
    )
    .fetch_bundle(account_id, 2)
    .await
    .expect("the node serves the bundle");
    assert!(fetched.one_time_prekey.is_some());
    drop(drafter);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_activation_stores_the_grants_the_provisioning_carried() {
    let device = activated().await;

    let stored = device.profile.received_grants().unwrap();
    assert_eq!(
        device.profile.grants_pending().unwrap(),
        GrantsPending::Complete,
        "the provisioning carried every grant it announced"
    );

    // `Scene` provisions two grants: a decoy of another device hash and the
    // real one of the device that provisioned (see `Scene::accepted`).
    assert_eq!(stored.len(), 2);
    let carried = device.linked.provisioning().grants();
    assert_eq!(carried.len(), 2);
    for grant in carried {
        let held = stored
            .iter()
            .find(|held| held.sender() == grant.sender())
            .expect("every carried grant is stored under its sender");
        let held = held
            .received_grant()
            .expect("the store lists received keys");
        assert_eq!(held.network_id(), grant.grant().network_id());
        assert_eq!(held.mailbox_id(), grant.grant().mailbox_id());
        assert_eq!(
            held.write_key().public_key().unwrap(),
            grant.grant().write_key().public_key().unwrap()
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seed_of_another_account_is_refused_by_the_profile_before_the_real_node_is_asked() {
    let device = activated().await;
    let other = crate::support::test_seed::from_provisioning(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba01",
    )
    .unwrap();

    let outcome = resume_new_device_keys(
        &other,
        &device.profile,
        &Libp2pConnector,
        device.node(),
        3,
        &SystemClock,
    )
    .await;

    assert!(matches!(
        outcome,
        Err(PublishKeysError::SeedNotTheProfileAccount)
    ));
    assert!(
        device.fetch_bundle().await.is_err(),
        "nothing was published"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_that_never_reached_the_node_is_published_by_the_retry_with_the_kept_keys() {
    let device = activated().await;
    let connector = LossyConnector::losing("bundle", Loss::BeforeTheNode);

    let first = device.publish_with(&connector, 2).await;
    assert!(first.is_err());
    assert!(
        device.fetch_bundle().await.is_err(),
        "the node never saw the bundle"
    );
    let retried = device.publish_with(&Libp2pConnector, 2).await.unwrap();

    assert!(retried.resumed);
    let fetched = device
        .fetch_bundle()
        .await
        .expect("the node serves the bundle");
    assert!(fetched.one_time_prekey.is_some());
}

/// The purge of ADR 0014 section 2.6 ("The purge deletes the bytes and the keys,
/// never the floors"): a larger key takes the id of the new device (its bundle
/// and keys are purged, its floor stays), then that key is revoked and the new
/// key is active again.
async fn purge_and_return(device: &Activated) {
    let existing = &device.scene.world.existing;
    let own = device.drafter.device_key();
    let larger = loop {
        let key = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        if key.serialize() > own.serialize() {
            break key;
        }
    };
    let mut other = DeviceSet::new();
    other.add(id(1), existing.public_key()).unwrap();
    other.add(id(2), larger).unwrap();
    let holds_the_id = existing
        .list_with(Some((own, false)))
        .merge(&other)
        .unwrap();
    device
        .scene
        .world
        .publish_list(existing.signed_list(3, &holds_the_id))
        .await;
    let mut revoked = holds_the_id.clone();
    revoked.revoke(&larger).unwrap();
    device
        .scene
        .world
        .publish_list(existing.signed_list(4, &revoked))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_answer_to_the_resend_after_a_purge_is_signed_again_and_the_node_serves_the_new_bundle()
 {
    let device = activated().await;
    let connector = LossyConnector::losing("prekeys", Loss::TheAnswer);
    assert!(device.publish_with(&connector, 3).await.is_err());
    purge_and_return(&device).await;

    let retried = device.publish_with(&Libp2pConnector, 3).await.unwrap();

    assert!(retried.resumed);
    assert_eq!(retried.one_time_prekeys_stored, 3);
    assert_eq!(retried.device_list_version, 4);
    let fetched = device
        .fetch_bundle()
        .await
        .expect("the node serves the bundle signed again");
    assert_eq!(fetched.bundle.version, 2, "the floor of the node plus one");
    assert!(fetched.one_time_prekey.is_some());
}
