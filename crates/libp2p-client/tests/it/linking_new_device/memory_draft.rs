// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's linking with the real in-memory drafter
//! (`pigeon_sdk::new_device_draft::MemoryDrafter`): real keys, a real
//! `SQLCipher` profile written at activation, real nodes.
//!
//! `send_reply` runs inside `tokio::spawn`, which proves in practice what
//! `send_reply_and_wait_step_futures_are_send` proves at compile time: the
//! future is `Send`. The wipe tests pin the residuals R10 and R11 of ADR 0025
//! section 4 against this drafter: the keys are gone, the node keeps the
//! registration (R10) and the list keeps the key (R11).
//!
//! The drafters and profiles here derive at the test cost of ADR 0002 section
//! 2.3, outside the `argon2-heavy` group of `.config/nextest.toml`. The race
//! test of [`race`] is the exception: its window is the Argon2id run itself, so
//! it derives at the product cost and stays in the group (rule R-REAL 6).

use crate::support::ids::{sdk_device, sdk_key};
use pigeon_crypto::mothers::doubles::UnknownMemory;
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_sdk::new_device_draft::{MemoryDrafter, ProfileEnvironment};

use super::*;

mod no_file;
pub(super) mod race;

pub(super) const PASSWORD: &str = "linking new device memory password";

/// The environment of a drafter: unknown memory (no raise), a stopped clock and
/// no key store. The Argon2id cost is the production one, which `test_cost` lowers for
/// the callers that do not test the cost.
fn drafter_environment() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
    .without_key_store()
}

/// The real drafter at the test cost of ADR 0002 section 2.3.
pub(super) fn test_drafter() -> MemoryDrafter {
    let environment = drafter_environment().test_cost();
    MemoryDrafter::new(PASSWORD, environment).unwrap()
}

/// The real drafter at the test cost of ADR 0002 section 2.3 (the subject of
/// its users is the linking, not the Argon2id cost), which also keeps what the
/// test needs to look at after the linking took the draft: the public
/// device key.
pub(super) struct Capturing {
    pub(super) inner: MemoryDrafter,
    device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl Capturing {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: test_drafter(),
            device_key: Mutex::new(None),
        })
    }

    pub(super) fn device_key(&self) -> DeviceAuthPublicKey {
        self.device_key.lock().unwrap().expect("a draft")
    }
}

impl DeviceDrafter for Capturing {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let draft = self.inner.draft(seed)?;
        *self.device_key.lock().unwrap() = Some(lower_key(&draft.device_key()));
        Ok(draft)
    }
}

/// The reply sent from a spawned task: the scene goes into the task and comes
/// back, so the future of `send_reply` must be `Send`.
pub(super) async fn replied_in_a_task<D: DeviceDrafter + 'static>(
    scene: Scene,
    drafter: &Arc<D>,
) -> Scene {
    let drafter = Arc::clone(drafter);
    let (scene, outcome) = tokio::spawn(async move {
        let mut scene = scene;
        let nodes = scene.world.nodes();
        let outcome = scene
            .linking
            .send_reply(&crate::support::connector(), &*drafter, &nodes)
            .await;
        (scene, outcome)
    })
    .await
    .unwrap();
    assert_eq!(outcome, Ok(ReplyOutcome::Sent));
    assert_eq!(scene.linking.state(), LinkingState::Waiting);
    scene
}

/// The existing device applies the reply: `DeviceList` v2 lists the new key
/// and every node serves it. Returns the list as served.
pub(super) async fn the_existing_device_lists_the_new_key(
    scene: &mut Scene,
    expected: &DeviceAuthPublicKey,
) -> Vec<u8> {
    existing_holds_the_reply(scene).await;
    let existing = &scene.world.existing;
    existing
        .lock()
        .await
        .pending()
        .expect("pending")
        .confirm_account_number();
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(
                pigeon_sdk::port::NetworkEntry::public(),
                &scene.world.addresses[0],
            )
            .await
            .unwrap(),
    );
    let listed = existing
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &*existing.profile().await,
            account: &existing.handle,
            identity_doc: &existing.verified_doc,
            identity_doc_bytes: &existing.identity_doc,
            held_device_list: &existing.held_list(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    assert_eq!(listed.device_key(), &sdk_key(expected));
    let served = list_bytes(
        directory
            .fetch_device_list(*existing.account_id().as_bytes())
            .await
            .unwrap(),
    );
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, served.clone()).await;
    }
    served
}

/// The grant of the new device's mailbox, as the existing device got it in the
/// reply.
async fn granted_by_the_new_device(scene: &Scene) -> ReceivedWriteGrant {
    let profile = scene.world.existing.profile().await;
    let received = profile.received_grants_for_test().unwrap();
    let [(_, grant)] = <[_; 1]>::try_from(received)
        .ok()
        .expect("one mailbox grant per network");
    grant
}

/// The length of the blob that asks whether a mailbox is registered.
const PROBE_BLOB_BYTES: usize = 4096;

/// Whether the node at `address` still holds the registration of the mailbox of
/// `grant`: it takes a blob put with the key of the grant.
pub(super) async fn is_registered(address: &str, grant: &ReceivedWriteGrant) -> bool {
    let sender = support::TestSender::new();
    crate::support::connect_outbound(address)
        .await
        .unwrap()
        .put(
            grant.mailbox_id(),
            vec![0; PROBE_BLOB_BYTES],
            grant.write_key(),
            support::now_ms(),
            sender.permit().into(),
        )
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_linked_device_is_activated_into_a_profile_with_the_keys_it_registered() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    let granted = granted_by_the_new_device(&scene).await;

    // The wait runs in a spawned task too.
    let (scene, step) = tokio::spawn(async move {
        let mut scene = scene;
        let step = scene.linking.wait_step(&crate::support::connector()).await;
        (scene, step)
    })
    .await
    .unwrap();
    let WaitEnd::Linked(linked) = ended(step.unwrap()) else {
        panic!("the verified listing lists the device");
    };
    assert_eq!(linked.device_id(), sdk_device(id(2)));
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("new-device.db");
    let profile = tokio::task::block_in_place(|| drafter.inner.activate(&linked, &database))
        .expect("activation");

    assert_eq!(profile.device_id(), sdk_device(id(2)));
    assert_eq!(profile.device_public_key().unwrap(), sdk_key(&device_key));
    let stored = profile
        .mailbox_for_test(&network())
        .unwrap()
        .expect("the mailbox");
    assert_eq!(stored.mailbox_id(), *granted.mailbox_id());
    assert_eq!(
        profile
            .registered_version_for_test(&stored, &scene.world.addresses[0])
            .unwrap(),
        Some(stored.registration_version()),
        "the node that accepted the keys is recorded in the profile"
    );
    assert!(
        is_registered(&scene.world.addresses[0], &granted).await,
        "the keys that were on disk are the ones the node registered"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    scene.linking.cancel_handle().cancel();

    let end = scene
        .linking
        .wait(&crate::support::connector())
        .await
        .unwrap();

    assert_eq!(wiped_for(&end), WipeReason::Cancelled);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    // R10: the registration at the node is an orphan; the keys are gone.
    // The existing device, which nothing told of the wipe, still lists the key
    // and so keeps the grant the reply carried.
    the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    let granted = granted_by_the_new_device(&scene).await;
    assert!(is_registered(&scene.world.addresses[0], &granted).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_after_the_listing_leaves_the_key_listed_without_a_holder() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    let served = the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    scene.linking.cancel_handle().cancel();

    let end = scene
        .linking
        .wait_step(&crate::support::connector())
        .await
        .unwrap();

    assert_eq!(wiped_for(&ended(end)), WipeReason::Cancelled);
    // R11: the list that names the key is still served, and nobody holds it.
    let mut directory = DirectoryClient::new(
        crate::support::connector()
            .connect_directory(
                pigeon_sdk::port::NetworkEntry::public(),
                &scene.world.addresses[0],
            )
            .await
            .unwrap(),
    );
    let still_served = directory
        .fetch_device_list(
            *scene
                .world
                .existing
                .account
                .account_id()
                .unwrap()
                .as_bytes(),
        )
        .await
        .unwrap();
    assert!(still_served.is(&served));
}
