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
use pigeon_platform::{
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
};
use pigeon_sdk::new_device_draft::{MemoryDrafter, ProfileEnvironment};
use pigeon_store::error::{KeyFileError, StoreError};

use super::*;

mod no_file;
pub(super) mod race;

pub(super) const PASSWORD: &str = "linking new device memory password";

/// Memory that is unknown: the key derivation never tries a raise.
struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// The environment of a drafter: unknown memory (no raise) and a stopped
/// clock. The Argon2id cost is the one of the build, so each caller states its
/// own with `ProfileEnvironment::with_kdf_cost`.
fn drafter_environment() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(
        Box::new(UnknownMemory),
        Box::new(ManualMonotonicClock::stopped()),
    )
}

/// The real drafter at the test cost of ADR 0002 section 2.3 (the subject of
/// its users is the linking, not the Argon2id cost), which also keeps what the
/// test needs to look at after the linking took the draft: a clone of its vault
/// (it outlives the erase) and the public device key.
pub(super) struct Capturing {
    pub(super) inner: MemoryDrafter,
    vault: Mutex<Option<SharedVault>>,
    device_key: Mutex<Option<DeviceAuthPublicKey>>,
}

impl Capturing {
    pub(super) fn new() -> Arc<Self> {
        let environment =
            drafter_environment().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy());
        Arc::new(Self {
            inner: MemoryDrafter::new(PASSWORD, environment).unwrap(),
            vault: Mutex::new(None),
            device_key: Mutex::new(None),
        })
    }

    pub(super) fn vault(&self) -> SharedVault {
        self.vault.lock().unwrap().clone().expect("a draft")
    }

    pub(super) fn device_key(&self) -> DeviceAuthPublicKey {
        self.device_key.lock().unwrap().expect("a draft")
    }
}

impl DeviceDrafter for Capturing {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let draft = self.inner.draft(seed)?;
        *self.vault.lock().unwrap() = Some(draft.mailboxes().clone());
        *self.device_key.lock().unwrap() = Some(lower_key(&draft.device_key()));
        Ok(draft)
    }
}

fn seed() -> Seed {
    crate::support::test_seed::from_provisioning(SEED_TEXT).unwrap()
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
            .send_reply(&Libp2pConnector, &*drafter, &nodes)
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
    scene
        .existing_device
        .lock()
        .await
        .pending()
        .expect("pending")
        .confirm_account_number();
    let directory_directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory_directory.path().join("existing.db"),
        b"linking new device test password",
        SEED_TEXT,
        &support::test_cost_environment(),
    )
    .unwrap();
    let mut directory = DirectoryClient::new(
        Libp2pConnector
            .connect_directory(&scene.world.addresses[0])
            .await
            .unwrap(),
    );
    let listed = scene
        .existing_device
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &profile,
            account: &scene.world.existing.handle,
            identity_doc: &scene.world.existing.verified_doc,
            identity_doc_bytes: &scene.world.existing.identity_doc,
            held_device_list: &pigeon_sdk::VerifiedOwnList::verify(
                scene.world.existing.device_list.clone(),
                scene.world.existing.verified_doc.keys(),
            )
            .unwrap(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    assert_eq!(listed.device_key(), &sdk_key(expected));
    let served = scene.world.existing.list_bytes(
        directory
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
            .unwrap(),
    );
    for address in &scene.world.addresses[1..] {
        publish(address, RecordKind::DeviceList, served.clone()).await;
    }
    served
}

/// Whether the node at `address` still holds the registration of `mailbox`.
async fn is_registered(address: &str, mailbox: &OwnMailbox) -> bool {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_linked_device_is_activated_into_a_profile_with_the_keys_it_registered() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    let registered = drafter
        .vault()
        .load(&network())
        .unwrap()
        .expect("the mailbox the reply registered");

    // The wait runs in a spawned task too.
    let (scene, step) = tokio::spawn(async move {
        let mut scene = scene;
        let step = scene.linking.wait_step(&Libp2pConnector).await;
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
    let stored = profile.load(&network()).unwrap().expect("the mailbox");
    assert_eq!(stored.mailbox_id(), registered.mailbox_id());
    assert_eq!(
        profile
            .registered_version(&stored, &scene.world.addresses[0])
            .unwrap(),
        Some(stored.registration_version()),
        "the node that accepted the keys is recorded in the profile"
    );
    assert!(
        is_registered(&scene.world.addresses[0], &stored).await,
        "the keys that were on disk are the ones the node registered"
    );
    drop(linked);
    assert!(matches!(
        drafter.vault().load(&network()),
        Err(StoreError::KeyFile(KeyFileError::NoProfile))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_in_the_wait_wipes_every_item_and_the_node_keeps_the_registration() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let mailbox = drafter
        .vault()
        .load(&network())
        .unwrap()
        .expect("registered");
    scene.linking.cancel_handle().cancel();

    let end = scene.linking.wait(&Libp2pConnector).await.unwrap();

    assert_eq!(wiped_for(&end), WipeReason::Cancelled);
    assert_eq!(scene.linking.state(), LinkingState::Over);
    assert!(!scene.linking.holds_secrets());
    assert!(matches!(
        drafter.vault().load(&network()),
        Err(StoreError::KeyFile(KeyFileError::NoProfile))
    ));
    // No `Linked` exists after a wipe, so there is nothing to activate; and
    // the drafter no longer holds the password it would make another draft
    // from.
    assert!(drafter.inner.draft(&ProvisionedSeed::new(&seed())).is_err());
    // R10: the registration at the node is an orphan; the keys are gone.
    assert!(is_registered(&scene.world.addresses[0], &mailbox).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancel_after_the_listing_leaves_the_key_listed_without_a_holder() {
    let drafter = Capturing::new();
    let mut scene = replied_in_a_task(Scene::confirmed().await, &drafter).await;
    let device_key = drafter.device_key();
    let served = the_existing_device_lists_the_new_key(&mut scene, &device_key).await;
    scene.linking.cancel_handle().cancel();

    let end = scene.linking.wait_step(&Libp2pConnector).await.unwrap();

    assert_eq!(wiped_for(&ended(end)), WipeReason::Cancelled);
    assert!(matches!(
        drafter.vault().load(&network()),
        Err(StoreError::KeyFile(KeyFileError::NoProfile))
    ));
    // R11: the list that names the key is still served, and nobody holds it.
    let mut directory = DirectoryClient::new(
        Libp2pConnector
            .connect_directory(&scene.world.addresses[0])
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
