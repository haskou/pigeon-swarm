// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of the activation against real nodes (ADR 0025 section 2.8.5):
//! after the verified listing and the profile write, the new device publishes
//! its bundle and one-time prekeys and stores the grants the provisioning
//! carried. The retry after a stop is proven against the real node's own
//! answers (`Identical` for the same signed bytes).

use crate::support::bundle_wire::BundleDirectory;
use crate::support::faulty::{FaultPlan, Faulty, Op, Rule};
use crate::support::ids::sdk_device;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;
use pigeon_sdk::{
    error::SdkError,
    new_device_draft::{PublishKeysError, publish_new_device_keys},
    profile::GrantsPending,
    recovery::{GateResult, StuckExit, begin_recovery_in},
};

use super::{memory_draft::Capturing, *};

/// The real connector, with the answer to the first request of `op` lost: the
/// node takes the request.
fn losing_the_answer(op: Op) -> Faulty<Libp2pConnector> {
    Faulty::new(
        crate::support::connector(),
        FaultPlan::new([Rule::on(op).call(1).lose()]),
    )
}

/// The real connector, with the first request of `op` never reaching the node.
fn losing_before_the_node(op: Op) -> Faulty<Libp2pConnector> {
    let rule = Rule::on(op).call(1).fails(TransportError::TimedOut);
    Faulty::new(crate::support::connector(), FaultPlan::new([rule]))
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
    let WaitEnd::Linked(linked) = ended(
        scene
            .linking
            .wait_step(&crate::support::connector())
            .await
            .unwrap(),
    ) else {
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
        *self.scene.world.existing.account_id().as_bytes()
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
    async fn fetch_bundle(
        &self,
    ) -> Result<crate::support::bundle_wire::FetchedBundle, TransportError> {
        BundleDirectory::at(self.node())
            .await
            .fetch_bundle(self.account_id(), 2)
            .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_linked_device_publishes_a_bundle_that_a_contact_verifies_under_the_listing() {
    let device = activated().await;

    let published = device
        .publish_with(&crate::support::connector(), 3)
        .await
        .unwrap();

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
    let existing = &device.scene.world.existing;
    let served = existing.served_list_at(device.node()).await;
    let remote = VerifiedDeviceList::verify(&served, existing.account.keys().unwrap(), None)
        .unwrap()
        .active_device(id(2))
        .unwrap();
    assert_eq!(
        device
            .linked
            .device_list()
            .active_device(sdk_device(id(2)))
            .unwrap()
            .key()
            .serialize(),
        remote.key().serialize(),
        "the list the profile holds and the list the node serves name the same key"
    );
    VerifiedDeviceBundle::verify(&fetched.bundle, existing.account.keys().unwrap(), &remote)
        .expect("the bundle verifies for the key the listing gives device 2");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_the_bundle_is_finished_and_the_real_node_answers_the_same_bytes_as_applied()
 {
    let device = activated().await;
    let connector = losing_the_answer(Op::PublishBundle);

    let first = device.publish_with(&connector, 2).await;
    assert!(matches!(
        first,
        Err(PublishKeysError::Sdk(SdkError::Transport(
            TransportError::TimedOut
        )))
    ));
    let retried = device
        .publish_with(&crate::support::connector(), 2)
        .await
        .unwrap();

    assert!(retried.resumed);
    assert_eq!(retried.one_time_prekeys_stored, 2);
    assert!(device.fetch_bundle().await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_to_the_prekeys_is_finished_and_the_real_node_answers_the_same_batch_as_applied()
 {
    let device = activated().await;
    let connector = losing_the_answer(Op::PublishPrekeys);

    let first = device.publish_with(&connector, 4).await;
    assert!(first.is_err());
    let retried = device
        .publish_with(&crate::support::connector(), 4)
        .await
        .unwrap();

    assert!(retried.resumed);
    assert_eq!(
        retried.one_time_prekeys_stored, 4,
        "one pool of four, not eight"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_revoked_before_activation_publishes_nothing_and_the_node_holds_no_bundle() {
    let device = activated_after(true).await;

    let outcome = device.publish_with(&crate::support::connector(), 3).await;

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
        .publish_with(&losing_the_answer(Op::PublishPrekeys), 3)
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

    let existing = &scene.world.existing;
    let candidate = begin_recovery_in(
        &crate::support::connector(),
        &scene.world.addresses[0],
        &existing.seed_text,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    let password = memory_draft::PASSWORD.as_bytes();
    let preview = candidate
        .preview_stuck_publication(&database, password)
        .unwrap();
    // The exit sends the kept publication again before it removes anything.
    let exit = candidate
        .give_up_stuck_publication(
            &crate::support::connector(),
            &database,
            password,
            GateResult::PasswordVerified,
            preview,
            &SystemClock,
        )
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Resumed);
    let account_id = *existing.account_id().as_bytes();
    let fetched = BundleDirectory::at(&scene.world.addresses[0])
        .await
        .fetch_bundle(account_id, 2)
        .await
        .expect("the node serves the bundle");
    assert!(fetched.one_time_prekey.is_some());
    drop(drafter);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_activation_stores_the_grants_the_provisioning_carried() {
    let device = activated().await;

    let stored = device.profile.received_grants_for_test().unwrap();
    assert_eq!(
        device.profile.grants_pending().unwrap(),
        GrantsPending::Complete,
        "the provisioning carried every grant it announced"
    );

    // `Scene` provisions one grant, for the mailbox of the device that
    // provisioned (see `Scene::accepted`).
    let [(sender, held)] = stored.as_slice() else {
        panic!("every carried grant is stored");
    };
    let existing = &device.scene.world.existing;
    assert_eq!(
        (sender.account_part().0, sender.key_hash_part().0),
        (
            *existing.account_id().as_bytes(),
            existing.public_key().device_address_hash()
        ),
        "the grant is stored under its sender"
    );
    let mailbox = &device.scene.world.mailbox;
    assert_eq!(held.network_id(), &lower_network());
    assert_eq!(*held.mailbox_id(), mailbox.mailbox_id());
    assert_eq!(
        held.write_key().public_key().unwrap(),
        mailbox.write_key().public_key().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_that_never_reached_the_node_is_published_by_the_retry_with_the_kept_keys() {
    let device = activated().await;
    let connector = losing_before_the_node(Op::PublishBundle);

    let first = device.publish_with(&connector, 2).await;
    assert!(first.is_err());
    assert!(
        device.fetch_bundle().await.is_err(),
        "the node never saw the bundle"
    );
    let retried = device
        .publish_with(&crate::support::connector(), 2)
        .await
        .unwrap();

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
        let key = pigeon_crypto::mothers::device_auth_public_key();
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
    let connector = losing_the_answer(Op::PublishPrekeys);
    assert!(device.publish_with(&connector, 3).await.is_err());
    purge_and_return(&device).await;

    let retried = device
        .publish_with(&crate::support::connector(), 3)
        .await
        .unwrap();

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
