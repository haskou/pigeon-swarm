// SPDX-License-Identifier: AGPL-3.0-only
//! The exit of a profile whose publication is stuck beyond the re-sign window
//! (ADR 0014 section 2.9; ADR 0025 2.8.4, "Recovery from the seed"): the `sdk`
//! against the real `pigeon-node` binary. The floor is real: after a recovery
//! stopped at its bundle step, the key of the profile signs a bundle at version
//! 2 001 and the real node takes it, as a copy of this key that went on after a
//! backup would do, so the kept bundle (version 1) is answered `STALE` with a
//! floor above `1 + 1 024` by the node itself. Scripted answers
//! (`FaultConnector`) play only a lying node and a lost answer. The profiles,
//! the lists, the signatures and the node's checks are the real ones.

use pigeon_proto::directory::DeviceBundle;
use pigeon_sdk::{
    profile::NodeFaultCause,
    recovery::{GateResult, Removal, RemovalPreview, StuckExit},
};

use super::{
    resume_publication::{bundle_and_batch, resume_over, stopped_by},
    *,
};

/// A floor beyond the window above a first signature at version 1.
const BEYOND_THE_WINDOW: u64 = 2_001;

/// A recovery stopped at its bundle step, on a real node.
struct Stuck {
    _node: NodeProcess,
    address: String,
    first: FirstDevice,
    directory: tempfile::TempDir,
    /// The key the profile listed, which the exit revokes.
    key: DeviceAuthPublicKey,
    /// The bundle the profile kept and the node took: the content another copy of
    /// the key signs again at a higher version.
    kept_bundle: DirectoryRequest,
    /// A bundle of the stuck key above the floor of the node, signed in advance:
    /// what another copy of the key would send after the exit.
    later_bundle: DeviceBundle,
}

impl Stuck {
    fn path(&self) -> std::path::PathBuf {
        recovered_path(&self.directory)
    }

    /// The preview a user reads before the exit.
    async fn preview(&self) -> RemovalPreview {
        begin_recovery_in(
            &Libp2pConnector,
            &self.address,
            &self.first.seed,
            support::test_cost_environment(),
        )
        .await
        .unwrap()
        .preview_stuck_publication(&self.path(), PASSWORD.as_bytes())
        .unwrap()
    }
}

/// A recovery whose batch answer was lost, and nothing else: the kept
/// publication is the one the node took.
async fn stopped_at_the_bundle_step() -> Stuck {
    let (node, address) = NodeProcess::busy_identities();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let stopped = stopped_by(Fault::LoseBatchAnswer, &address, &first, &directory).await;
    let (kept_bundle, _batch) = bundle_and_batch(&stopped);
    let path = recovered_path(&directory);
    let key = key_of_the_profile(&first.seed, &path);
    let later_bundle = signed_at(&kept_bundle, BEYOND_THE_WINDOW + 1, &first.seed, &path);
    Stuck {
        _node: node,
        address,
        first,
        directory,
        key,
        kept_bundle,
        later_bundle,
    }
}

/// The key of the profile at `path`, as the profile lists it. The profile is
/// closed again when this returns.
fn key_of_the_profile(seed: &str, path: &Path) -> DeviceAuthPublicKey {
    let profile = Profile::open_or_create_as_device_in(
        path,
        PASSWORD.as_bytes(),
        seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap();
    profile.device_public_key().unwrap()
}

/// The kept bundle's content signed again at `version` with the key of the
/// profile at `path`: what a copy of the key that went on would send. The
/// profile is closed again when this returns.
fn signed_at(kept: &DirectoryRequest, version: u64, seed: &str, path: &Path) -> DeviceBundle {
    let DirectoryRequest::PublishBundle(kept) = kept.clone() else {
        panic!("not a bundle");
    };
    let mut later = *kept;
    later.version = version;
    let profile = Profile::open_or_create_as_device_in(
        path,
        PASSWORD.as_bytes(),
        seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap();
    let signature = profile
        .device_for_test()
        .auth_key()
        .sign(&later.signed_message())
        .unwrap();
    later.signature = *signature.as_bytes();
    later
}

/// As [`stopped_at_the_bundle_step`], then the node takes a bundle of the same
/// key at [`BEYOND_THE_WINDOW`], as a copy of the key that published after the
/// backup leaves behind.
async fn stuck_beyond_the_window() -> Stuck {
    let stuck = stopped_at_the_bundle_step().await;
    let beyond = signed_at(
        &stuck.kept_bundle,
        BEYOND_THE_WINDOW,
        &stuck.first.seed,
        &stuck.path(),
    );
    let sender = support::TestSender::new();
    let version = directory_of(&stuck.address)
        .await
        .publish_bundle(beyond, sender.permit())
        .await
        .unwrap();
    assert_eq!(version, BEYOND_THE_WINDOW);
    stuck
}

async fn exit_via<C: DirectoryConnector>(
    connector: &C,
    stuck: &Stuck,
    gate: GateResult,
    preview: RemovalPreview,
) -> Result<StuckExit, RecoveryError> {
    begin_recovery_in(
        &Libp2pConnector,
        &stuck.address,
        &stuck.first.seed,
        support::test_cost_environment(),
    )
    .await?
    .give_up_stuck_publication(
        connector,
        &stuck.path(),
        PASSWORD.as_bytes(),
        gate,
        preview,
        &SystemClock,
    )
    .await
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_of_the_restored_profile_is_a_node_fault_naming_the_exit() {
    let stuck = stuck_beyond_the_window().await;
    let connector = FaultConnector::new(Fault::Forward);

    let error = resume_over(&connector, &stuck.address, &stuck.first.seed, &stuck.path())
        .await
        .err()
        .unwrap();

    let RecoveryError::Profile(ProfileError::PublicationNodeFault {
        node_address,
        cause,
    }) = &error
    else {
        panic!("a floor beyond the window is a node fault: {error}");
    };
    assert_eq!(node_address, &stuck.address);
    assert_eq!(*cause, NodeFaultCause::BeyondWindow);
    let text = error.to_string();
    assert!(
        text.contains(&NodeFaultCause::BeyondWindow.to_string()),
        "the refusal names the cause: {text}"
    );
    assert!(
        !text.contains("recover"),
        "the SDK names no command of a front end: {text}"
    );
    assert_eq!(
        connector.list_publishes.load(Ordering::SeqCst),
        0,
        "no list is signed by the refusal: the exit is never taken by itself"
    );
    assert!(stuck.path().exists());
    assert_eq!(
        served_list(&stuck.address, &stuck.first.seed)
            .await
            .version(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn preview_counts_each_family_and_holds_no_key_bytes() {
    let stuck = stuck_beyond_the_window().await;

    let preview = stuck.preview().await;

    // The profile of a recovery holds none of the data a recovery does not
    // rebuild; the counts per family are proven in `profile::removal_preview`.
    assert_eq!(preview.stored_contacts(), 0);
    assert_eq!(preview.accepted_correspondents(), 0);
    assert_eq!(preview.write_grants(), 0);
    assert_eq!(preview.contacts_with_a_session(), 0);
    assert_eq!(preview.mailboxes(), 0);
    assert_eq!(preview.device_id(), id(2));
    assert_eq!(
        preview.account_id().as_bytes(),
        account_of(&stuck.first.seed)
            .account_id()
            .unwrap()
            .as_bytes()
    );
    let shown = format!("{preview}{preview:?}");
    assert!(!shown.contains(&hex(&stuck.key.serialize())));
    assert!(!shown.contains(&hex(preview.account_id().as_bytes())));
    assert!(!shown.contains(&stuck.first.seed));
}

#[tokio::test(flavor = "multi_thread")]
async fn give_up_revokes_the_stuck_key_and_removes_the_profile_only_after_the_served_list_shows_it()
{
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    let connector = FaultConnector::new(Fault::Forward);

    let exit = exit_via(&connector, &stuck, GateResult::PasswordVerified, preview)
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Removed(Removal::KeyRevoked));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    let list = served_list(&stuck.address, &stuck.first.seed).await;
    assert_eq!(list.version(), 3);
    assert!(
        list.devices().active_key(id(1)).is_some(),
        "the first device stays"
    );
    assert!(
        list.devices().active_key(id(2)).is_none(),
        "the stuck key is revoked in the list the node serves"
    );
    assert_no_profile_at(&stuck.directory);
}

#[tokio::test(flavor = "multi_thread")]
async fn activate_after_the_exit_takes_a_fresh_key_on_its_own_floor() {
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    exit_via(
        &FaultConnector::new(Fault::Forward),
        &stuck,
        GateResult::PasswordVerified,
        preview,
    )
    .await
    .unwrap();

    let recovered = activate(&stuck.address, &stuck.first.seed, &stuck.path())
        .await
        .unwrap();

    let list = served_list(&stuck.address, &stuck.first.seed).await;
    let new_id = (2..=4)
        .map(id)
        .find(|candidate| list.devices().active_key(*candidate).is_some())
        .expect("the new device is listed");
    let new_key = list.devices().active_key(new_id).unwrap();
    assert_ne!(new_key.serialize(), stuck.key.serialize(), "a fresh key");
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let fetched = directory_of(&stuck.address)
        .await
        .fetch_bundle(
            *account_of(&stuck.first.seed)
                .account_id()
                .unwrap()
                .as_bytes(),
            new_id.get(),
        )
        .await
        .expect("the node serves the new bundle");
    assert_eq!(
        fetched.bundle.version, 1,
        "the new key signs from its own floor, not above 2 001"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stuck_key_stays_revoked_after_the_exit() {
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    exit_via(
        &FaultConnector::new(Fault::Forward),
        &stuck,
        GateResult::PasswordVerified,
        preview,
    )
    .await
    .unwrap();

    // Another copy of the key (a restored backup) signs a bundle above the floor
    // and sends it: the node refuses a key that no served list shows active.
    let sender = support::TestSender::new();
    let refused = directory_of(&stuck.address)
        .await
        .publish_bundle(stuck.later_bundle.clone(), sender.permit())
        .await;

    assert!(
        matches!(
            refused,
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::DeviceNotActive,
                ..
            })
        ),
        "{refused:?}"
    );
    let list = served_list(&stuck.address, &stuck.first.seed).await;
    assert!(list.devices().active_key(id(2)).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_published_profile_is_not_stuck() {
    let scene = RecoveryScene::start().await;
    drop(
        activate(
            &scene.address,
            &scene.first.seed,
            &recovered_path(&scene.directory),
        )
        .await
        .unwrap(),
    );

    let error = begin_recovery_in(
        &Libp2pConnector,
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap()
    .preview_stuck_publication(&recovered_path(&scene.directory), PASSWORD.as_bytes())
    .err()
    .unwrap();

    assert!(
        matches!(error, RecoveryError::PublicationNotStuck),
        "{error}"
    );
    assert!(recovered_path(&scene.directory).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_gate_is_refused_before_open() {
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    let connector = FaultConnector::new(Fault::Forward);

    let error = exit_via(&connector, &stuck, GateResult::Refused, preview)
        .await
        .err()
        .unwrap();

    assert!(matches!(error, RecoveryError::GateRefused), "{error}");
    assert_eq!(connector.requests_sent(), 0);
    assert!(stuck.path().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_preview_of_another_profile_is_refused_and_signs_nothing() {
    let stuck = stuck_beyond_the_window().await;
    let other = stuck_beyond_the_window().await;
    let preview_of_another = other.preview().await;
    let connector = FaultConnector::new(Fault::Forward);

    let error = exit_via(
        &connector,
        &stuck,
        GateResult::PasswordVerified,
        preview_of_another,
    )
    .await
    .err()
    .unwrap();

    assert!(
        matches!(error, RecoveryError::PreviewForAnotherProfile),
        "{error}"
    );
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert!(stuck.path().exists());
    assert_eq!(
        served_list(&stuck.address, &stuck.first.seed)
            .await
            .version(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_honest_node_ends_the_exit_as_resumed_and_revokes_nothing() {
    let stuck = stopped_at_the_bundle_step().await;
    let preview = stuck.preview().await;
    let connector = FaultConnector::new(Fault::Forward);

    let exit = exit_via(&connector, &stuck, GateResult::PasswordVerified, preview)
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Resumed);
    assert_eq!(
        connector.list_publishes.load(Ordering::SeqCst),
        0,
        "the live resend was taken: nothing is revoked"
    );
    assert!(stuck.path().exists());
    let list = served_list(&stuck.address, &stuck.first.seed).await;
    assert_eq!(list.version(), 2);
    assert!(list.devices().active_key(id(2)).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lying_node_does_not_steer_the_exit() {
    let stuck = stopped_at_the_bundle_step().await;
    // A node that reports a floor it does not hold makes the refusal of the
    // resume, and the user reads the preview ...
    let lying = FaultConnector::new(Fault::BundleStaleAt(1 + 1_024 + 1));
    let error = resume_over(&lying, &stuck.address, &stuck.first.seed, &stuck.path())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::BeyondWindow,
                ..
            })
        ),
        "{error}"
    );
    let preview = stuck.preview().await;
    let honest = FaultConnector::new(Fault::Forward);

    // ... but the exit proves the refusal again, at the node of the kept
    // publication, and an honest node takes the resend.
    let exit = exit_via(&honest, &stuck, GateResult::PasswordVerified, preview)
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Resumed);
    assert_eq!(honest.list_publishes.load(Ordering::SeqCst), 0);
    assert!(stuck.path().exists());
    assert!(
        served_list(&stuck.address, &stuck.first.seed)
            .await
            .devices()
            .active_key(id(2))
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_fault_without_current_does_not_open_the_exit() {
    let stuck = stopped_at_the_bundle_step().await;
    let preview = stuck.preview().await;
    let connector = FaultConnector::new(Fault::BundleStaleWithoutCurrent);

    let error = exit_via(&connector, &stuck, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();

    assert!(
        matches!(
            error,
            RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::NoCurrentReported,
                ..
            })
        ),
        "{error}"
    );
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 0);
    assert!(stuck.path().exists());
    assert!(
        served_list(&stuck.address, &stuck.first.seed)
            .await
            .devices()
            .active_key(id(2))
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_give_up_answer_keeps_the_profile_and_the_next_call_settles() {
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    let losing = FaultConnector::new(Fault::LoseListAnswer);

    let first = exit_via(&losing, &stuck, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();

    assert!(matches!(first, RecoveryError::Sdk(_)), "{first}");
    assert_eq!(losing.list_publishes.load(Ordering::SeqCst), 1);
    assert!(
        stuck.path().exists(),
        "no list shows the key revoked to this device yet"
    );
    let preview = stuck.preview().await;
    let next = FaultConnector::new(Fault::Forward);

    let exit = exit_via(&next, &stuck, GateResult::PasswordVerified, preview)
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Removed(Removal::KeyRevoked));
    assert_eq!(
        next.list_publishes.load(Ordering::SeqCst),
        0,
        "the revoking list of the first call is not signed again"
    );
    assert_eq!(
        served_list(&stuck.address, &stuck.first.seed)
            .await
            .version(),
        3,
        "one revoking list, not two"
    );
    assert_no_profile_at(&stuck.directory);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_that_never_reached_a_node_is_ended_by_another_device() {
    let stuck = stuck_beyond_the_window().await;
    let preview = stuck.preview().await;
    // The exit keeps the revoking list, and the node refuses it without storing
    // it: no served list shows the key revoked, and the profile is kept.
    let losing = FaultConnector::new(Fault::InternalWithoutStoring);
    let first = exit_via(&losing, &stuck, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();
    assert!(matches!(first, RecoveryError::Sdk(_)), "{first}");
    assert!(stuck.path().exists());

    // The kept revocation is not signed again, and no served list shows it: the
    // call says so and keeps the profile, whatever the node serves.
    let preview = stuck.preview().await;
    let again = FaultConnector::new(Fault::Forward);
    let second = exit_via(&again, &stuck, GateResult::PasswordVerified, preview)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(second, RecoveryError::RevocationNotServed),
        "{second}"
    );
    assert_eq!(again.list_publishes.load(Ordering::SeqCst), 0);
    assert!(stuck.path().exists());
    let served = served_list(&stuck.address, &stuck.first.seed).await;
    assert!(
        served.devices().active_key(id(2)).is_some(),
        "the stuck key is still listed"
    );

    // Another device of the account revokes the key; the same call then removes
    // the profile.
    let mut devices = served.devices().clone();
    devices.revoke(&stuck.key).unwrap();
    publish_list(
        &stuck.address,
        &stuck.first.seed,
        served.version() + 1,
        &devices,
    )
    .await;
    let preview = stuck.preview().await;
    let third = FaultConnector::new(Fault::Forward);

    let exit = exit_via(&third, &stuck, GateResult::PasswordVerified, preview)
        .await
        .unwrap();

    assert_eq!(exit, StuckExit::Removed(Removal::KeyRevoked));
    assert_eq!(third.list_publishes.load(Ordering::SeqCst), 0);
    assert_no_profile_at(&stuck.directory);
}
