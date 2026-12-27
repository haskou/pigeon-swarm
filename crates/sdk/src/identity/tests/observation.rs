// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice on the paths of an identity (ADR 0027 sections 2.2
//! and 2.6): account creation writes the baseline, and the lists
//! a reconcile receives or fetches are observed before it joins and signs
//! them. Real seeds, keys and signatures; only the directory is a double.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        RecordSigner,
        device_list::{
            DeviceSet,
            observation::{intended::ListIntent, observed_set::ObservedKeyState},
        },
    },
};
use pigeon_proto::directory::{DirectoryResponse, ErrorCode as DirectoryErrorCode, RecordKind};

use crate::{
    profile::{UserAuthorization, own_observation::OwnDeviceNoticeKind},
    test_support::signing::{checkpoint_list, live},
};

use super::{Created, DirectoryClient, MemoryDirectory, ScriptedNode, TestClock, created_identity};
use crate::test_support::seed::publish_request;

/// Signs `DeviceList` bytes for the account of `created`, as another device of
/// the account would. Every key is first listed at version 1, as in the list
/// this account published first, so each key keeps one `added_at` in every
/// list of a test (spec section 3.10.4 point 7.3: a writer copies it).
fn list_with(created: &Created, version: u64, others: &[(u8, DeviceAuthPublicKey)]) -> Vec<u8> {
    let seed = crate::test_support::seed::from_provisioning(created.seed.as_bytes()).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let own = created.identity.profile.signer().public_key().unwrap();
    let mut entries = vec![live(created.identity.profile.device_id().get(), own, 1)];
    entries.extend(others.iter().map(|(id, key)| live(*id, *key, 1)));
    checkpoint_list(&identity, &identity_pq, version, 0, 0, &entries)
}

fn new_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

async fn published() -> (Created, DirectoryClient<MemoryDirectory>) {
    let mut created = created_identity();
    let mut directory = DirectoryClient::new(MemoryDirectory::default());
    created
        .identity
        .publish_through(&mut directory, &publish_request(1), &TestClock)
        .await
        .unwrap();
    (created, directory)
}

#[tokio::test]
async fn account_creation_writes_the_baseline_with_the_first_list_and_raises_nothing() {
    let (created, _directory) = published().await;
    let account_id = created.identity.account.account_id().unwrap();

    let observed = created
        .identity
        .profile
        .observed_device_set(&account_id)
        .unwrap();

    assert_eq!(observed.len(), 1);
    assert_eq!(
        created
            .identity
            .profile
            .pending_own_device_notices()
            .unwrap(),
        []
    );
}

#[tokio::test]
async fn a_reconcile_input_raises_the_notice_once_and_the_join_it_signs_is_not_absorbed_silently() {
    let (created, mut directory) = published().await;
    let other = new_key();
    let received = list_with(&created, 2, &[(2, other)]);

    let reconciled = created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&received],
        )
        .await
        .unwrap();

    assert!(
        reconciled.published,
        "the join lists the key and was published"
    );
    let pending = created
        .identity
        .profile
        .pending_own_device_notices()
        .unwrap();
    assert_eq!(pending.len(), 1, "once: the input, not the kept join again");
    assert_eq!(pending[0].notice().kind(), OwnDeviceNoticeKind::DeviceAdded);
    assert_eq!(
        pending[0].notice().key().map(|(_, key)| key),
        Some(SdkDeviceAuthPublicKey::from_crypto(other))
    );
}

/// Reconcile's signer records the failure-rule tombstone of an
/// offered key as the join's one intended change, so the revocation raises
/// nothing; the earlier A9 keep is played with its own intended listing.
#[tokio::test]
async fn reconcile_after_a_linking_that_did_not_settle_revokes_the_offered_key_and_raises_nothing()
{
    let (created, mut directory) = published().await;
    let profile = &created.identity.profile;
    let account_id = created.identity.account.account_id().unwrap();
    let held = profile
        .published_records_crypto(&account_id)
        .unwrap()
        .unwrap();
    let offered = new_key();
    let mut devices = held.device_list_crypto().devices().clone();
    devices.add(DeviceId::new(2).unwrap(), offered).unwrap();
    let seed = crate::test_support::seed::from_provisioning(created.seed.as_bytes()).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let offering = crate::test_support::signing::device_list_with_intent(
        &signer,
        2,
        &devices,
        &ListIntent {
            listed: Some(&offered),
            revoked: &[],
        },
    )
    .unwrap();
    profile
        .keep_offered_records(
            &account_id,
            held.identity_doc_bytes(),
            offering,
            &crate::linking::OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(offered)),
        )
        .unwrap();

    let reconciled = created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[],
        )
        .await
        .unwrap();

    assert!(reconciled.published, "the join revokes the offered key");
    assert_eq!(profile.pending_own_device_notices().unwrap(), []);
    let observed = profile.observed_device_set(&account_id).unwrap();
    assert_eq!(
        observed.status(&offered).map(|(_, state)| state),
        Some(ObservedKeyState::Revoked)
    );
}

#[tokio::test]
async fn a_list_the_node_serves_is_observed_when_reconcile_fetches_it() {
    let (created, mut directory) = published().await;
    let other = new_key();
    directory
        .publish_record_proto(
            RecordKind::DeviceList,
            list_with(&created, 2, &[(2, other)]),
            crate::port::SendPermit::for_test(),
        )
        .await
        .unwrap();

    created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[],
        )
        .await
        .unwrap();

    let pending = created
        .identity
        .profile
        .pending_own_device_notices()
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].notice().kind(), OwnDeviceNoticeKind::DeviceAdded);
}

#[tokio::test]
async fn a_list_that_does_not_verify_is_ignored_by_reconcile_and_raises_nothing() {
    let (created, mut directory) = published().await;
    let mut received = list_with(&created, 2, &[(2, new_key())]);
    let last = received.len() - 1;
    received[last] ^= 1;

    let reconciled = created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&received],
        )
        .await
        .unwrap();

    assert_eq!(reconciled.ignored_lists, 1);
    assert_eq!(
        created
            .identity
            .profile
            .pending_own_device_notices()
            .unwrap(),
        []
    );
}

/// Whether `created` holds a pending `DeviceAdded` notice for `key`.
fn device_added_is_pending(created: &Created, key: &DeviceAuthPublicKey) -> bool {
    created
        .identity
        .profile
        .pending_own_device_notices()
        .unwrap()
        .iter()
        .any(|notice| {
            notice.notice().kind() == OwnDeviceNoticeKind::DeviceAdded
                && notice.notice().key().map(|(_, listed)| listed)
                    == Some(SdkDeviceAuthPublicKey::from_crypto(*key))
        })
}

#[tokio::test]
async fn the_list_a_node_serves_after_a_stale_refusal_raises_its_notice() {
    let (created, _published_to) = published().await;
    let (received_key, served_key) = (new_key(), new_key());
    let received = list_with(&created, 2, &[(2, received_key)]);
    // The node serves the first list, refuses the join with `STALE`, and then
    // serves a list another device published meanwhile, with a key this device
    // has never seen.
    let mut directory = DirectoryClient::new(ScriptedNode::answering(vec![
        DirectoryResponse::FetchRecord {
            record: list_with(&created, 1, &[]),
        },
        DirectoryResponse::error(DirectoryErrorCode::Stale),
        DirectoryResponse::FetchRecord {
            record: list_with(&created, 4, &[(2, received_key), (3, served_key)]),
        },
    ]));

    created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&received],
        )
        .await
        .unwrap();

    assert!(device_added_is_pending(&created, &received_key));
    assert!(
        device_added_is_pending(&created, &served_key),
        "the list served after STALE is observed before it is joined"
    );
}

#[tokio::test]
async fn a_list_older_than_the_held_one_with_a_key_never_seen_raises_its_notice() {
    let (created, mut directory) = published().await;
    let newer_key = new_key();
    created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&list_with(&created, 5, &[(2, newer_key)])],
        )
        .await
        .unwrap();
    let older_key = new_key();
    // Version 3 is below the version 6 this device just published.
    let older = list_with(&created, 3, &[(3, older_key)]);

    created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&older],
        )
        .await
        .unwrap();

    assert!(device_added_is_pending(&created, &newer_key));
    assert!(
        device_added_is_pending(&created, &older_key),
        "a stale list is observed like any other"
    );
}

#[tokio::test]
async fn a_removed_device_observes_the_list_that_removed_it_and_then_signs_and_publishes_nothing() {
    let (mut created, mut directory) = published().await;
    let seed = crate::test_support::seed::from_provisioning(created.seed.as_bytes()).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let own = created.identity.profile.signer().public_key().unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(created.identity.profile.device_id().to_crypto(), own)
        .unwrap();
    devices.add(DeviceId::new(2).unwrap(), new_key()).unwrap();
    devices.revoke(&own).unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let removing = crate::test_support::signing::device_list(&signer, 2, &devices).unwrap();

    let reconciled = created
        .identity
        .profile
        .reconcile_device_list(
            UserAuthorization::for_test(&created.identity.account),
            &mut directory,
            &[&removing],
        )
        .await;

    assert!(matches!(
        reconciled,
        Err(crate::identity::ReconcileError::Sdk(
            crate::error::SdkError::OwnDeviceRemoved
        ))
    ));
    let pending = created
        .identity
        .profile
        .pending_own_device_notices()
        .unwrap();
    assert!(
        pending
            .iter()
            .any(|notice| notice.notice().kind() == OwnDeviceNoticeKind::ThisDeviceRemoved)
    );
    let mut quiet = DirectoryClient::new(ScriptedNode::answering(Vec::new()));
    let republished = created
        .identity
        .publish_through(&mut quiet, &publish_request(1), &TestClock)
        .await;
    // The identity already holds the private prekeys of its first publication, which the room
    // check refuses before the profile reaches the removal; the removal itself is refused
    // first when nothing is held (`removed.rs`).
    assert!(matches!(
        republished,
        Err(crate::error::SdkError::Store(crate::error::StoreCause(
            pigeon_store::error::StoreError::Prekey(
                pigeon_store::error::PrekeyError::PrivatePrekeysAlreadyHeld
            )
        )))
    ));
    assert!(quiet.into_node().requests.is_empty(), "nothing was sent");
}
