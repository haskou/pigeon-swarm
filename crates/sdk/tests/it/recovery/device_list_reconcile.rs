// SPDX-License-Identifier: AGPL-3.0-only
//! The owner device publishes the merged `DeviceList` v+1 (ADR 0014 section 5,
//! follow-up F6; card PS-593): the `sdk` against the real `pigeon-node` binary
//! over TCP on the loopback address. The seed, the records, the signatures, the
//! profile (Argon2id at the test cost of ADR 0002 section 2.3, amendment
//! 2026-11-10) and the node's checks (the floor, the stale rule, the revival
//! rule) are the real ones. Other devices of the
//! account, and the relays that deliver their lists, are played by signing
//! `DeviceList`s with the account's keys, which is what any device that holds
//! the seed can do.
//!
//! A module of the `recovery` test binary: that binary is in the `nested-cargo`
//! group of `.config/nextest.toml` (it builds `pigeon-node` with a nested
//! cargo), and a binary of its own would need a line there.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::support::displayed_seed::{confirm_new_identity, new_seed_texts};
use super::support::node_process::NodeProcess;
use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceIdentity, Libp2pConnector, PublishRequest, ReconcileError, Reconciled,
    directory::DirectoryClient,
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode},
    recovery::MAX_LISTING_ATTEMPTS,
};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "device list reconcile test password";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn fresh_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A node that takes the records of new identities of the network the tests
/// serve.
fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
    ]);
    let address = node.address();
    (node, address)
}

/// The owner device: the first device of an account, created and published the
/// way F01 does, with the account's keys at hand to play its other devices.
struct Owner {
    identity: DeviceIdentity,
    seed: String,
    account: Account,
    doc: VerifiedIdentityDoc,
    /// The `DeviceList` v1 the device published: the device itself, alone.
    first: DeviceSet,
    _directory: tempfile::TempDir,
}

impl Owner {
    async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let seed = seed.canonical;
        let directory = tempfile::tempdir().unwrap();
        let identity = confirmed
            .open_profile_in(
                &directory.path().join("owner.db"),
                PASSWORD.as_bytes(),
                super::support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 2,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        let records = identity.published_records().unwrap().unwrap();
        Self {
            account: Account::from_seed_bytes(seed.as_bytes(), RegistrationId::generate()).unwrap(),
            doc: records.identity_doc().clone(),
            first: records.device_list().devices().clone(),
            identity,
            seed,
            _directory: directory,
        }
    }

    /// `devices` signed as `DeviceList` `version` by the account's keys.
    fn signed(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        sign_with(&self.account, version, devices)
    }

    /// The `DeviceList` the node serves, verified, as a holder of the seed
    /// reads it with no profile (the exit of a recovery).
    async fn served(&self, address: &str) -> VerifiedDeviceList {
        let bytes = directory_of(address)
            .await
            .fetch_device_list(*self.account.account_id().unwrap().as_bytes())
            .await
            .unwrap()
            .for_recovery(
                &crate::support::test_seed::from_provisioning(self.seed.as_bytes()).unwrap(),
            )
            .unwrap();
        VerifiedDeviceList::verify(&bytes, self.doc.keys(), None).unwrap()
    }

    /// Publishes `devices` at `version` as another device of the account.
    async fn publish_as_other_device(&self, address: &str, version: u64, devices: &DeviceSet) {
        directory_of(address)
            .await
            .publish_record(
                RecordKind::DeviceList,
                self.signed(version, devices),
                crate::support::TestSender::new().permit(),
            )
            .await
            .unwrap();
    }
}

fn sign_with(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    crate::support::signed_device_list(account, version, devices)
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// `base` with `key` listed under `device_id`.
fn with(base: &DeviceSet, device_id: u8, key: &DeviceAuthPublicKey) -> DeviceSet {
    let mut devices = base.clone();
    devices.add(id(device_id), *key).unwrap();
    devices
}

/// `devices` with `key` revoked.
fn revoking(devices: &DeviceSet, key: &DeviceAuthPublicKey) -> DeviceSet {
    let mut revoked = devices.clone();
    revoked.revoke(key).unwrap();
    revoked
}

/// What a test does to the request of the device before it reaches the node.
enum Interference {
    /// Nothing: the request goes through.
    None,
    /// Another device of the account publishes this record first.
    PublishFirst(Vec<u8>),
    /// The node answers this and never sees the request.
    Answer(DirectoryResponse),
}

type Interfere = Box<dyn FnMut(usize, &[u8]) -> Interference + Send>;

/// A connection to the real node that counts the `DeviceList` publications of
/// the device under test and lets a test interfere with each one, given its
/// number (from 1) and its bytes.
struct Interfering<N: DirectoryNode> {
    inner: N,
    publishes: Arc<AtomicUsize>,
    interfere: Interfere,
}

impl<N: DirectoryNode> DirectoryNode for Interfering<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &pigeon_sdk::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        if let DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record,
        } = &request
        {
            let number = self.publishes.fetch_add(1, Ordering::SeqCst) + 1;
            match (self.interfere)(number, record) {
                Interference::None => {}
                Interference::PublishFirst(other) => {
                    let response = self
                        .inner
                        .request(
                            DirectoryRequest::PublishRecord {
                                kind: RecordKind::DeviceList,
                                record: other,
                            },
                            via,
                        )
                        .await?;
                    assert!(
                        matches!(response, DirectoryResponse::PublishRecord { .. }),
                        "the node refused the list of the other device: {response:?}"
                    );
                }
                Interference::Answer(response) => return Ok(response),
            }
        }
        self.inner.request(request, via).await
    }
}

/// A connection to `address` through which `interfere` sees every publication,
/// and the counter of those publications.
async fn interfering(
    address: &str,
    interfere: impl FnMut(usize, &[u8]) -> Interference + Send + 'static,
) -> (
    DirectoryClient<Interfering<<Libp2pConnector as DirectoryConnector>::Node>>,
    Arc<AtomicUsize>,
) {
    let publishes = Arc::new(AtomicUsize::new(0));
    let node = Interfering {
        inner: Libp2pConnector.connect_directory(address).await.unwrap(),
        publishes: Arc::clone(&publishes),
        interfere: Box::new(interfere),
    };
    (DirectoryClient::new(node), publishes)
}

/// A connection that never interferes.
async fn counting(
    address: &str,
) -> (
    DirectoryClient<Interfering<<Libp2pConnector as DirectoryConnector>::Node>>,
    Arc<AtomicUsize>,
) {
    interfering(address, |_, _| Interference::None).await
}

/// The version, whether the node took a list of this call, and the lists left out.
fn summary(outcome: Reconciled) -> (u64, bool, usize) {
    (outcome.version, outcome.published, outcome.ignored_lists)
}

fn status_of(list: &VerifiedDeviceList, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
    list.devices().status(key)
}

/// The served list v2 lists `listed` next to the owner; the owner holds a list
/// below it (version 1) that revokes `listed`, and one above it (version 5)
/// that lists `listed` and `added`. The arrival order of the two is the
/// parameter.
async fn missing_tombstone_in_order(reversed: bool) {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let added = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    let revoking_list = owner.signed(1, &revoking(&served_devices, &listed));
    let reviving_list = owner.signed(5, &with(&served_devices, 3, &added));
    let mut received: Vec<&[u8]> = vec![&revoking_list, &reviving_list];
    if reversed {
        received.reverse();
    }

    let (mut directory, publishes) = counting(&address).await;
    let outcome = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &received,
        )
        .await
        .unwrap();

    assert_eq!(summary(outcome), (6, true, 0));
    assert_eq!(publishes.load(Ordering::SeqCst), 1);
    let served = owner.served(&address).await;
    assert_eq!(served.version(), 6);
    assert_eq!(
        status_of(&served, &listed),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        status_of(&served, &added),
        Some(DeviceStatus::Active(id(3)))
    );
    // Merged once: the next call finds the join served and sends nothing.
    let again = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &received,
        )
        .await
        .unwrap();
    assert_eq!(summary(again), (6, false, 0));
    assert_eq!(publishes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_tombstone_the_served_list_lacks_is_published_in_v_plus_1_and_no_key_comes_back_when_the_revoking_list_arrives_first()
 {
    missing_tombstone_in_order(false).await;
}

#[tokio::test]
async fn a_tombstone_the_served_list_lacks_is_published_in_v_plus_1_and_no_key_comes_back_when_the_reviving_list_arrives_first()
 {
    missing_tombstone_in_order(true).await;
}

#[tokio::test]
async fn a_single_tombstone_the_served_list_lacks_is_published_alone_in_v_plus_1() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    let revoking_list = owner.signed(1, &revoking(&served_devices, &listed));

    let (mut directory, publishes) = counting(&address).await;
    let outcome = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&revoking_list],
        )
        .await
        .unwrap();

    assert_eq!(summary(outcome), (3, true, 0));
    assert_eq!(publishes.load(Ordering::SeqCst), 1);
    let served = owner.served(&address).await;
    assert_eq!(served.version(), 3);
    assert_eq!(
        status_of(&served, &listed),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        served.devices().active().len(),
        1,
        "only the owner device stays active"
    );
}

#[tokio::test]
async fn a_stale_answer_to_the_list_of_the_owner_is_followed_by_one_merged_v_plus_1() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let added = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    // The owner learned of a revocation (version 1, below the floor of 2).
    let revoking_list = owner.signed(1, &revoking(&served_devices, &listed));
    // Between the owner's fetch and its publication another device publishes
    // version 3, which lists `listed` and adds a device: the owner's version 3
    // is then a fork at the floor, answered `STALE`.
    let competing = owner.signed(3, &with(&served_devices, 3, &added));
    let mut competing = Some(competing);
    let (mut directory, publishes) = interfering(&address, move |_, _| {
        competing
            .take()
            .map_or(Interference::None, Interference::PublishFirst)
    })
    .await;

    let outcome = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&revoking_list],
        )
        .await
        .unwrap();

    assert_eq!(summary(outcome), (4, true, 0));
    assert_eq!(
        publishes.load(Ordering::SeqCst),
        2,
        "the refused one and the merge"
    );
    let served = owner.served(&address).await;
    assert_eq!(served.version(), 4);
    assert_eq!(
        status_of(&served, &listed),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        status_of(&served, &added),
        Some(DeviceStatus::Active(id(3)))
    );
}

#[tokio::test]
async fn a_conflict_answer_to_the_list_of_the_owner_is_followed_by_one_merged_v_plus_1() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let added = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    // A list from a relay (version 4) adds a device and lists `listed`: the
    // owner signs version 5 from it, which lists `listed` as well.
    let relayed = owner.signed(4, &with(&served_devices, 3, &added));
    // Meanwhile another device revokes `listed` in version 3: the owner's
    // version 5 would bring it back, which is `CONFLICT`.
    let revocation = owner.signed(3, &revoking(&served_devices, &listed));
    let mut revocation = Some(revocation);
    let (mut directory, publishes) = interfering(&address, move |_, _| {
        revocation
            .take()
            .map_or(Interference::None, Interference::PublishFirst)
    })
    .await;

    let outcome = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&relayed],
        )
        .await
        .unwrap();

    assert_eq!(summary(outcome), (6, true, 0));
    assert_eq!(
        publishes.load(Ordering::SeqCst),
        2,
        "the refused one and the merge"
    );
    let served = owner.served(&address).await;
    assert_eq!(served.version(), 6);
    assert_eq!(
        status_of(&served, &listed),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(
        status_of(&served, &added),
        Some(DeviceStatus::Active(id(3)))
    );
}

#[tokio::test]
async fn a_list_that_does_not_verify_teaches_nothing_and_publishes_nothing() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    let revoking = revoking(&served_devices, &listed);
    // Signed by the keys of another account.
    let stranger_seed = new_seed_texts().canonical;
    let stranger =
        Account::from_seed_bytes(stranger_seed.as_bytes(), RegistrationId::generate()).unwrap();
    let foreign = sign_with(&stranger, 1, &revoking);
    // The right signer, one byte of the post-quantum signature flipped.
    let mut damaged = owner.signed(1, &revoking);
    let last = damaged.len() - 1;
    damaged[last] ^= 0x01;
    let not_a_list = [0_u8; 7];

    let (mut directory, publishes) = counting(&address).await;
    let outcome = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&foreign, &damaged, &not_a_list],
        )
        .await
        .unwrap();

    assert_eq!(summary(outcome), (2, false, 3));
    assert_eq!(publishes.load(Ordering::SeqCst), 0);
    let served = owner.served(&address).await;
    assert_eq!(served.version(), 2);
    assert_eq!(
        status_of(&served, &listed),
        Some(DeviceStatus::Active(id(2)))
    );
}

#[tokio::test]
async fn a_second_owner_device_that_wins_every_race_stops_the_owner_after_the_bound() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let served_devices = with(&owner.first, 2, &fresh_key());
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    // The owner holds a list (version 1) that lists a device the other one
    // never lists: the join always differs from what the other one publishes.
    let unwanted = fresh_key();
    let relayed = owner.signed(1, &with(&served_devices, 3, &unwanted));
    // Before each publication of the owner the other device publishes the same
    // version, lists a new device and not `unwanted`.
    let racing_account =
        Account::from_seed_bytes(owner.seed.as_bytes(), RegistrationId::generate()).unwrap();
    let mut other_devices = served_devices.clone();
    let mut next_id = 10_u8;
    let (mut directory, publishes) = interfering(&address, move |number, _| {
        // The floor is 2 and each round raises it by one.
        let version = 2 + u64::try_from(number).unwrap();
        other_devices = with(&other_devices, next_id, &fresh_key());
        next_id += 1;
        Interference::PublishFirst(sign_with(&racing_account, version, &other_devices))
    })
    .await;

    let error = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&relayed],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, ReconcileError::VersionFloorNotReached),
        "{error:?}"
    );
    assert_eq!(publishes.load(Ordering::SeqCst), MAX_LISTING_ATTEMPTS);
    let served = owner.served(&address).await;
    assert_eq!(
        served.version(),
        2 + u64::try_from(MAX_LISTING_ATTEMPTS).unwrap(),
        "the other device published once per attempt and the owner never"
    );
}

#[tokio::test]
async fn a_conflict_the_served_list_does_not_explain_ends_after_one_publication() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    let revoking_list = owner.signed(1, &revoking(&served_devices, &listed));
    let (mut directory, publishes) = interfering(&address, |_, _| {
        Interference::Answer(DirectoryResponse::error(ErrorCode::Conflict))
    })
    .await;

    let error = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&revoking_list],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, ReconcileError::ConflictNotResolved),
        "{error:?}"
    );
    assert_eq!(publishes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_stale_answer_that_reports_a_floor_no_served_list_shows_ends_after_one_publication() {
    let (_node, address) = node();
    let owner = Owner::published_at(&address).await;
    let listed = fresh_key();
    let served_devices = with(&owner.first, 2, &listed);
    owner
        .publish_as_other_device(&address, 2, &served_devices)
        .await;
    let revoking_list = owner.signed(1, &revoking(&served_devices, &listed));
    let (mut directory, publishes) = interfering(&address, |_, _| {
        Interference::Answer(DirectoryResponse::stale(u64::MAX - 1))
    })
    .await;

    let error = owner
        .identity
        .reconcile_device_list(
            owner.identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[&revoking_list],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, ReconcileError::StaleNotConfirmed),
        "{error:?}"
    );
    assert_eq!(publishes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_device_that_published_nothing_has_no_list_to_merge() {
    let (_node, address) = node();
    let (confirmed, _) = confirm_new_identity();
    let directory_path = tempfile::tempdir().unwrap();
    let identity = confirmed
        .open_profile_in(
            &directory_path.path().join("owner.db"),
            PASSWORD.as_bytes(),
            super::support::test_cost_environment(),
        )
        .unwrap();

    let (mut directory, publishes) = counting(&address).await;
    let error = identity
        .reconcile_device_list(
            identity.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[],
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, ReconcileError::NoPublishedRecords),
        "{error:?}"
    );
    assert_eq!(publishes.load(Ordering::SeqCst), 0);
}
