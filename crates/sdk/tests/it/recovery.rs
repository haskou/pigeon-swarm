// SPDX-License-Identifier: AGPL-3.0-only
//! Recovering an identity on a new device with the seed, on the real wire (flow
//! F08, identity part; PS-026): the `sdk` against the real `pigeon-node` binary
//! over TCP on the loopback address. The seed, the records, the signatures, the
//! profile (Argon2id at the test cost of ADR 0002 section 2.3, amendment
//! 2026-11-10: the subject is the recovery, not the cost) and the node's checks
//! are the real ones. The race of two activations and the canary of the default
//! entries stay at the product cost (holder SL-HOLD-DOUBLES, R-REAL 1 and 6).
//! A second device of the same account is played by signing a `DeviceList`
//! with the account's keys, which is what any device that holds the seed can
//! do.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::{
    collections::VecDeque,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    device_bundle::VerifiedDeviceBundle,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceIdentity, Libp2pConnector, Profile, ProfileError, PublishRequest, RecoveryError,
    begin_recovery,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::{SdkError, TransportError},
    new_device_draft::DraftEnvironment,
    port::{DirectoryConnector, DirectoryNode, ViaClient},
    recovery::{MAX_LISTING_ATTEMPTS, begin_recovery_in},
};
use support::displayed_seed::{SeedTexts, confirm_new_identity, new_seed_texts};
use support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "recovery test password";
const PREKEYS: usize = 5;
/// The request rate and burst of the node of these tests, per source prefix
/// (see [`node`]).
const REQUESTS_PER_SECOND: &str = "200";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// A node that takes new identities of the network the tests serve.
///
/// It serves [`REQUESTS_PER_SECOND`] requests a second to one connection, with
/// a burst of as many (`--requests-per-second`, `--request-burst`, spec section
/// 4.5). The node drops, unanswered, every request of a connection over its
/// bucket (default 10 a second, burst 20), and a connection that closes keeps
/// its bucket parked under its source prefix until the bucket is full again,
/// so the next connection of that prefix takes it over as it was spent; every
/// connection of a test comes from the one loopback prefix. At the test cost a
/// recovery and its checks send their requests faster than the default bucket
/// refills (the `restored_beyond_window` tests met unanswered requests at the
/// default), so the limit is raised; no test of this module is about the
/// limiter, which has its own tests in `pigeon-node`.
fn node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        NETWORK_HEX,
        "--requests-per-second",
        REQUESTS_PER_SECOND,
        "--request-burst",
        REQUESTS_PER_SECOND,
    ]);
    let address = node.address();
    (node, address)
}

/// The account's first device, created and published the way F01 does.
struct FirstDevice {
    /// The seed as the account's records are signed under it: 64 characters.
    seed: String,
    /// The seed as the user saw it on creation: 80 characters with check letters.
    checked_seed: String,
    identity: DeviceIdentity,
    directory: tempfile::TempDir,
}

async fn first_device(address: &str) -> FirstDevice {
    first_device_in(address, support::test_cost_environment()).await
}

/// As `first_device`, with its profile in `environment`: the race of
/// `resume::race::two_activations_on_one_path_leave_one_profile_and_the_loser_removes_nothing`
/// keeps every profile at the product cost (holder SL-HOLD-DOUBLES, R-REAL 6).
async fn first_device_in(address: &str, environment: DraftEnvironment) -> FirstDevice {
    let (confirmed, SeedTexts { checked, canonical }) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let identity = {
        confirmed
            .open_profile_in(
                &directory.path().join("first.db"),
                PASSWORD.as_bytes(),
                environment,
            )
            .unwrap()
    };
    identity
        .publish(
            &Libp2pConnector,
            &PublishRequest {
                node_address: address.to_owned(),
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: PREKEYS,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    FirstDevice {
        seed: canonical,
        checked_seed: checked,
        identity,
        directory,
    }
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// The account of `seed` as a device that is not the one under test.
fn account_of(seed: &str) -> Account {
    Account::from_seed_bytes(seed.as_bytes(), RegistrationId::generate()).unwrap()
}

/// The seed of an account that reads the records of these tests as a
/// stranger: its own list is never read as a contact's, so it is none of the
/// accounts asked.
const READER_SEED: &str = "readerreaderreaderreaderreaderreaderreaderreaderreaderreader0123";

/// The account that resolves the devices of these tests as a peer.
fn reader() -> OwnAccount {
    OwnAccount::of_account(&account_of(READER_SEED)).unwrap()
}

/// Device `device` of `account_id` as a stranger resolves it from the node at
/// `address`, through the public verifiers and in their order (ADR 0014
/// sections 2.5 to 2.7): the `IdentityDoc` of the account, the `DeviceList`
/// under its keys, the active holder of the id in that list, and last the
/// bundle, verified for that holder. It spends a one-time prekey.
async fn resolved_device(
    address: &str,
    account_id: &AccountId,
    device: DeviceId,
) -> VerifiedDeviceBundle {
    let mut directory = directory_of(address).await;
    let account = *account_id.as_bytes();
    let doc_bytes = directory
        .fetch_record(FetchKind::IdentityDoc, account)
        .await
        .unwrap();
    let doc = VerifiedIdentityDoc::verify(&doc_bytes, account_id, None, None).unwrap();
    let list_bytes = directory
        .fetch_device_list(account)
        .await
        .unwrap()
        .of_contact(&reader())
        .unwrap();
    let list = VerifiedDeviceList::verify(&list_bytes, doc.keys(), None).unwrap();
    let holder = list.active_device(device).unwrap();
    let fetched = directory.fetch_bundle(account, device.get()).await.unwrap();
    VerifiedDeviceBundle::verify(&fetched.bundle, doc.keys(), &holder).unwrap()
}

/// Signs a `DeviceList` of the account of `seed` at `version` with `devices`
/// and publishes it, as a device that holds the seed does.
async fn publish_list(address: &str, seed: &str, version: u64, devices: &DeviceSet) {
    let account = account_of(seed);
    let bytes = support::signed_device_list(&account, version, devices);
    let sender = support::TestSender::new();
    directory_of(address)
        .await
        .publish_record(RecordKind::DeviceList, bytes, sender.permit())
        .await
        .unwrap();
}

fn sibling_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The `DeviceList` the node serves for the account of `seed`, verified, as a
/// holder of the seed reads it with no profile (the exit of a recovery).
async fn served_list(address: &str, seed: &str) -> VerifiedDeviceList {
    let account = account_of(seed);
    let account_id = account.account_id().unwrap();
    let mut directory = directory_of(address).await;
    let doc_bytes = directory
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
        .unwrap();
    let doc = VerifiedIdentityDoc::verify(&doc_bytes, &account_id, None, None).unwrap();
    let list_bytes = directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .for_recovery(&crate::support::test_seed::from_provisioning(seed.as_bytes()).unwrap())
        .unwrap();
    VerifiedDeviceList::verify(&list_bytes, doc.keys(), None).unwrap()
}

fn recovered_path(directory: &tempfile::TempDir) -> std::path::PathBuf {
    directory.path().join("recovered.db")
}

async fn activate(
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<pigeon_sdk::Recovered, RecoveryError> {
    activate_via(&Libp2pConnector, address, seed, path).await
}

/// As `activate`, over `connector` for the activation (the account is always
/// found over the real connector).
async fn activate_via<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<pigeon_sdk::Recovered, RecoveryError> {
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?;
    candidate
        .activate(connector, path, PASSWORD.as_bytes(), PREKEYS, &SystemClock)
        .await
}

/// What a node that fails in one way does on the connection of the
/// activation; everything else it forwards to the real node.
#[derive(Clone)]
enum Fault {
    /// Nothing fails: the connection only counts what is sent through it.
    Forward,
    /// The connection cannot be opened.
    RefuseConnection,
    /// The `DeviceList` is refused as a conflict.
    Conflict,
    /// The `DeviceList` is refused as `STALE` reporting this version each
    /// time, while the node serves the list it really holds.
    StaleAt(u64),
    /// The `DeviceList` is refused as `STALE` and the node then serves no list.
    StaleWithoutList,
    /// A node that holds a newer list each time the `DeviceList` is published:
    /// it answers `STALE` with the version of the next of these signed lists
    /// (version, bytes) and serves that list when it is fetched, as a real
    /// node does.
    StaleServing(Vec<(u64, Vec<u8>)>),
    /// As `StaleServing` for the lists it holds, and every `DeviceList` publish
    /// after them is forwarded to the real node.
    StaleServingThenForward(Vec<(u64, Vec<u8>)>),
    /// The node serves no `DeviceList` when one is fetched.
    NoListServed,
    /// The `DeviceList` reaches the node, whose answer is lost on the wire.
    LoseListAnswer,
    /// The node takes the `DeviceList` and serves other bytes for it.
    ServeOtherListBack,
    /// The node takes the `DeviceList` and refuses the bundle.
    RefuseBundle,
    /// The bundle reaches the node, whose answer is lost on the wire.
    LoseBundleAnswer,
    /// The batch never reaches the node: the request is lost on the wire.
    LoseBatchRequest,
    /// The batch reaches the node, whose answer is lost on the wire.
    LoseBatchAnswer,
    /// The node answers `STALE` to every bundle, reporting this floor, and the
    /// bundle never reaches the real node (a node whose floor is not the one the
    /// device signed under).
    BundleStaleAt(u64),
    /// As `BundleStaleAt`, for every batch of one-time prekeys.
    BatchStaleAt(u64),
    /// As `BundleStaleAt` for the first bundle only; every later request is
    /// forwarded to the real node (a node that purged the bundle of this key
    /// once and holds a floor of it).
    BundleStaleOnceAt(u64),
    /// The node answers `STALE` to every bundle and reports no floor, which only
    /// a faulty node does.
    BundleStaleWithoutCurrent,
    /// The node refuses the `DeviceList` as `INTERNAL` without storing it.
    InternalWithoutStoring,
    /// The node takes the `DeviceList` and then answers `INTERNAL`: a failure
    /// after the store, which the device cannot tell from the one before it.
    InternalAfterStoring,
}

/// Opens connections that carry out `fault`; `stale_answers` counts the `STALE`
/// answers it gave, `list_publishes` the `DeviceList` publications it saw,
/// `requests` every request that went through and `published` the bundles and
/// the batches that left the device, as sent (a fault may stop them on the way).
struct FaultConnector {
    fault: Fault,
    stale_answers: Arc<AtomicUsize>,
    list_publishes: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    published: Arc<Mutex<Vec<DirectoryRequest>>>,
}

impl FaultConnector {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            stale_answers: Arc::new(AtomicUsize::new(0)),
            list_publishes: Arc::new(AtomicUsize::new(0)),
            requests: Arc::new(AtomicUsize::new(0)),
            published: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn requests_sent(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// The `PublishBundle` requests that left the device, in order.
    fn bundles_sent(&self) -> Vec<DirectoryRequest> {
        self.published_matching(|request| matches!(request, DirectoryRequest::PublishBundle(_)))
    }

    /// The `PublishPrekeys` requests that left the device, in order.
    fn batches_sent(&self) -> Vec<DirectoryRequest> {
        self.published_matching(|request| matches!(request, DirectoryRequest::PublishPrekeys(_)))
    }

    fn published_matching(&self, wanted: fn(&DirectoryRequest) -> bool) -> Vec<DirectoryRequest> {
        let sent = self.published.lock().unwrap();
        sent.iter()
            .filter(|request| wanted(request))
            .cloned()
            .collect()
    }
}

impl DirectoryConnector for FaultConnector {
    type Node = FaultNode;

    async fn connect_directory(&self, address: &str) -> Result<FaultNode, TransportError> {
        if matches!(self.fault, Fault::RefuseConnection) {
            return Err(TransportError::Connect("refused by the test".to_owned()));
        }
        let served_after_stale = match &self.fault {
            Fault::StaleServing(lists) | Fault::StaleServingThenForward(lists) => {
                lists.iter().cloned().collect()
            }
            _ => VecDeque::new(),
        };
        Ok(FaultNode {
            inner: Libp2pConnector.connect_directory(address).await?,
            fault: self.fault.clone(),
            stale_answers: Arc::clone(&self.stale_answers),
            list_publishes: Arc::clone(&self.list_publishes),
            requests: Arc::clone(&self.requests),
            published: Arc::clone(&self.published),
            served_after_stale,
            next_list_fetch: None,
            list_taken: false,
        })
    }
}

struct FaultNode {
    inner: <Libp2pConnector as DirectoryConnector>::Node,
    fault: Fault,
    stale_answers: Arc<AtomicUsize>,
    list_publishes: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    published: Arc<Mutex<Vec<DirectoryRequest>>>,
    /// For `Fault::StaleServing`: the lists still to serve, one per `STALE`.
    served_after_stale: VecDeque<(u64, Vec<u8>)>,
    /// What the next fetch of the `DeviceList` gets instead of the real node's
    /// answer (set by a `STALE` of this node).
    next_list_fetch: Option<DirectoryResponse>,
    list_taken: bool,
}

impl FaultNode {
    /// Answers `STALE` reporting `reported`, and says what the node serves when
    /// the device fetches the list after it.
    fn stale(&mut self, reported: u64, served: Option<DirectoryResponse>) -> DirectoryResponse {
        self.stale_answers.fetch_add(1, Ordering::SeqCst);
        self.next_list_fetch = served;
        DirectoryResponse::stale(reported)
    }
}

impl FaultNode {
    /// The faults that answer a bundle or a batch `STALE` (card PS-962): with the
    /// floor they carry, or with none, which only a faulty node does. The request
    /// does not reach the real node.
    fn stale_to_a_publication(&mut self, request: &DirectoryRequest) -> Option<DirectoryResponse> {
        match (&self.fault, request) {
            (Fault::BundleStaleAt(reported), DirectoryRequest::PublishBundle(_))
            | (Fault::BatchStaleAt(reported), DirectoryRequest::PublishPrekeys(_)) => {
                let reported = *reported;
                Some(self.stale(reported, None))
            }
            (Fault::BundleStaleOnceAt(reported), DirectoryRequest::PublishBundle(_))
                if self.stale_answers.load(Ordering::SeqCst) == 0 =>
            {
                let reported = *reported;
                Some(self.stale(reported, None))
            }
            (Fault::BundleStaleWithoutCurrent, DirectoryRequest::PublishBundle(_)) => {
                Some(DirectoryResponse::Error {
                    code: ErrorCode::Stale,
                    current: None,
                })
            }
            _ => None,
        }
    }
}

impl DirectoryNode for FaultNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if matches!(
            request,
            DirectoryRequest::PublishBundle(_) | DirectoryRequest::PublishPrekeys(_)
        ) {
            self.published.lock().unwrap().push(request.clone());
        }
        let publishes_list = matches!(
            request,
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        if publishes_list {
            self.list_publishes.fetch_add(1, Ordering::SeqCst);
        }
        let fetches_list = matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        if fetches_list && let Some(answer) = self.next_list_fetch.take() {
            return Ok(answer);
        }
        if let Some(answer) = self.stale_to_a_publication(&request) {
            return Ok(answer);
        }
        match (self.fault.clone(), &request) {
            (Fault::Conflict, _) if publishes_list => {
                return Ok(DirectoryResponse::error(ErrorCode::Conflict));
            }
            (Fault::StaleAt(reported), _) if publishes_list => {
                return Ok(self.stale(reported, None));
            }
            (Fault::StaleWithoutList, _) if publishes_list => {
                let missing = DirectoryResponse::error(ErrorCode::NotFound);
                return Ok(self.stale(5, Some(missing)));
            }
            (Fault::StaleServing(_), _) if publishes_list => {
                let (version, record) = self.served_after_stale.pop_front().unwrap();
                let served = DirectoryResponse::FetchRecord { record };
                return Ok(self.stale(version, Some(served)));
            }
            (Fault::StaleServingThenForward(_), _)
                if publishes_list && !self.served_after_stale.is_empty() =>
            {
                let (version, record) = self.served_after_stale.pop_front().unwrap();
                let served = DirectoryResponse::FetchRecord { record };
                return Ok(self.stale(version, Some(served)));
            }
            (Fault::NoListServed, _) if fetches_list => {
                return Ok(DirectoryResponse::error(ErrorCode::NotFound));
            }
            (Fault::InternalWithoutStoring, _) if publishes_list => {
                return Ok(DirectoryResponse::error(ErrorCode::Internal));
            }
            (Fault::RefuseBundle, DirectoryRequest::PublishBundle(_)) => {
                return Ok(DirectoryResponse::error(ErrorCode::Internal));
            }
            (Fault::LoseBatchRequest, DirectoryRequest::PublishPrekeys(_)) => {
                return Err(TransportError::TimedOut);
            }
            (
                Fault::ServeOtherListBack,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                },
            ) if self.list_taken => {
                return Ok(DirectoryResponse::FetchRecord { record: vec![0] });
            }
            _ => {}
        }
        let lost_answer = matches!(
            (&self.fault, &request),
            (Fault::LoseBundleAnswer, DirectoryRequest::PublishBundle(_))
                | (Fault::LoseBatchAnswer, DirectoryRequest::PublishPrekeys(_))
        );
        let response = self.inner.request(request, via).await?;
        if lost_answer {
            return Err(TransportError::TimedOut);
        }
        if publishes_list {
            self.list_taken = true;
            if matches!(self.fault, Fault::LoseListAnswer) {
                return Err(TransportError::TimedOut);
            }
            if matches!(self.fault, Fault::InternalAfterStoring) {
                return Ok(DirectoryResponse::error(ErrorCode::Internal));
            }
        }
        Ok(response)
    }
}

/// Nothing of a profile is at the path `recovered_path(directory)`, the one the
/// recovery under test was given: no database, no key file, no other entry
/// except the empty lock sidecar.
fn assert_no_profile_at(directory: &tempfile::TempDir) {
    let database = recovered_path(directory);
    let mut key_file = database.clone().into_os_string();
    key_file.push(".rootkey");
    assert!(!database.exists());
    assert!(!Path::new(&key_file).exists());
    // The lock sidecar `<db>.lock` of the single-open lock stays (card PS-730):
    // it holds no data, and deleting it would let two openers lock two files.
    let others: Vec<_> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.rsplit('.').next() != Some("lock"))
        .collect();
    assert!(others.is_empty(), "other entries: {others:?}");
}

/// After a failure before the node stored the list: the path is free, and a
/// recovery on it with the real connector succeeds as the lowest free id.
async fn assert_path_is_free_for_a_retry(
    address: &str,
    seed: &str,
    directory: &tempfile::TempDir,
    expected_id: DeviceId,
) {
    assert_no_profile_at(directory);
    let retried = activate(address, seed, &recovered_path(directory))
        .await
        .unwrap();
    let own = retried.identity.published_records().unwrap().unwrap();
    assert!(
        own.device_list()
            .devices()
            .active_key(expected_id)
            .is_some()
    );
}

/// After a failure once a list of the recovery was kept (ADR 0025 2.8.4, the
/// recovery paragraph): the profile is still there, a retry on the path is
/// refused, and the profile does not open as an identity (its listing is
/// unconfirmed). Says nothing of what the node holds.
fn assert_profile_is_kept_unconfirmed(directory: &tempfile::TempDir, seed: &str, device: DeviceId) {
    assert!(recovered_path(directory).exists());
    let opened = Profile::open_or_create_as_device_in(
        &recovered_path(directory),
        PASSWORD.as_bytes(),
        seed.as_bytes(),
        device,
        &support::test_cost_environment(),
    );
    assert!(matches!(opened, Err(ProfileError::ListingUnconfirmed)));
}

/// After a failure once the node stored the list: the profile is still there,
/// a retry on the path is refused, and the node's list names this device.
async fn assert_profile_is_kept_and_listed(
    address: &str,
    seed: &str,
    directory: &tempfile::TempDir,
) {
    assert!(recovered_path(directory).exists());
    let retry = activate(address, seed, &recovered_path(directory))
        .await
        .err()
        .unwrap();
    assert!(matches!(
        retry,
        RecoveryError::Profile(ProfileError::AlreadyExists)
    ));
    let list = served_list(address, seed).await;
    assert_eq!(list.version(), 2);
    assert!(list.devices().active_key(id(2)).is_some());
}

#[tokio::test]
async fn a_second_device_recovers_the_account_and_is_listed_under_id_two_with_its_bundle_and_prekeys()
 {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    // The seed as it was shown at creation, with its check letters.
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &address,
        &first.checked_seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    assert_eq!(
        *candidate.account_id().as_bytes(),
        first.identity.account_id().unwrap()
    );
    assert_eq!(candidate.networks()[0].as_bytes(), NETWORK);
    assert_eq!(candidate.device_id().unwrap(), id(2));
    let recovered = {
        candidate
            .activate(
                &Libp2pConnector,
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                PREKEYS,
                &SystemClock,
            )
            .await
            .unwrap()
    };

    assert_eq!(recovered.device_list_version, 2);
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    assert_eq!(recovered.published.one_time_prekeys_rejected, 0);
    // The node serves a list that holds both devices, and what the device
    // keeps as its own published list is that list.
    let list = served_list(&address, &first.seed).await;
    assert_eq!(list.version(), 2);
    assert_eq!(list.devices().active().len(), 2);
    let own = recovered.identity.published_records().unwrap().unwrap();
    assert_eq!(own.device_list().version(), 2);
    // Both devices resolve as peers: the bundle of the new one verifies under
    // the key the list names for id 2, and the first device is untouched.
    let account_id = account_of(&first.seed).account_id().unwrap();
    for device in [1, 2] {
        let resolved = resolved_device(&address, &account_id, id(device)).await;
        assert_eq!(resolved.device().device_id(), id(device));
    }
    // The profile kept the id it was made with: reopening it as another
    // device is refused, as the same device it opens.
    drop(recovered);
    let reopened = Profile::open_or_create_as_device_in(
        &recovered_path(&directory),
        PASSWORD.as_bytes(),
        first.seed.as_bytes(),
        id(2),
        &support::test_cost_environment(),
    )
    .unwrap();
    assert_eq!(reopened.device_id(), id(2));
    drop(reopened);
    let as_another = Profile::open_or_create_as_device_in(
        &recovered_path(&directory),
        PASSWORD.as_bytes(),
        first.seed.as_bytes(),
        id(3),
        &support::test_cost_environment(),
    );
    assert!(matches!(as_another, Err(ProfileError::DeviceIdMismatch)));
}

#[tokio::test]
async fn a_typo_in_the_seed_is_refused_and_no_profile_is_created() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    // One character of the seed changed: another valid seed, another account.
    let mut typo = first.seed.clone().into_bytes();
    typo[0] = if typo[0] == b'a' { b'b' } else { b'a' };
    let typo = String::from_utf8(typo).unwrap();

    // The whole flow, with the path a profile would be made at.
    let error = activate(&address, &typo, &recovered_path(&directory))
        .await
        .err()
        .unwrap();

    assert!(matches!(error, RecoveryError::NoIdentity));
    assert_no_profile_at(&directory);
    // Nothing was published for the account of the typo either.
    let derived = account_of(&typo).account_id().unwrap();
    let missing = directory_of(&address)
        .await
        .fetch_record(FetchKind::IdentityDoc, *derived.as_bytes())
        .await
        .unwrap_err();
    assert!(matches!(
        missing,
        TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }
    ));
}

#[tokio::test]
async fn a_list_published_meanwhile_is_joined_and_the_new_list_is_signed_above_the_floor() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &address,
        &first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    // The candidate holds v1. A sibling publishes v2 under id 3 before this
    // device activates, so the v2 this device would sign is STALE at the node.
    let sibling = sibling_key();
    let mut sibling_list = DeviceSet::new();
    sibling_list.add(id(3), sibling).unwrap();
    publish_list(&address, &first.seed, 2, &sibling_list).await;

    let recovered = {
        candidate
            .activate(
                &Libp2pConnector,
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                PREKEYS,
                &SystemClock,
            )
            .await
            .unwrap()
    };

    assert_eq!(recovered.device_list_version, 3);
    let list = served_list(&address, &first.seed).await;
    assert_eq!(list.version(), 3);
    let active: Vec<u8> = list
        .devices()
        .active()
        .into_iter()
        .map(|(device, _)| device.get())
        .collect();
    assert_eq!(active, vec![1, 2, 3]);
    assert_eq!(
        list.devices().status(&sibling),
        Some(DeviceStatus::Active(id(3)))
    );
}

#[tokio::test]
async fn a_device_that_takes_the_chosen_id_meanwhile_ends_the_recovery_with_device_id_taken() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &address,
        &first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    assert_eq!(candidate.device_id().unwrap(), id(2));
    // The sibling's list keeps the first device and takes id 2.
    let first_key = first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .active_key(id(1))
        .unwrap();
    let mut sibling_list = DeviceSet::new();
    sibling_list.add(id(1), first_key).unwrap();
    sibling_list.add(id(2), sibling_key()).unwrap();
    publish_list(&address, &first.seed, 2, &sibling_list).await;

    let error = {
        candidate
            .activate(
                &Libp2pConnector,
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                PREKEYS,
                &SystemClock,
            )
            .await
            .err()
            .unwrap()
    };

    assert!(matches!(error, RecoveryError::DeviceIdTaken));
    // The sibling's list is what the node serves; this device was not added.
    assert_eq!(served_list(&address, &first.seed).await.version(), 2);
    // A list of this recovery was kept before the `STALE` that showed the taken
    // id, and a node may hold it: the profile stays, unconfirmed (it is
    // finished in `finish.rs`).
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn the_id_of_a_revoked_first_device_is_taken_again_and_its_key_stays_revoked() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let first_key = first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .active_key(id(1))
        .unwrap();
    // A sibling at id 2 revokes the first device (v2).
    let mut after_revocation = DeviceSet::new();
    after_revocation.add(id(1), first_key).unwrap();
    after_revocation.revoke(&first_key).unwrap();
    after_revocation.add(id(2), sibling_key()).unwrap();
    publish_list(&address, &first.seed, 2, &after_revocation).await;
    let directory = tempfile::tempdir().unwrap();

    let candidate = begin_recovery_in(
        &Libp2pConnector,
        &address,
        &first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap();
    assert_eq!(candidate.device_id().unwrap(), id(1));
    let recovered = {
        candidate
            .activate(
                &Libp2pConnector,
                &recovered_path(&directory),
                PASSWORD.as_bytes(),
                PREKEYS,
                &SystemClock,
            )
            .await
            .unwrap()
    };

    assert_eq!(recovered.device_list_version, 3);
    let list = served_list(&address, &first.seed).await;
    assert_eq!(
        list.devices().status(&first_key),
        Some(DeviceStatus::Revoked(id(1)))
    );
    let resolved = resolved_device(
        &address,
        &account_of(&first.seed).account_id().unwrap(),
        id(1),
    )
    .await;
    assert_ne!(*resolved.device().key(), first_key);
}

#[tokio::test]
async fn a_path_that_holds_a_profile_is_refused_before_anything_is_published() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let taken = first.directory.path().join("first.db");

    let error = activate(&address, &first.seed, &taken).await.err().unwrap();

    assert!(matches!(
        error,
        RecoveryError::Profile(ProfileError::AlreadyExists)
    ));
    assert_eq!(served_list(&address, &first.seed).await.version(), 1);
}

#[tokio::test]
async fn a_node_that_holds_the_document_and_not_the_list_is_refused_and_creates_nothing() {
    let (_node, address) = node();
    // Only the IdentityDoc of a seed reaches the node (an interrupted F01).
    let (_confirmed, seed) = confirm_new_identity();
    let account = account_of(&seed.canonical);
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let doc = RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .identity_doc(
            1,
            vec![pigeon_sdk::NetworkId::new(NETWORK.to_vec()).unwrap()],
        )
        .unwrap();
    let sender = support::TestSender::new();
    directory_of(&address)
        .await
        .publish_record(RecordKind::IdentityDoc, doc, sender.permit())
        .await
        .unwrap();
    let directory = tempfile::tempdir().unwrap();

    let error = activate(&address, &seed.canonical, &recovered_path(&directory))
        .await
        .err()
        .unwrap();

    assert!(matches!(error, RecoveryError::DeviceListMissing));
    assert_no_profile_at(&directory);
    // Nothing was published for the account either.
    let list = directory_of(&address)
        .await
        .fetch_device_list(*account.account_id().unwrap().as_bytes())
        .await
        .err()
        .unwrap();
    assert!(matches!(
        list,
        TransportError::DirectoryRefused {
            code: ErrorCode::NotFound | ErrorCode::UnknownAccount,
            ..
        }
    ));
}

#[tokio::test]
async fn a_conflict_from_the_node_ends_the_recovery_and_keeps_the_profile_unconfirmed() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &FaultConnector::new(Fault::Conflict),
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::DeviceListConflict));
    assert_eq!(served_list(&address, &first.seed).await.version(), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

/// Lists of the account signed at each of `versions` with the devices of its
/// first device, as a sibling that publishes meanwhile does.
fn sibling_lists(first: &FirstDevice, versions: &[u64]) -> Vec<(u64, Vec<u8>)> {
    let account = account_of(&first.seed);
    let devices = first
        .identity
        .published_records()
        .unwrap()
        .unwrap()
        .device_list()
        .devices()
        .clone();
    versions
        .iter()
        .map(|version| {
            let bytes = support::signed_device_list(&account, *version, &devices);
            (*version, bytes)
        })
        .collect()
}

#[tokio::test]
async fn a_node_that_keeps_serving_newer_lists_stops_at_the_bound_and_keeps_the_profile_unconfirmed()
 {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let versions: Vec<u64> = (2..).take(MAX_LISTING_ATTEMPTS).collect();
    let connector = FaultConnector::new(Fault::StaleServing(sibling_lists(&first, &versions)));

    let error = activate_via(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::VersionFloorNotReached));
    assert_eq!(
        connector.stale_answers.load(Ordering::SeqCst),
        MAX_LISTING_ATTEMPTS
    );
    assert_eq!(
        connector.list_publishes.load(Ordering::SeqCst),
        MAX_LISTING_ATTEMPTS
    );
    assert_eq!(served_list(&address, &first.seed).await.version(), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn a_stale_version_the_served_list_does_not_have_signs_and_sends_nothing_more() {
    // The `current` of a refusal is not signed (SL-PS697 HIGH, PS-715): believed,
    // it would make this device sign `u64::MAX`, which has no successor.
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let connector = FaultConnector::new(Fault::StaleAt(u64::MAX - 1));

    let error = activate_via(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::StaleNotConfirmed));
    assert_eq!(connector.stale_answers.load(Ordering::SeqCst), 1);
    assert_eq!(
        connector.list_publishes.load(Ordering::SeqCst),
        1,
        "no second list is signed or sent"
    );
    assert_eq!(served_list(&address, &first.seed).await.version(), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn a_stale_version_above_the_list_the_node_serves_ends_the_recovery_even_when_the_list_is_newer()
 {
    // The node serves v3 and reports 9: the floor rises to what the verified
    // list shows, never to the report.
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let mut lists = sibling_lists(&first, &[3]);
    lists[0].0 = 9;
    let connector = FaultConnector::new(Fault::StaleServing(lists));

    let error = activate_via(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::StaleNotConfirmed));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn a_stale_answer_while_the_served_list_is_no_newer_than_the_floor_ends_the_recovery() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let connector = FaultConnector::new(Fault::StaleAt(1));

    let error = activate_via(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::StaleNotConfirmed));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn a_stale_answer_from_a_node_that_then_serves_no_list_ends_the_recovery() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();
    let connector = FaultConnector::new(Fault::StaleWithoutList);

    let error = activate_via(
        &connector,
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::StaleNotConfirmed));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    assert_profile_is_kept_unconfirmed(&directory, &first.seed, id(2));
}

#[tokio::test]
async fn a_connection_that_cannot_be_opened_removes_the_profile_the_recovery_made() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &FaultConnector::new(Fault::RefuseConnection),
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::Connect(_)))
    ));
    assert_path_is_free_for_a_retry(&address, &first.seed, &directory, id(2)).await;
}

#[tokio::test]
async fn a_list_the_node_does_not_serve_back_keeps_the_profile() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &FaultConnector::new(Fault::ServeOtherListBack),
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::Sdk(SdkError::NotServedBack)));
    assert_profile_is_kept_and_listed(&address, &first.seed, &directory).await;
}

#[tokio::test]
async fn a_lost_answer_to_the_list_keeps_the_profile_because_the_node_may_hold_it() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &FaultConnector::new(Fault::LoseListAnswer),
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::TimedOut))
    ));
    assert_profile_is_kept_and_listed(&address, &first.seed, &directory).await;
}

#[tokio::test]
async fn a_bundle_the_node_refuses_after_the_list_keeps_the_profile() {
    let (_node, address) = node();
    let first = first_device(&address).await;
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &FaultConnector::new(Fault::RefuseBundle),
        &address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(
        error,
        RecoveryError::Sdk(SdkError::Transport(TransportError::DirectoryRefused {
            code: ErrorCode::Internal,
            ..
        }))
    ));
    assert_profile_is_kept_and_listed(&address, &first.seed, &directory).await;
}

/// The canary of the default entries, in a module of its own so the
/// `argon2-heavy` filter of `.config/nextest.toml` names it by its prefix: it
/// reads the production header (holder SL-HOLD-DOUBLES, R-REAL 1).
mod production_tuple {
    use super::*;

    /// The integration tests of this crate link the library without `cfg(test)`, so
    /// every profile they open through the product constructors is written at the
    /// production tuple (ADR 0002 section 2.3: `m` of at least 256 MiB, `t` = 3,
    /// `p` = 4), never at the test cost of the unit tests.
    #[test]
    fn an_integration_profile_is_written_at_the_production_tuple() {
        // The key file version (1), the wrap preamble (4) and `alg`, `version` (2)
        // come first; then `m`, `t` and `p`, four bytes each, little endian.
        const MEMORY_OFFSET: usize = 7;
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("profile.db");
        drop(
            Profile::open_or_create(
                &database,
                PASSWORD.as_bytes(),
                b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
            )
            .unwrap(),
        );
        let mut key_file_name = database.as_os_str().to_owned();
        key_file_name.push(".rootkey");
        let key_file = std::fs::read(key_file_name).unwrap();
        let field = |index: usize| {
            let start = MEMORY_OFFSET + 4 * index;
            u32::from_le_bytes(key_file[start..start + 4].try_into().unwrap())
        };

        assert!(field(0) >= 262_144, "m is at least 256 MiB");
        assert_eq!((field(1), field(2)), (3, 4), "t and p of the product tuple");
    }
}

mod conflict_merge;
mod device_list_reconcile;
mod finish;
mod publication_exits;
mod publication_move;
mod restored_beyond_window;
mod resume;
mod resume_publication;
