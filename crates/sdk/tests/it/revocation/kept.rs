// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation that no node confirmed (spec section 3.2, "A revocation that no
//! node confirmed"; rows D14 and D21 of section 3.2.1; section 3.8.9; ADR 0025
//! section 2.8.4; ADR 0027 section 2.4). These are the acceptance tests of
//! PS-1438, written first by the T card PS-1439 from the holder note
//! HOLDER PS-1438 (SL-HOLD-1438) and the decisions of DECISION PS-1438.
//!
//! The rule under test: a revoking list is kept before it leaves, so after the
//! keep the key is revoked on this device whatever the answer. Whether the call
//! kept is one fact, never the error variant (`kept()`). A request with no
//! answer is followed by one fetch of the served list (R1); the next gated list
//! carries every kept tombstone in its one list (R3); the gated reconcile
//! (`Profile::reconcile_device_list`) finishes a kept list no node serves (R4);
//! a removed device publishes nothing for its own kept revocation.
//!
//! Everything is real except the faults: a real `pigeon-node` binary on the
//! loopback address, real seeds, real signatures, a real `SQLCipher` profile at
//! the test cost (Argon2id, ADR 0002 section 2.3, amendment 2026-11-10) and the
//! node's own checks. The faults live in one wrapper of the connection
//! ([`Flaky`]) that drops a publish before the node, forwards it and loses the
//! answer, answers a refusal in the node's place, or fails the fetch of the
//! list; it counts every request. Other devices of the account are played by
//! signing `DeviceList`s with the account's keys, which is what any device that
//! holds the seed can do.
//!
//! | test | row of the holder note | what it kills |
//! | --- | --- | --- |
//! | `a_publish_that_never_reached_the_node_is_kept_and_the_gated_reconcile_publishes_it_above_the_kept_version` | K1 | reconcile settles without signing; floor not above kept (fork); kept fact constant |
//! | `a_publish_whose_answer_is_lost_after_the_node_took_it_is_read_back_and_reported_published` | K2 | R1 dropped; R1 signs again; published flag inverted |
//! | `the_next_gated_revocation_carries_the_kept_tombstones_in_its_one_list` | K3 | base without the kept list; a second list for the kept key |
//! | `a_reconcile_with_nothing_to_finish_signs_and_publishes_nothing` | K4 | always signs (version burn); settle test inverted |
//! | `a_reconcile_signs_above_the_served_list_when_that_is_above_the_kept_list` | K5 | floor from the kept list alone; join without the served list |
//! | `a_reconcile_behind_another_profiles_authorization_signs_and_sends_nothing` | KR1 | the spend skipped |
//! | `the_identity_receiver_of_the_reconcile_is_gated_like_the_profile_one` | `KR1b` | the gate missing on the `DeviceIdentity` receiver |
//! | `a_sibling_list_at_the_same_version_that_revokes_the_key_is_not_this_calls_publication` | K2b (amend R1) | published flag by version equality; constant true |
//! | `a_revocation_whose_fetch_fails_is_not_kept_and_leaves_nothing_to_finish` | KR5 (holder form) | kept fact set before the keep |
//! | `a_removed_device_publishes_nothing_for_its_own_kept_revocation` | KR2 | the removed refusal dropped or moved after a fetch |
//! | `a_self_revocation_whose_answer_is_lost_after_the_node_is_read_back` | KR2 | R1 not run for the own key |
//! | `a_standby_device_reconciles_nothing_and_sends_nothing` | KR3 | the standby refusal dropped or moved after a fetch |
//! | `a_revocation_that_fails_before_the_keep_is_not_kept_and_leaves_nothing_to_finish` | KR5 | kept fact constant true or set before the keep |
//! | `a_refusal_after_the_keep_is_kept_and_the_gated_reconcile_finishes_it` | KR6 | kept fact set on a lost answer only |
//! | `a_reconcile_publication_that_never_reached_the_node_is_kept_and_the_next_reconcile_finishes_it` | K6 (added by the T card) | kept fact missing on the reconcile errors |
//! | `a_reconcile_whose_answer_is_lost_after_the_node_took_it_is_read_back` | K2 for R4 | R1 not run for the reconcile |
//! | `a_reconcile_that_cannot_fetch_the_list_signs_and_keeps_nothing` | KR7 (added by the T card) | kept fact set before the keep on the reconcile |
//!
//! K3 pins the base of the next gated action, which the product has already
//! (fact b of the holder note): it fails on the skeleton through its first
//! assertion, the kept fact of the call it builds on.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    mothers,
    registration_id::RegistrationId,
};
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    DeviceIdentity, Libp2pConnector, OwnDeviceState, OwnExitError, Profile, PublishRequest,
    ReconcileError, Reconciled, RevocationError, Revoked,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    own_recheck::{UniformDraw, check_own_device_list},
    port::{DirectoryConnector, DirectoryNode, ViaClient},
};

use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "kept revocation test password";
/// The request rate and burst of the node of these tests: every connection of
/// a test comes from one loopback prefix, and the default bucket (10 a second)
/// is a limiter these tests are not about.
const REQUESTS_PER_SECOND: &str = "200";

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn fresh_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// What the wrapper does to the requests that match.
#[derive(Clone)]
enum Fault {
    /// Nothing: every request goes through.
    Clean,
    /// A `DeviceList` publish never reaches the node and the device sees no
    /// answer.
    DropPublish,
    /// The node takes the `DeviceList` publish, and the device sees no answer.
    LosePublishAnswer,
    /// The node is not asked: it "answers" a refusal with this code.
    RefusePublish(ErrorCode),
    /// A fetch of the `DeviceList` fails on the wire.
    FailFetch,
    /// These bytes (another device's list) go to the node in place of the
    /// device's publish, and the device sees no answer.
    SwapPublish(Vec<u8>),
}

/// The fault in force and the counters of a test; shared by every connection
/// the test opens.
struct Wire {
    fault: Mutex<Fault>,
    publishes: AtomicUsize,
    requests: AtomicUsize,
}

impl Wire {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fault: Mutex::new(Fault::Clean),
            publishes: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
        })
    }

    /// Starts a phase: `fault` from now on, the counters at zero.
    fn begin(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
        self.publishes.store(0, Ordering::SeqCst);
        self.requests.store(0, Ordering::SeqCst);
    }

    /// The `DeviceList` publish requests that reached the wrapper in this phase.
    fn publishes(&self) -> usize {
        self.publishes.load(Ordering::SeqCst)
    }

    /// Every request that reached the wrapper in this phase.
    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// A connection to the real node that applies the fault of its [`Wire`].
struct Flaky<N: DirectoryNode> {
    inner: N,
    wire: Arc<Wire>,
}

impl<N: DirectoryNode> DirectoryNode for Flaky<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.wire.requests.fetch_add(1, Ordering::SeqCst);
        let fault = self.wire.fault.lock().unwrap().clone();
        let list_publish = matches!(
            request,
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        let list_fetch = matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        if list_publish {
            self.wire.publishes.fetch_add(1, Ordering::SeqCst);
        }
        match fault {
            Fault::DropPublish if list_publish => Err(TransportError::TimedOut),
            Fault::LosePublishAnswer if list_publish => {
                self.inner.request(request, via).await?;
                Err(TransportError::TimedOut)
            }
            Fault::RefusePublish(code) if list_publish => Ok(DirectoryResponse::error(code)),
            Fault::SwapPublish(other) if list_publish => {
                let swapped = DirectoryRequest::PublishRecord {
                    kind: RecordKind::DeviceList,
                    record: other,
                };
                self.inner.request(swapped, via).await?;
                Err(TransportError::TimedOut)
            }
            Fault::FailFetch if list_fetch => Err(TransportError::TimedOut),
            Fault::Clean
            | Fault::DropPublish
            | Fault::LosePublishAnswer
            | Fault::RefusePublish(_)
            | Fault::SwapPublish(_)
            | Fault::FailFetch => self.inner.request(request, via).await,
        }
    }
}

type FlakyDirectory = DirectoryClient<Flaky<<Libp2pConnector as DirectoryConnector>::Node>>;

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// A connection to `address` that applies the fault of `wire`.
async fn flaky(address: &str, wire: &Arc<Wire>) -> FlakyDirectory {
    DirectoryClient::new(Flaky {
        inner: Libp2pConnector.connect_directory(address).await.unwrap(),
        wire: Arc::clone(wire),
    })
}

/// The draw of the re-check: the one node there is.
struct OnlyNode;

impl UniformDraw for OnlyNode {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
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
        "--requests-per-second",
        REQUESTS_PER_SECOND,
        "--request-burst",
        REQUESTS_PER_SECOND,
    ]);
    let address = node.address();
    (node, address)
}

/// The first device of a new account, created and published the way F01 does,
/// with its identity still open.
struct Founded {
    _node: NodeProcess,
    address: String,
    seed: String,
    account: Account,
    doc: VerifiedIdentityDoc,
    key_a: DeviceAuthPublicKey,
    identity: DeviceIdentity,
    folder: tempfile::TempDir,
}

impl Founded {
    async fn new() -> Self {
        let (node, address) = node();
        let (confirmed, texts) = confirm_new_identity();
        let folder = tempfile::tempdir().unwrap();
        let identity = confirmed
            .open_profile_in(
                &folder.path().join("a.db"),
                PASSWORD.as_bytes(),
                support::test_cost_environment(),
            )
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.clone(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 2,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        let records = identity.published_records().unwrap().unwrap();
        let key_a = records.device_list().devices().active_key(id(1)).unwrap();
        Self {
            _node: node,
            address,
            account: Account::from_seed_bytes(
                texts.canonical.as_bytes(),
                RegistrationId::generate(),
            )
            .unwrap(),
            seed: texts.canonical,
            doc: records.identity_doc().clone(),
            key_a,
            identity,
            folder,
        }
    }

    /// Publishes `devices` at `version` as another device of the account.
    async fn sibling_publishes(&self, version: u64, devices: &DeviceSet) {
        directory_of(&self.address)
            .await
            .publish_record(
                RecordKind::DeviceList,
                support::signed_device_list(&self.account, version, devices),
                support::TestSender::new().permit(),
            )
            .await
            .unwrap();
    }
}

/// The account of four devices (`A`, the profile under test, and the keys
/// `B`, `C` and `E`, which other devices of the account listed in version 2),
/// a real node, and `A` having learned the served list: its held list is
/// version 2, so `A` can revoke `B`.
struct Scene {
    _node: NodeProcess,
    address: String,
    seed: String,
    account: Account,
    account_id: AccountId,
    doc: VerifiedIdentityDoc,
    profile: Profile,
    key_a: DeviceAuthPublicKey,
    key_b: DeviceAuthPublicKey,
    key_c: DeviceAuthPublicKey,
    key_e: DeviceAuthPublicKey,
    /// The version-2 list the node serves at the start.
    listed: DeviceSet,
    _folder: tempfile::TempDir,
}

impl Scene {
    async fn start() -> Self {
        let founded = Founded::new().await;
        let (key_b, key_c, key_e) = (fresh_key(), fresh_key(), fresh_key());
        let mut listed = DeviceSet::new();
        listed.add(id(1), founded.key_a).unwrap();
        listed.add(id(2), key_b).unwrap();
        listed.add(id(3), key_c).unwrap();
        listed.add(id(4), key_e).unwrap();
        founded.sibling_publishes(2, &listed).await;
        let Founded {
            _node: node,
            address,
            seed,
            account,
            doc,
            key_a,
            identity,
            folder,
        } = founded;
        drop(identity);
        let profile = Profile::open_existing_in(
            &folder.path().join("a.db"),
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let account_id = account.account_id().unwrap();
        check_own_device_list(
            &profile,
            &Libp2pConnector,
            &OnlyNode,
            std::slice::from_ref(&address),
            (&account_id, doc.keys()),
        )
        .await
        .unwrap();
        let scene = Self {
            _node: node,
            address,
            seed,
            account,
            account_id,
            doc,
            profile,
            key_a,
            key_b,
            key_c,
            key_e,
            listed,
            _folder: folder,
        };
        assert_eq!(scene.kept_version(), 2, "precondition: A holds version 2");
        assert_eq!(scene.served().await.version(), 2, "precondition: node v2");
        scene
    }

    fn authorization(&self) -> pigeon_sdk::UserAuthorization {
        self.profile.authorize(PASSWORD.as_bytes()).unwrap()
    }

    /// The version of the `DeviceList` this profile kept.
    fn kept_version(&self) -> u64 {
        self.profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("the profile kept a list")
            .device_list()
            .version()
    }

    /// The bytes of the `DeviceList` the node serves now, as a holder of the
    /// seed with no profile reads them.
    async fn served_bytes(&self) -> Vec<u8> {
        directory_of(&self.address)
            .await
            .fetch_device_list(*self.account_id.as_bytes())
            .await
            .unwrap()
            .for_recovery(
                &crate::support::test_seed::from_provisioning(self.seed.as_bytes()).unwrap(),
            )
            .unwrap()
    }

    /// The `DeviceList` the node serves now, verified.
    async fn served(&self) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(&self.served_bytes().await, self.doc.keys(), None).unwrap()
    }

    /// Asserts what the node serves: its version, the keys it lists active and
    /// the keys it lists revoked.
    async fn assert_served(
        &self,
        version: u64,
        active: &[&DeviceAuthPublicKey],
        revoked: &[&DeviceAuthPublicKey],
    ) {
        let served = self.served().await;
        assert_eq!(served.version(), version, "the version the node serves");
        for key in active {
            assert!(
                matches!(served.devices().status(key), Some(DeviceStatus::Active(_))),
                "the node serves the key as active"
            );
        }
        for key in revoked {
            assert!(
                matches!(served.devices().status(key), Some(DeviceStatus::Revoked(_))),
                "the node serves the key as revoked"
            );
        }
    }

    /// The state this device shows for `key`.
    fn row_state(&self, key: &DeviceAuthPublicKey) -> Option<OwnDeviceState> {
        self.profile
            .own_device_rows()
            .unwrap()
            .into_iter()
            .find(|row| row.key() == key)
            .map(|row| row.state())
    }

    /// `A` revokes `key` through the fault in force: the first half of every
    /// kept state.
    async fn revoke(
        &self,
        key: &DeviceAuthPublicKey,
        wire: &Arc<Wire>,
    ) -> Result<Revoked, RevocationError> {
        let mut directory = flaky(&self.address, wire).await;
        self.profile
            .publish_device_revocation(self.authorization(), &mut directory, key)
            .await
    }

    /// `A` reconciles behind a fresh authorization through the fault in force.
    async fn reconcile(&self, wire: &Arc<Wire>) -> Result<Reconciled, ReconcileError> {
        let mut directory = flaky(&self.address, wire).await;
        self.profile
            .reconcile_device_list(self.authorization(), &mut directory, &[])
            .await
    }

    /// The kept state of the holder note, K1: the publish of the revocation of
    /// `B` never reached the node. The node serves version 2 with `B` active;
    /// `A` kept version 3, which revokes `B`.
    async fn kept_but_unpublished(&self, wire: &Arc<Wire>) -> RevocationError {
        wire.begin(Fault::DropPublish);
        let result = self.revoke(&self.key_b, wire).await;
        let error = error_of(result, "the publish never reached the node");
        assert!(error.kept(), "precondition: the call kept: {error:?}");
        assert_eq!(wire.publishes(), 1, "one publish request left the device");
        assert_eq!(self.kept_version(), 3, "precondition: A kept version 3");
        self.assert_served(2, &[&self.key_b], &[]).await;
        assert_eq!(
            self.row_state(&self.key_b),
            Some(OwnDeviceState::Revoked),
            "precondition: the rows show B revoked here"
        );
        error
    }
}

/// The error of `result`, asserting that it is one (the failure of a test on a
/// skeleton that returns a value is an assertion, not a panic of `unwrap`).
fn error_of<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> E {
    assert!(result.is_err(), "{what}: expected an error, got {result:?}");
    result.err().unwrap()
}

/// The version and the `published` flag of a revocation, when it succeeded.
fn revoked_as(result: &Result<Revoked, RevocationError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|revoked| (revoked.version, revoked.published))
}

/// The version and the `published` flag of a reconcile, when it succeeded.
fn reconciled_as(result: &Result<Reconciled, ReconcileError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|reconciled| (reconciled.version, reconciled.published))
}

/// K1: the publish of the revocation never reached the node, so no node serves
/// the list that revokes `B`. The call says it kept the list. The gated
/// reconcile then publishes the join above the kept version: version 4, never
/// version 3 again (a second list at version 3 would fork it), and the node
/// keeps every entry of version 2.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_that_never_reached_the_node_is_kept_and_the_gated_reconcile_publishes_it_above_the_kept_version()
 {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;

    wire.begin(Fault::Clean);
    let result = scene.reconcile(&wire).await;

    assert_eq!(
        reconciled_as(&result),
        Some((4, true)),
        "the gated reconcile publishes version 4: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "one list, signed once");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
    assert_eq!(
        scene.kept_version(),
        4,
        "the kept list is the published one"
    );
}

/// K2: the node took the list and the answer was lost. The result is read from
/// the list the node serves (R1): the revocation is done and published, with
/// one list signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_whose_answer_is_lost_after_the_node_took_it_is_read_back_and_reported_published()
{
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::LosePublishAnswer);

    let result = scene.revoke(&scene.key_b, &wire).await;

    assert_eq!(
        revoked_as(&result),
        Some((3, true)),
        "R1 reads the revocation from the served list: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "nothing was signed or sent again");
    assert_eq!(scene.kept_version(), 3, "one list signed and kept");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// K3: on the kept state of K1, the next gated action (the revocation of `C`)
/// signs one list that carries the tombstone of `B` and the one of `C`, above
/// the kept version, with one publish request and no notice for either.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_gated_revocation_carries_the_kept_tombstones_in_its_one_list() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;
    let notices = scene.profile.pending_own_device_notices().unwrap().len();

    wire.begin(Fault::Clean);
    let result = scene.revoke(&scene.key_c, &wire).await;

    assert_eq!(
        revoked_as(&result),
        Some((4, true)),
        "the next gated list is version 4: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "one list, not one for B and one for C");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_e],
            &[&scene.key_b, &scene.key_c],
        )
        .await;
    assert_eq!(
        scene.profile.pending_own_device_notices().unwrap().len(),
        notices,
        "this device raises no notice for a revocation it made"
    );
}

/// K4: after a confirmed revocation there is nothing to finish: the gated
/// reconcile reports the served version, signs nothing and sends no list.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_with_nothing_to_finish_signs_and_publishes_nothing() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::Clean);
    let revoked = scene.revoke(&scene.key_b, &wire).await;
    assert_eq!(
        revoked_as(&revoked),
        Some((3, true)),
        "precondition: the revocation is confirmed: {revoked:?}"
    );

    wire.begin(Fault::Clean);
    let result = scene.reconcile(&wire).await;

    assert_eq!(
        reconciled_as(&result),
        Some((3, false)),
        "the served list holds the join: {result:?}"
    );
    assert_eq!(wire.publishes(), 0, "no list was sent");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// K5: on the kept state of K1, another device publishes version 4, which
/// revokes `E` and not `B`. The reconcile signs the join of the kept list and
/// the served one above the higher of the two: version 5, in one list, and the
/// node serves `B` and `E` revoked.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_signs_above_the_served_list_when_that_is_above_the_kept_list() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    let founded_listed = scene.listed.clone();
    scene.kept_but_unpublished(&wire).await;
    let mut other = founded_listed;
    other.revoke(&scene.key_e).unwrap();
    directory_of(&scene.address)
        .await
        .publish_record(
            RecordKind::DeviceList,
            support::signed_device_list(&scene.account, 4, &other),
            support::TestSender::new().permit(),
        )
        .await
        .unwrap();

    wire.begin(Fault::Clean);
    let result = scene.reconcile(&wire).await;

    assert_eq!(
        reconciled_as(&result),
        Some((5, true)),
        "the join is signed above the served version 4: {result:?}"
    );
    assert_eq!(
        wire.publishes(),
        1,
        "one list, accepted at the first request"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c],
            &[&scene.key_b, &scene.key_e],
        )
        .await;
}

/// KR1: the gate. On the kept state of K1 a reconcile behind the authorization
/// of another profile (another account) is refused for that cause, before any
/// request: nothing is signed or sent, and the node and the kept list are as
/// they were.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_behind_another_profiles_authorization_signs_and_sends_nothing() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;
    let (_folder, _other, foreign) = support::confirmed_profile_for_seed(mothers::provisioning_b());

    wire.begin(Fault::Clean);
    let mut directory = flaky(&scene.address, &wire).await;
    let result = scene
        .profile
        .reconcile_device_list(foreign, &mut directory, &[])
        .await;

    let error = error_of(result, "the authorization is for another account");
    assert!(
        matches!(error, ReconcileError::Authorization(_)),
        "the cause is the authorization: {error:?}"
    );
    assert!(!error.kept(), "nothing was kept by this call");
    assert_eq!(wire.requests(), 0, "no request of any kind");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
}

/// `KR1b`: the `DeviceIdentity` receiver of the reconcile is gated as the
/// `Profile` one is (one body, two receivers): behind the authorization of
/// another profile it is refused for that cause before any request, and
/// `DeviceIdentity::authorize` itself refuses a wrong password.
#[tokio::test(flavor = "multi_thread")]
async fn the_identity_receiver_of_the_reconcile_is_gated_like_the_profile_one() {
    let founded = Founded::new().await;
    let (_folder, _other, foreign) = support::confirmed_profile_for_seed(mothers::provisioning_b());
    let wire = Wire::new();
    wire.begin(Fault::Clean);
    let mut directory = flaky(&founded.address, &wire).await;

    let result = founded
        .identity
        .reconcile_device_list(foreign, &mut directory, &[])
        .await;

    let error = error_of(result, "the authorization is for another account");
    assert!(
        matches!(error, ReconcileError::Authorization(_)),
        "the cause is the authorization: {error:?}"
    );
    assert!(!error.kept(), "nothing was kept by this call");
    assert_eq!(wire.requests(), 0, "no request of any kind");
    let wrong = founded
        .identity
        .authorize(b"not the password of this device");
    assert!(wrong.is_err(), "a wrong password gives no authorization");
}

/// KR2 (decision 3 of the holder note): a device that revoked its own key and
/// kept the list that no node confirmed is removed, and a removed device
/// publishes nothing for it: neither the kept bytes nor a list signed again.
/// The gated reconcile and a second self-revocation are refused with the
/// removed error before any request (no fetch either), and the node still
/// serves the own key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_publishes_nothing_for_its_own_kept_revocation() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::DropPublish);
    let mut directory = flaky(&scene.address, &wire).await;
    let result = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    let error = error_of(result, "the publish never reached the node");
    assert!(
        error.kept(),
        "the keep of the self-revocation returned: {error:?}"
    );
    assert_eq!(wire.publishes(), 1, "one publish request left the device");
    assert_eq!(
        scene.row_state(&scene.key_a),
        Some(OwnDeviceState::Removed),
        "precondition: the keep removed this device"
    );
    scene.assert_served(2, &[&scene.key_a], &[]).await;

    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert!(
        matches!(
            &reconciled,
            Err(ReconcileError::Sdk(SdkError::OwnDeviceRemoved))
        ),
        "the removed device reconciles nothing: {reconciled:?}"
    );
    assert_eq!(wire.requests(), 0, "no request, no fetch either");

    wire.begin(Fault::Clean);
    let mut directory = flaky(&scene.address, &wire).await;
    let again = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    assert!(
        matches!(
            &again,
            Err(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
        ),
        "the removed device revokes nothing again: {again:?}"
    );
    assert!(
        again.as_ref().err().is_some_and(|error| !error.kept()),
        "the refused second call kept nothing: {again:?}"
    );
    assert_eq!(wire.requests(), 0, "no request, no fetch either");
    scene.assert_served(2, &[&scene.key_a], &[]).await;
}

/// KR2, the other half: the node took the self-revocation and the answer was
/// lost. The result is read from the served list (R1) for the own key too: the
/// revocation is done and published, and the fetch needs no permit.
#[tokio::test(flavor = "multi_thread")]
async fn a_self_revocation_whose_answer_is_lost_after_the_node_is_read_back() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::LosePublishAnswer);
    let mut directory = flaky(&scene.address, &wire).await;

    let result = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;

    let outcome = result
        .as_ref()
        .ok()
        .map(|revoked| (revoked.version, revoked.published));
    assert_eq!(
        outcome,
        Some((3, true)),
        "R1 reads the own revocation from the served list: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "nothing was signed or sent again");
    scene
        .assert_served(
            3,
            &[&scene.key_b, &scene.key_c, &scene.key_e],
            &[&scene.key_a],
        )
        .await;
}

/// KR3: a device whose own key is on standby (a larger key holds its id in the
/// join it kept) reconciles nothing and sends nothing: the refusal comes before
/// any request.
#[tokio::test(flavor = "multi_thread")]
async fn a_standby_device_reconciles_nothing_and_sends_nothing() {
    let founded = Founded::new().await;
    let rival = loop {
        let candidate = fresh_key();
        if candidate.serialize() > founded.key_a.serialize() {
            break candidate;
        }
    };
    let mut other = DeviceSet::new();
    other.add(id(1), rival).unwrap();
    let other_bytes = support::signed_device_list(&founded.account, 2, &other);
    founded.sibling_publishes(2, &other).await;
    // The device joins the list it received (the gated reconcile behind its
    // own password), which keeps the join: its own key is now beside a larger key at
    // its id.
    let mut directory = directory_of(&founded.address).await;
    let authorization = founded.identity.authorize(PASSWORD.as_bytes()).unwrap();
    founded
        .identity
        .reconcile_device_list(authorization, &mut directory, &[&other_bytes])
        .await
        .unwrap();
    let Founded {
        address,
        account,
        identity,
        folder,
        key_a,
        _node: _held_node,
        ..
    } = founded;
    drop(identity);
    let profile = Profile::open_existing_in(
        &folder.path().join("a.db"),
        PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let state = profile
        .own_device_rows()
        .unwrap()
        .into_iter()
        .find(|row| *row.key() == key_a)
        .map(|row| row.state());
    assert_eq!(
        state,
        Some(OwnDeviceState::Standby),
        "precondition: standby"
    );
    let wire = Wire::new();
    wire.begin(Fault::Clean);
    let mut directory = flaky(&address, &wire).await;

    let result = profile
        .reconcile_device_list(
            profile.authorize(PASSWORD.as_bytes()).unwrap(),
            &mut directory,
            &[],
        )
        .await;

    assert!(
        matches!(&result, Err(ReconcileError::Sdk(SdkError::OwnKeyStandby))),
        "a standby device reconciles nothing: {result:?}"
    );
    assert_eq!(wire.requests(), 0, "no request, no fetch either");
    drop(account);
}

/// KR5: a revocation that fails before the keep (the key is in no list, so the
/// signer refuses it) kept nothing: the error says so, nothing left the device,
/// the rows are as they were and there is nothing for the reconcile to finish.
/// The revocation of a listed key then succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_that_fails_before_the_keep_is_not_kept_and_leaves_nothing_to_finish() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::Clean);
    let unlisted = fresh_key();

    let result = scene.revoke(&unlisted, &wire).await;

    let error = error_of(result, "the key is in no list");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(wire.publishes(), 0, "nothing left the device");
    assert_eq!(scene.kept_version(), 2, "the kept list is unchanged");
    assert_eq!(scene.row_state(&scene.key_b), Some(OwnDeviceState::Active));
    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((2, false)),
        "nothing is kept, so nothing is signed: {reconciled:?}"
    );
    assert_eq!(wire.publishes(), 0, "no list was sent");
    let again = scene.revoke(&scene.key_b, &wire).await;
    assert_eq!(
        revoked_as(&again),
        Some((3, true)),
        "the revocation of a listed key succeeds: {again:?}"
    );
}

/// KR5, the holder's form: a revocation fetches the served list before its keep,
/// so a fetch that fails on the wire ends the call with nothing kept: the error
/// says so, nothing was signed or sent, the rows are as they were and there is
/// nothing for the reconcile to finish. The revocation without the fault then
/// succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_whose_fetch_fails_is_not_kept_and_leaves_nothing_to_finish() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::FailFetch);

    let result = scene.revoke(&scene.key_b, &wire).await;

    let error = error_of(result, "the fetch of the served list failed");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(wire.publishes(), 0, "nothing left the device");
    assert_eq!(scene.kept_version(), 2, "the kept list is unchanged");
    assert_eq!(scene.row_state(&scene.key_b), Some(OwnDeviceState::Active));
    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((2, false)),
        "nothing is kept, so nothing is signed: {reconciled:?}"
    );
    assert_eq!(wire.publishes(), 0, "no list was sent");
    let again = scene.revoke(&scene.key_b, &wire).await;
    assert_eq!(
        revoked_as(&again),
        Some((3, true)),
        "the revocation without the fault succeeds: {again:?}"
    );
}

/// K2b (HOLDER AMEND R1): the `published` flag of the result read is true only
/// when the bytes the node serves are the bytes this call kept, never by version
/// equality. Another device's list at the same version that also revokes `B`
/// reaches the node in place of this device's publish: the revocation is done,
/// and it is not this call's publication.
#[tokio::test(flavor = "multi_thread")]
async fn a_sibling_list_at_the_same_version_that_revokes_the_key_is_not_this_calls_publication() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    let mut sibling = scene.listed.clone();
    sibling.revoke(&scene.key_b).unwrap();
    let sibling_bytes = support::signed_device_list(&scene.account, 3, &sibling);
    wire.begin(Fault::SwapPublish(sibling_bytes.clone()));

    let result = scene.revoke(&scene.key_b, &wire).await;

    assert_eq!(
        revoked_as(&result),
        Some((3, false)),
        "R1 finds the revocation served, in another device's list: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "one publish request reached the wire");
    assert_eq!(
        scene.kept_version(),
        3,
        "this device kept its own version 3"
    );
    assert_eq!(
        scene.served_bytes().await,
        sibling_bytes,
        "the node serves the sibling's list"
    );
}

/// KR6: a refusal after the keep that is neither `STALE` nor `CONFLICT` (the
/// node answers `INVALID`) still means the list is kept: the fact is the keep,
/// not a lost answer. The gated reconcile then finishes the revocation.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_after_the_keep_is_kept_and_the_gated_reconcile_finishes_it() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::RefusePublish(ErrorCode::Invalid));

    let result = scene.revoke(&scene.key_b, &wire).await;

    let error = error_of(result, "the node refused the publish");
    assert!(
        error.kept(),
        "the keep returned before the refusal: {error:?}"
    );
    assert_eq!(scene.kept_version(), 3, "A kept version 3");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((4, true)),
        "the gated reconcile finishes it: {reconciled:?}"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// K6 (added by the T card): the publication of a reconcile is a publication
/// too (R2): when its list was kept and never reached the node, the error says
/// so, and the next gated reconcile signs the join above the kept version and
/// publishes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_publication_that_never_reached_the_node_is_kept_and_the_next_reconcile_finishes_it()
 {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;
    wire.begin(Fault::DropPublish);

    let first = scene.reconcile(&wire).await;

    let error = error_of(first, "the reconcile publish never reached the node");
    assert!(
        error.kept(),
        "the keep of the reconcile returned: {error:?}"
    );
    assert_eq!(scene.kept_version(), 4, "the reconcile kept version 4");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    wire.begin(Fault::Clean);
    let second = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&second),
        Some((5, true)),
        "the next reconcile signs above the kept version 4: {second:?}"
    );
    assert_eq!(
        wire.publishes(),
        1,
        "one list, accepted at the first request"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// K2 for R4: the node took the list the reconcile signed and the answer was
/// lost. The result is read from the served list (R1): published, one list.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_whose_answer_is_lost_after_the_node_took_it_is_read_back() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;
    wire.begin(Fault::LosePublishAnswer);

    let result = scene.reconcile(&wire).await;

    assert_eq!(
        reconciled_as(&result),
        Some((4, true)),
        "R1 finds the joined list at the node: {result:?}"
    );
    assert_eq!(wire.publishes(), 1, "nothing was signed or sent again");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// KR7 (added by the T card): a reconcile whose fetch of the served list fails
/// signs nothing and keeps nothing (the fetch comes before the signing), and
/// the error says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconcile_that_cannot_fetch_the_list_signs_and_keeps_nothing() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_but_unpublished(&wire).await;
    wire.begin(Fault::FailFetch);

    let result = scene.reconcile(&wire).await;

    let error = error_of(result, "the fetch of the served list failed");
    assert!(!error.kept(), "no keep of this call returned: {error:?}");
    assert_eq!(wire.publishes(), 0, "nothing was signed or sent");
    assert_eq!(scene.kept_version(), 3, "the kept list is unchanged");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
}
