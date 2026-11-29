// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewer's counterexamples to a revocation that no node confirmed (spec
//! section 3.2, "A revocation that no node confirmed"; row D14 of section
//! 3.2.1; section 3.8.9; ADR 0027 section 2.4): the shapes an attacker, a
//! flaky network or a second call of the user can produce that the acceptance
//! tests of the sibling module `kept` do not try. Each test names its shape and
//! the wrong result it catches:
//!
//! - a lost request whose one result read fails too: the read's own error
//!   replaces the kept fact, and the user is told nothing was kept;
//! - a request the node took, whose answer is lost and whose read fails: the
//!   reconcile signs again over a list the node already serves (a burnt
//!   version);
//! - the user revokes the kept key again: "already revoked" is read from the
//!   kept list instead of the served one, a success while the node still lists
//!   the key active;
//! - the bypass through the next gated action (rule 3): a
//!   removed device publishes its kept self-revocation inside the revocation
//!   of a sibling;
//! - a node that lies `STALE` to the reconcile: it makes the device sign list
//!   after list, or the typed end loses the kept fact;
//! - two gated revocations of one profile interleave: a base read before an
//!   await of the other call loses a tombstone, or the kept and the served
//!   lists differ.
//!
//! As in `kept`, everything is real except the faults: a real `pigeon-node`
//! binary on the loopback address, real seeds and signatures, a real
//! `SQLCipher` profile at the test cost. The faults live in one wrapper of the
//! connection ([`Flaky`]), which counts every request. The scene is built again
//! here because the one of `kept` is private to its module.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        device_list::{DeviceStatus, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_sdk::{
    Libp2pConnector, OwnDeviceState, Profile, PublishRequest, ReconcileError, Reconciled,
    RevocationError, Revoked,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    own_recheck::{UniformDraw, check_own_device_list},
    port::{DirectoryConnector, DirectoryNode, ViaClient},
};

use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const PASSWORD: &str = "kept revocation counterexample password";
/// The request rate and burst of the node: every connection of a test comes
/// from one loopback prefix, and the default bucket is a limiter these tests
/// are not about.
const REQUESTS_PER_SECOND: &str = "200";
/// The version the lying node names in its `STALE`: the one the device just
/// sent, which the node does not serve.
const LIED_CURRENT: u64 = 4;

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn fresh_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// What the wrapper does to the `DeviceList` requests of a phase.
#[derive(Clone, Copy)]
enum Fault {
    /// Every request goes through.
    Clean,
    /// The publish never reaches the node, and every fetch after it fails on
    /// the wire.
    DropPublishThenBlind,
    /// The node takes the publish, its answer is lost, and every fetch after
    /// it fails on the wire.
    LoseAnswerThenBlind,
    /// The node is not asked: `STALE` naming `current` comes back in its
    /// place. The fetches go through, so the node shows no newer list.
    LieStale { current: u64 },
}

/// The fault of a phase and its counters; shared by every connection a test
/// opens.
struct Wire {
    fault: Mutex<Fault>,
    publish_seen: AtomicBool,
    publishes: AtomicUsize,
    requests: AtomicUsize,
}

impl Wire {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fault: Mutex::new(Fault::Clean),
            publish_seen: AtomicBool::new(false),
            publishes: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
        })
    }

    /// Starts a phase: `fault` from now on, the counters at zero.
    fn begin(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
        self.publish_seen.store(false, Ordering::SeqCst);
        self.publishes.store(0, Ordering::SeqCst);
        self.requests.store(0, Ordering::SeqCst);
    }

    /// The `DeviceList` publish requests of this phase.
    fn publishes(&self) -> usize {
        self.publishes.load(Ordering::SeqCst)
    }

    /// Every request of this phase.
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
        let fault = *self.wire.fault.lock().unwrap();
        let publish = matches!(
            request,
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        let fetch = matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: RecordKind::DeviceList,
                ..
            }
        );
        if publish {
            self.wire.publishes.fetch_add(1, Ordering::SeqCst);
        }
        let blind = fetch && self.wire.publish_seen.load(Ordering::SeqCst);
        if publish {
            self.wire.publish_seen.store(true, Ordering::SeqCst);
        }
        match fault {
            Fault::DropPublishThenBlind if publish || blind => Err(TransportError::TimedOut),
            Fault::LoseAnswerThenBlind if publish => {
                self.inner.request(request, via).await?;
                Err(TransportError::TimedOut)
            }
            Fault::LoseAnswerThenBlind if blind => Err(TransportError::TimedOut),
            Fault::LieStale { current } if publish => Ok(DirectoryResponse::stale(current)),
            Fault::Clean
            | Fault::DropPublishThenBlind
            | Fault::LoseAnswerThenBlind
            | Fault::LieStale { .. } => self.inner.request(request, via).await,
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

/// The account of four devices: `A`, the profile under test, and the keys
/// `B`, `C` and `E` that other devices listed in version 2. `A` learned that
/// list, so its kept list is version 2 and it can revoke `B`.
struct Scene {
    _node: NodeProcess,
    address: String,
    seed: String,
    account_id: AccountId,
    doc: VerifiedIdentityDoc,
    profile: Profile,
    key_a: DeviceAuthPublicKey,
    key_b: DeviceAuthPublicKey,
    key_c: DeviceAuthPublicKey,
    key_e: DeviceAuthPublicKey,
    _folder: tempfile::TempDir,
}

impl Scene {
    async fn start() -> Self {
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
        let (confirmed, texts) = confirm_new_identity();
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("a.db");
        let identity = confirmed
            .open_profile_in(
                &path,
                PASSWORD.as_bytes(),
                &support::test_cost_environment(),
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
        let doc = records.identity_doc().clone();
        drop(identity);
        let account =
            Account::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let account_id = account.account_id().unwrap();
        let (key_b, key_c, key_e) = (fresh_key(), fresh_key(), fresh_key());
        // Version 2 starts from the published version 1, each key under the
        // `added_at` it carries, as a writer copies it (spec §3.10.4 point 7.1).
        let mut listed = records.device_list().devices().clone();
        listed.add(id(2), key_b).unwrap();
        listed.add(id(3), key_c).unwrap();
        listed.add(id(4), key_e).unwrap();
        directory_of(&address)
            .await
            .publish_record(
                RecordKind::DeviceList,
                support::signed_device_list(&account, 2, &listed),
                support::TestSender::new().permit(),
            )
            .await
            .unwrap();
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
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
            seed: texts.canonical,
            account_id,
            doc,
            profile,
            key_a,
            key_b,
            key_c,
            key_e,
            _folder: folder,
        };
        assert_eq!(scene.kept_version(), 2, "precondition: A kept version 2");
        assert_eq!(scene.served().await.version(), 2, "precondition: node v2");
        scene
    }

    fn authorization(&self) -> pigeon_sdk::UserAuthorization {
        self.profile.authorize(PASSWORD.as_bytes()).unwrap()
    }

    /// The `DeviceList` this profile kept.
    fn kept(&self) -> VerifiedDeviceList {
        let records = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("the profile kept a list");
        records.device_list().clone()
    }

    fn kept_version(&self) -> u64 {
        self.kept().version()
    }

    /// The `DeviceList` the node serves now, read and verified as a holder of
    /// the seed with no profile reads it.
    async fn served(&self) -> VerifiedDeviceList {
        let bytes = directory_of(&self.address)
            .await
            .fetch_device_list(*self.account_id.as_bytes())
            .await
            .unwrap()
            .for_recovery(
                &crate::support::test_seed::from_provisioning(self.seed.as_bytes()).unwrap(),
            )
            .unwrap();
        VerifiedDeviceList::verify(&bytes, self.doc.keys(), None).unwrap()
    }

    /// Asserts the version the node serves, the keys it lists active and the
    /// keys it lists revoked.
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

    /// `A` revokes `key` behind a fresh authorization, through the fault of
    /// `wire`.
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

    /// `A` reconciles behind a fresh authorization, through the fault of
    /// `wire`.
    async fn reconcile(&self, wire: &Arc<Wire>) -> Result<Reconciled, ReconcileError> {
        let mut directory = flaky(&self.address, wire).await;
        self.profile
            .reconcile_device_list(self.authorization(), &mut directory, &[])
            .await
    }

    /// The kept state: the publish of the revocation of `B` never reached the
    /// node and no read could show it. The node serves version 2 with `B`
    /// active; `A` kept version 3, which revokes it.
    async fn kept_and_unread(&self, wire: &Arc<Wire>) -> RevocationError {
        wire.begin(Fault::DropPublishThenBlind);
        let result = self.revoke(&self.key_b, wire).await;
        let error = error_of(result, "the publish never reached the node");
        assert_eq!(self.kept_version(), 3, "precondition: A kept version 3");
        self.assert_served(2, &[&self.key_b], &[]).await;
        error
    }
}

/// The error of `result`, asserting that it is one.
fn error_of<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, what: &str) -> E {
    assert!(result.is_err(), "{what}: expected an error, got {result:?}");
    result.err().unwrap()
}

fn revoked_as(result: &Result<Revoked, RevocationError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|revoked| (revoked.version, revoked.published))
}

fn reconciled_as(result: &Result<Reconciled, ReconcileError>) -> Option<(u64, bool)> {
    result
        .as_ref()
        .ok()
        .map(|reconciled| (reconciled.version, reconciled.published))
}

/// The publish never reached the node, and the one fetch that reads the
/// result fails as well. The fetch is the read of rule (1), not the cause of
/// the failure: the list was kept, so the error says it was kept, the rows show
/// `B` revoked, and the gated reconcile publishes the join above the kept
/// version.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_publish_whose_result_read_fails_too_stays_kept_and_the_gated_reconcile_publishes_it()
 {
    let scene = Scene::start().await;
    let wire = Wire::new();

    let error = scene.kept_and_unread(&wire).await;

    assert!(error.kept(), "the keep of this call returned: {error:?}");
    assert_eq!(wire.publishes(), 1, "one list left the device");
    assert_eq!(
        scene.row_state(&scene.key_b),
        Some(OwnDeviceState::Revoked),
        "the rows show B revoked here"
    );
    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((4, true)),
        "the gated reconcile publishes the kept tombstone: {reconciled:?}"
    );
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The node took the list, the answer was lost and the result read failed:
/// the call cannot know, so it says the list is kept. The node already serves
/// that list, so the gated reconcile that the failure text names signs
/// nothing and sends no list: it reports the served version, unpublished.
#[tokio::test(flavor = "multi_thread")]
async fn a_publish_the_node_took_whose_result_read_fails_stays_kept_and_the_reconcile_signs_nothing()
 {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::LoseAnswerThenBlind);

    let result = scene.revoke(&scene.key_b, &wire).await;

    let error = error_of(result, "no answer and no read");
    assert!(error.kept(), "the keep of this call returned: {error:?}");
    assert_eq!(wire.publishes(), 1, "one list left the device");
    scene
        .assert_served(
            3,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
    wire.begin(Fault::Clean);
    let reconciled = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&reconciled),
        Some((3, false)),
        "the node serves the kept list: nothing to sign: {reconciled:?}"
    );
    assert_eq!(wire.publishes(), 0, "no list was sent");
    assert_eq!(scene.kept_version(), 3, "no version was burnt");
}

/// The user revokes again a key whose revocation is kept and that no node
/// serves. Whether the key is already revoked is read from the served list,
/// never from the kept one: the call publishes a list that revokes it, above
/// the kept version, and does not report the revocation done while the node
/// still lists the key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_revocation_of_a_kept_key_that_no_node_serves_publishes_it() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    let first = scene.kept_and_unread(&wire).await;
    assert!(first.kept(), "precondition: the first call kept: {first:?}");

    wire.begin(Fault::Clean);
    let again = scene.revoke(&scene.key_b, &wire).await;

    assert_eq!(
        revoked_as(&again),
        Some((4, true)),
        "the second call publishes the revocation: {again:?}"
    );
    assert_eq!(wire.publishes(), 1, "one list");
    scene
        .assert_served(
            4,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// The bypass through the next gated action (rule 3): a
/// device that kept the revocation of its own key, which no node confirmed, is
/// removed. A revocation of another device would carry the kept tombstone of
/// its own key to the node, so it is refused before any request, keeps
/// nothing, and the node still lists the own key and the chosen key active.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_revokes_no_other_device_so_its_kept_tombstone_never_leaves() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::DropPublishThenBlind);
    let mut directory = flaky(&scene.address, &wire).await;
    let own = scene
        .profile
        .publish_own_key_revocation(scene.authorization(), &mut directory)
        .await;
    let own = error_of(own, "the self-revocation never reached the node");
    assert!(
        own.kept(),
        "precondition: the self-revocation kept: {own:?}"
    );
    assert_eq!(
        scene.row_state(&scene.key_a),
        Some(OwnDeviceState::Removed),
        "precondition: the keep removed this device"
    );

    wire.begin(Fault::Clean);
    let result = scene.revoke(&scene.key_c, &wire).await;

    let error = error_of(result, "a removed device revokes nothing");
    assert!(
        matches!(error, RevocationError::Sdk(SdkError::OwnDeviceRemoved)),
        "refused as removed: {error:?}"
    );
    assert!(!error.kept(), "the refused call kept nothing: {error:?}");
    assert_eq!(wire.requests(), 0, "no request, no fetch either");
    assert_eq!(scene.kept_version(), 3, "nothing was signed or kept");
    scene
        .assert_served(2, &[&scene.key_a, &scene.key_c], &[])
        .await;
}

/// A node lies: it answers `STALE` to the reconcile's list and serves no newer
/// list. The refusal is believed no further than a served list shows (proof of
/// `STALE`), so the device signs one list, not one per lie up to the bound of
/// LV15, and the error says that the join is kept. A clean reconcile then
/// publishes it above the kept version.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_answers_stale_without_a_newer_list_gets_one_list_and_the_join_stays_kept() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    scene.kept_and_unread(&wire).await;
    wire.begin(Fault::LieStale {
        current: LIED_CURRENT,
    });

    let lied = scene.reconcile(&wire).await;

    let error = error_of(lied, "the node refused as stale");
    assert!(
        matches!(error, ReconcileError::StaleNotConfirmed),
        "the refusal is not believed: {error:?}"
    );
    assert!(error.kept(), "the join is kept: {error:?}");
    assert_eq!(wire.publishes(), 1, "one list, not one per lie");
    assert_eq!(scene.kept_version(), 4, "the reconcile kept version 4");
    scene.assert_served(2, &[&scene.key_b], &[]).await;
    wire.begin(Fault::Clean);
    let finished = scene.reconcile(&wire).await;
    assert_eq!(
        reconciled_as(&finished),
        Some((5, true)),
        "a clean reconcile publishes above the kept version: {finished:?}"
    );
    scene
        .assert_served(
            5,
            &[&scene.key_a, &scene.key_c, &scene.key_e],
            &[&scene.key_b],
        )
        .await;
}

/// Two gated revocations of one profile run at once (two front-end actions,
/// one open): whatever order the node sees, no tombstone is lost. Both calls
/// end `Ok`, at least one of them published, the node serves `B` and `C`
/// revoked, and the list kept here is the list the node serves.
#[tokio::test(flavor = "multi_thread")]
async fn two_revocations_at_once_on_one_profile_lose_no_tombstone() {
    let scene = Scene::start().await;
    let wire = Wire::new();
    wire.begin(Fault::Clean);

    let (of_b, of_c) = tokio::join!(
        scene.revoke(&scene.key_b, &wire),
        scene.revoke(&scene.key_c, &wire)
    );

    let (b, c) = (revoked_as(&of_b), revoked_as(&of_c));
    assert!(
        b.is_some() && c.is_some(),
        "both calls end Ok: {of_b:?}, {of_c:?}"
    );
    assert!(
        b.is_some_and(|(_, published)| published) || c.is_some_and(|(_, published)| published),
        "at least one call published: {of_b:?}, {of_c:?}"
    );
    let served = scene.served().await;
    scene
        .assert_served(
            served.version(),
            &[&scene.key_a, &scene.key_e],
            &[&scene.key_b, &scene.key_c],
        )
        .await;
    let kept = scene.kept();
    assert_eq!(kept.version(), served.version(), "kept and served versions");
    assert_eq!(
        kept.devices(),
        served.devices(),
        "the kept list is the served one"
    );
}
