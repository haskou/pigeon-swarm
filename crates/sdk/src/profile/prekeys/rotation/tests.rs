// SPDX-License-Identifier: AGPL-3.0-only
//! The static prekey step (spec 3.2.1 rows P1 to P5; ADR 0014 section 2.6.1):
//! when it rotates and when it signs, writes and sends nothing (row P1), the one
//! transaction before the request, and the seed opened only when the rotation
//! is due. What the node answers is in `answers`, the record in `record`, the
//! times later than the clock in `clock_ahead`, the schedule over many opens and
//! networks in `schedule`. A real profile, real libsignal keys and real signed
//! bundles; the double replaces the node.

use std::{collections::VecDeque, future::Future, time::Duration};

use pigeon_core::registration::{FIRST_VERSION, network_ids, resign::SignedFloor};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    identity_records::{RecordSigner, device_list::DeviceSet},
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivatePrekeys, StaticPrekeyIds, generate_static_prekeys_with_registration_id},
};
use pigeon_platform::clock::{Clock, ManualClock};
use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use pigeon_store::key_files::PlatformFiles;

use super::{RECORD_NAME, RotationError};
use crate::{
    directory::DirectoryClient,
    error::TransportError,
    hook_slot::{self, Armed, Hook, HookSlot},
    port::{DirectoryNode, ViaClient},
    profile::{
        Profile, ProfileError,
        environment::Environment,
        pending_publication::{
            PendingPublication,
            signed_floor::{SIGNED_FLOOR_RECORD_NAME, StoredFloor},
        },
    },
    test_support::signing,
};

mod answers;
mod clock_ahead;
mod ended;
mod log;
pub(crate) mod planted;
mod record;
mod removed;
mod rival;
mod schedule;
mod wipe;

const PASSWORD: &[u8] = b"static prekey rotation test password";
/// The peer id of the node of the first publication's batch.
const NODE: &[u8] = b"the intro node";
const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/the-intro-node";
/// The network the devices of these tests open.
const PUBLIC: &[u8] = b"public";
/// A Unix second in 2026: the creation of the first pair of every device here.
const CREATED: u64 = 1_790_000_000;
/// The rotation period R and the grace G, in seconds, as literals (2 592 000).
const PERIOD: u64 = 2_592_000;
const GRACE: u64 = 2_592_000;
/// The first rotation of a device that opens exactly when its pair is due.
const ROTATED: u64 = CREATED + PERIOD;
/// One day in seconds.
const DAY: u64 = 86_400;

thread_local! {
    /// What runs between the read of the records and their one transaction
    /// (see `between_read_and_write`); empty unless a test sets it.
    static BETWEEN_READ_AND_WRITE: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs when the double of the node has a bundle and has not answered
    /// it yet; empty unless a test sets it.
    static BEFORE_ANSWER: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Runs the hook of this test, if it set one.
pub(super) fn run_between_read_and_write_hook() {
    hook_slot::run(&BETWEEN_READ_AND_WRITE, |hook| hook());
}

fn set_between_read_and_write(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BETWEEN_READ_AND_WRITE, Box::new(hook))
}

fn set_before_answer(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_ANSWER, Box::new(hook))
}

fn seed_bytes() -> &'static [u8; 64] {
    pigeon_crypto::mothers::provisioning_a()
}

// ---- the device ------------------------------------------------------------

/// A profile file on disk, the profile open on it and the wall clock it reads,
/// which the test moves.
struct Device {
    directory: tempfile::TempDir,
    profile: Profile,
    clock: ManualClock,
}

impl Device {
    /// A profile that published nothing, its wall clock at [`CREATED`].
    fn fresh() -> Self {
        let clock = ManualClock::at_unix_secs(CREATED);
        let directory = tempfile::tempdir().unwrap();
        let profile = open(&directory, &clock);
        Self {
            directory,
            profile,
            clock,
        }
    }

    /// A profile that kept its first publication (bundle version 1, a batch of
    /// two keys, the pair created at [`CREATED`]) and stopped before the node
    /// took it: the publication is interrupted.
    fn interrupted() -> Self {
        let device = Self::fresh();
        let (pending, private) = first_publication(&device.profile, &device.clock);
        device
            .profile
            .keep_publication::<ProfileError>(&pending, &private)
            .unwrap();
        device
    }

    /// As [`Self::interrupted`], and the node took both messages at
    /// [`CREATED`]: the publication is published, the signed counter at 1.
    fn published() -> Self {
        let device = Self::interrupted();
        device.profile.finish_publication(CREATED).unwrap();
        device
    }

    /// The app started again at the Unix second `at`: the profile is dropped
    /// and opened again from its files.
    fn reopened_at(self, at: u64) -> Self {
        let Self {
            directory,
            profile,
            clock,
        } = self;
        drop(profile);
        move_to_seconds(&clock, at);
        let profile = open(&directory, &clock);
        Self {
            directory,
            profile,
            clock,
        }
    }

    /// Another handle on the file, the way another process holds it.
    fn rival(&self) -> Profile {
        Profile::sharing_the_file(|| open(&self.directory, &self.clock))
    }

    /// Moves the wall clock of the profile to the Unix second `at`.
    fn at(&self, at: u64) {
        move_to_seconds(&self.clock, at);
    }

    /// Moves the wall clock of the profile to `millis` since the epoch.
    fn at_millis(&self, millis: u64) {
        move_to_millis(&self.clock, millis);
    }

    /// The held set.
    fn held(&self) -> PrivatePrekeys {
        held_of(&self.profile).unwrap()
    }

    /// The ids of the current pair.
    fn current(&self) -> StaticPrekeyIds {
        self.held().static_prekey_ids()
    }

    /// The ids of the retired pair, while one is held.
    fn retired(&self) -> Option<StaticPrekeyIds> {
        self.held().retired_prekey_ids()
    }

    /// The stored bytes of `prekeys.rotation.v1`.
    fn record(&self) -> Option<Vec<u8>> {
        record_of(&self.profile)
    }

    /// The bundle the record keeps, read by its layout here, not by the reader
    /// under test.
    fn kept_bundle(&self) -> DeviceBundle {
        let record = self.record().expect("a rotation record");
        DeviceBundle::decode(&record[9..]).expect("the record ends with a bundle")
    }

    /// The Unix second the record says the rotation was made at.
    fn kept_rotated_at(&self) -> u64 {
        let record = self.record().expect("a rotation record");
        u64::from_be_bytes(record[1..9].try_into().unwrap())
    }

    /// The highest bundle version signed.
    fn signed_version(&self) -> u64 {
        signed_floor_of(&self.profile).bundle_version
    }

    /// What the step may change, as stored.
    fn snapshot(&self) -> Snapshot {
        Snapshot::of(&self.profile)
    }

    /// Runs one static step at `node` and hands the node back.
    async fn step(&self, node: BundleNode) -> (Result<(), RotationError>, BundleNode) {
        step(&self.profile, node).await
    }
}

/// Opens the profile of `directory` with `clock` as its wall clock.
fn open(directory: &tempfile::TempDir, clock: &ManualClock) -> Profile {
    Profile::open_in(
        &directory.path().join("profile.db"),
        PASSWORD,
        &crate::test_support::seed::from_provisioning(seed_bytes()).unwrap(),
        &PlatformFiles,
        &Environment::for_open().with_wall_clock(clock.wall_clock()),
    )
    .unwrap()
}

fn move_to_seconds(clock: &ManualClock, at: u64) {
    move_to_millis(clock, at * 1000);
}

fn move_to_millis(clock: &ManualClock, millis: u64) {
    let target = std::time::UNIX_EPOCH + Duration::from_millis(millis);
    let now = clock.now();
    match target.duration_since(now) {
        Ok(forward) => clock.advance(forward),
        Err(_) => clock.set_back(now.duration_since(target).unwrap()),
    }
}

/// The first publication of the profile's device: its static pair created on
/// `clock`, signed at bundle version 1, and a batch of two keys for [`NODE`].
fn first_publication(
    profile: &Profile,
    clock: &ManualClock,
) -> (PendingPublication, PrivatePrekeys) {
    let seed = crate::test_support::seed::from_provisioning(seed_bytes()).unwrap();
    let identity = seed.identity().unwrap();
    let own_keys = pigeon_core::account::seed_account_keys(&seed).unwrap();
    let account_id = *own_keys.account_id();
    let device_id = profile.device_id();
    let key: &DeviceAuthKey = profile.device_key_for_test();
    let (public, mut private) = generate_static_prekeys_with_registration_id(
        &identity,
        device_id.to_crypto(),
        profile.signer().registration_id(),
        clock,
    )
    .unwrap();
    let bundle = sign_device_bundle(key, &own_keys, 1, &public).unwrap();
    let (one_time, secrets) = generate_one_time_prekeys(2, &|_| false).unwrap();
    let batch = sign_prekey_batch(
        key,
        NODE,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: device_id.to_crypto(),
            sequence: 1,
            one_time_prekeys: one_time,
        },
    )
    .unwrap();
    private.add_one_time_prekeys(secrets).unwrap();
    (
        PendingPublication::new(NODE.to_vec(), ADDRESS.to_owned(), bundle, batch),
        private,
    )
}

fn held_of(profile: &Profile) -> Option<PrivatePrekeys> {
    profile
        .vault
        .private_prekeys(
            &profile.database,
            profile.signer().registration_id(),
            profile.device_id().to_crypto(),
        )
        .unwrap()
}

fn record_of(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(RECORD_NAME)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

fn signed_floor_of(profile: &Profile) -> SignedFloor {
    StoredFloor::read(profile).unwrap().floor
}

/// The records the step writes, as stored: equal snapshots mean nothing was
/// written.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    sealed: Option<Vec<u8>>,
    record: Option<Vec<u8>>,
    signed_floor: Option<Vec<u8>>,
}

impl Snapshot {
    fn of(profile: &Profile) -> Self {
        let sealed = profile
            .vault
            .sealed_prekeys(
                &profile.database,
                profile.signer().registration_id(),
                profile.device_id().to_crypto(),
            )
            .unwrap()
            .map(|held| held.sealed.to_vec());
        Self {
            sealed,
            record: record_of(profile),
            signed_floor: profile.stored_signed_floor_record().unwrap(),
        }
    }
}

/// The device removed by a list its account signed without it (the first list
/// of the account is kept first, as the creation does).
fn remove_this_device(profile: &Profile) {
    let account = profile.account(seed_bytes()).unwrap();
    let records = signing::first_records(
        &account,
        profile.device_key_for_test(),
        network_ids(&[PUBLIC.to_vec()]).unwrap(),
        &pigeon_platform::clock::SystemClock,
    )
    .unwrap();
    let id = account.account_id().unwrap();
    profile
        .keep_created_records(
            &id,
            &records.identity_doc,
            &records.device_list,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    let own_key = profile.signer().public_key().unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(profile.device_id().to_crypto(), own_key)
        .unwrap();
    let sibling = pigeon_crypto::mothers::device_auth_public_key();
    devices.add(DeviceId::new(2).unwrap(), sibling).unwrap();
    devices.revoke(&own_key).unwrap();
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let removing = signing::device_list(
        &RecordSigner::new(&identity, &identity_pq).unwrap(),
        FIRST_VERSION + 1,
        &devices,
    )
    .unwrap();
    profile
        .observe_received_own_list(&id, account.keys().unwrap(), &removing)
        .unwrap();
}

// ---- the node --------------------------------------------------------------

/// What the double answers to a bundle.
#[derive(Clone, Copy, Debug)]
enum Answer {
    /// The node stored the bundle: it answers the version it was sent.
    Confirm,
    /// Answers this version, whatever the bundle held.
    Version(u64),
    /// Refuses with the code.
    Refuse(ErrorCode),
    /// Answers `STALE` with this floor.
    Stale(u64),
    /// The request times out: nothing is known of what the node did.
    TimedOut,
    /// An answer of another kind than the one a bundle gets.
    OtherKind,
    /// An answer that does not decode.
    Unreadable,
}

/// A node's directory connection that keeps the bundles it was sent.
/// Stays a hand double: it keeps the bundles it is sent and answers each from a
/// script, which `Mesh` does not keep.
struct BundleNode {
    peer_id: Vec<u8>,
    /// The answers of the next bundles, one each.
    script: VecDeque<Answer>,
    /// The answer once the script is used.
    answer: Answer,
    /// Every bundle it was sent, in order.
    bundles: Vec<DeviceBundle>,
    /// How many requests of another kind it was sent.
    other_requests: usize,
    /// The kind of every request it was sent, in order: [`BUNDLE`] or
    /// [`OTHER`].
    requests: Vec<&'static str>,
}

/// The kind of a request that carries a bundle.
const BUNDLE: &str = "bundle";
/// The kind of every other request (the refill sends its batch this way).
const OTHER: &str = "other";

impl BundleNode {
    /// The intro node, answering every bundle with `answer`.
    fn answering(answer: Answer) -> Self {
        Self::at(NODE, answer)
    }

    /// The node `peer_id`, answering every bundle with `answer`.
    fn at(peer_id: &[u8], answer: Answer) -> Self {
        Self {
            peer_id: peer_id.to_vec(),
            script: VecDeque::new(),
            answer,
            bundles: Vec::new(),
            other_requests: 0,
            requests: Vec::new(),
        }
    }

    /// The intro node, answering confirmations.
    fn confirming() -> Self {
        Self::answering(Answer::Confirm)
    }

    /// Nothing at all reached this node.
    fn saw_nothing(&self) -> bool {
        self.bundles.is_empty() && self.other_requests == 0
    }

    /// The one bundle it was sent.
    fn only_bundle(&self) -> &DeviceBundle {
        assert_eq!(self.bundles.len(), 1, "one bundle was expected");
        &self.bundles[0]
    }

    fn answer_bundle(&mut self, bundle: DeviceBundle) -> Result<DirectoryResponse, TransportError> {
        let version = bundle.version;
        self.bundles.push(bundle);
        self.requests.push(BUNDLE);
        hook_slot::run(&BEFORE_ANSWER, |hook| hook());
        match self.script.pop_front().unwrap_or(self.answer) {
            Answer::Confirm => Ok(DirectoryResponse::PublishBundle { version }),
            Answer::Version(version) => Ok(DirectoryResponse::PublishBundle { version }),
            Answer::Refuse(code) => Ok(DirectoryResponse::error(code)),
            Answer::Stale(current) => Ok(DirectoryResponse::stale(current)),
            Answer::TimedOut => Err(TransportError::TimedOut),
            Answer::OtherKind => Ok(DirectoryResponse::PublishPrekeys {
                stored: 0,
                rejected: 0,
            }),
            Answer::Unreadable => Err(TransportError::request(std::io::Error::other(
                "the answer does not decode",
            ))),
        }
    }
}

impl DirectoryNode for BundleNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let result = match request {
            DirectoryRequest::PublishBundle(bundle) => self.answer_bundle(*bundle),
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::PublishPrekeys(_)
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => {
                self.other_requests += 1;
                self.requests.push(OTHER);
                Err(TransportError::UnexpectedResponse)
            }
        };
        std::future::ready(result)
    }
}

/// Runs the wipe and then the static step of `profile` at `node`, the order of a round that read
/// every queue to the end, and hands the node back.
async fn step(profile: &Profile, node: BundleNode) -> (Result<(), RotationError>, BundleNode) {
    planted::wipe_what_is_due(profile);
    let mut directory = DirectoryClient::new(node);
    let result = profile
        .keep_static_prekeys(&mut directory, &profile.use_for_tests(PUBLIC))
        .await;
    (result.map(drop), directory.into_node())
}

/// Asserts that the step of `device` at `node` rotated the pair: the record
/// holds the bundle of the new pair at `version`, made at `at`; the old pair
/// is the retired one; the counter is at `version`; the node got that bundle.
fn assert_rotated(device: &Device, old: StaticPrekeyIds, version: u64, at: u64, node: &BundleNode) {
    let current = device.current();
    assert_ne!(current, old, "a new pair");
    assert_eq!(device.retired(), Some(old), "the old pair is retired");
    let kept = device.kept_bundle();
    assert_eq!(kept.version, version);
    assert_eq!(kept.signed_prekey.id, current.signed_prekey_id());
    assert_eq!(kept.kyber_prekey.id, current.kyber_prekey_id());
    assert_eq!(device.kept_rotated_at(), at);
    assert_eq!(device.signed_version(), version, "the counter is raised");
    assert_eq!(node.bundles.last(), Some(&kept), "the kept bytes were sent");
}

// ---- P1: when the pair rotates ----------------------------------------------

#[tokio::test]
async fn a_pair_one_second_short_of_the_period_signs_writes_and_sends_nothing_and_at_the_period_it_rotates()
 {
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED - 1);
    let before = device.snapshot();

    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(result.is_ok(), "{result:?}");
    assert!(node.saw_nothing(), "nothing was sent");
    assert_eq!(device.snapshot(), before, "nothing was written");

    device.at(ROTATED);
    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(result.is_ok(), "{result:?}");
    assert_rotated(&device, old, 2, ROTATED, &node);
    assert_eq!(node.bundles.len(), 1, "one request");
    let bundle = node.only_bundle();
    let first = first_bundle_fields(&device);
    assert_eq!(
        (
            bundle.account_id,
            bundle.device_id,
            bundle.identity_public_key,
            bundle.device_auth_public_key,
            bundle.registration_id
        ),
        first,
        "the own account, device and keys"
    );
}

/// The account, device id, identity key, device key and registration id of the
/// device's bundles, read from a bundle the product signer makes.
fn first_bundle_fields(device: &Device) -> ([u8; 32], u8, [u8; 33], [u8; 33], u32) {
    let (pending, _) = first_publication(&device.profile, &device.clock);
    let (bundle, _) = pending.into_messages();
    (
        bundle.account_id,
        bundle.device_id,
        bundle.identity_public_key,
        bundle.device_auth_public_key,
        bundle.registration_id,
    )
}

#[tokio::test]
async fn a_clock_without_a_time_or_before_the_creation_signs_writes_and_sends_nothing() {
    let device = Device::published();
    let old = device.current();
    let before = device.snapshot();
    for (name, millis) in [
        ("before the creation", CREATED * 1000 - 1),
        ("long before the creation", 1),
    ] {
        device.at_millis(millis);
        let (_, node) = device.step(BundleNode::confirming()).await;
        assert!(node.saw_nothing(), "{name}");
        assert_eq!(device.snapshot(), before, "{name}");
    }
    device.clock.set_back(
        device
            .clock
            .now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap(),
    );
    device.clock.set_back(Duration::from_secs(1));
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert!(node.saw_nothing(), "no time");
    assert_eq!(device.snapshot(), before, "no time");

    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_removed_device_signs_writes_and_sends_nothing() {
    let removed = Device::published();
    remove_this_device(&removed.profile);
    removed.at(ROTATED);
    let before = removed.snapshot();

    let (_, node) = removed.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing());
    assert_eq!(removed.snapshot(), before);
    let listed = Device::published();
    let old = listed.current();
    listed.at(ROTATED);
    let (_, node) = listed.step(BundleNode::confirming()).await;
    assert_rotated(&listed, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_fresh_or_interrupted_publication_signs_writes_and_sends_nothing() {
    for (name, device) in [
        ("fresh", Device::fresh()),
        ("interrupted", Device::interrupted()),
    ] {
        device.at(ROTATED);
        let before = device.snapshot();
        let (_, node) = device.step(BundleNode::confirming()).await;
        assert!(node.saw_nothing(), "{name}");
        assert_eq!(device.snapshot(), before, "{name}");
    }
    let published = Device::published();
    let old = published.current();
    published.at(ROTATED);
    let (_, node) = published.step(BundleNode::confirming()).await;
    assert_rotated(&published, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_signed_counter_with_no_successor_signs_writes_and_sends_nothing() {
    let device = Device::published();
    let mut last = vec![1];
    last.extend_from_slice(&u64::MAX.to_be_bytes());
    last.extend_from_slice(&1_u64.to_be_bytes());
    device
        .profile
        .database
        .put(SIGNED_FLOOR_RECORD_NAME, &last)
        .unwrap();
    device.at(ROTATED);
    let before = device.snapshot();

    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);
    let twin = Device::published();
    let old = twin.current();
    twin.at(ROTATED);
    let (_, node) = twin.step(BundleNode::confirming()).await;
    assert_rotated(&twin, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_device_with_no_signed_counter_rotates_and_sends_nothing() {
    let due = Device::published();
    due.at(ROTATED);
    let holding_a_retired_pair = Device::published();
    holding_a_retired_pair.at(ROTATED);
    let (_, node) = holding_a_retired_pair
        .step(BundleNode::answering(Answer::TimedOut))
        .await;
    assert_eq!(node.bundles.len(), 1, "it rotated and no node confirmed it");

    for (name, device) in [
        ("a due pair", due),
        ("a held retired pair", holding_a_retired_pair),
    ] {
        device
            .profile
            .database
            .delete(SIGNED_FLOOR_RECORD_NAME)
            .unwrap();
        let before = device.snapshot();

        let (result, node) = device.step(BundleNode::confirming()).await;

        assert!(
            matches!(
                result,
                Err(RotationError::Profile(ProfileError::RecordMissing))
            ),
            "{name}: {result:?}"
        );
        assert!(node.saw_nothing(), "{name}");
        assert_eq!(device.snapshot(), before, "{name}");
    }
}

// ---- P1: one transaction before the request -----------------------------------

#[tokio::test]
async fn a_rival_write_between_the_read_and_the_transaction_leaves_none_of_the_three_written() {
    // The rival re-seals the set (new bytes, same keys) every time.
    let device = Device::published();
    let rival = device.rival();
    let armed = set_between_read_and_write(move || {
        let held = rival
            .vault
            .sealed_prekeys(
                &rival.database,
                rival.signer().registration_id(),
                rival.device_id().to_crypto(),
            )
            .unwrap()
            .unwrap();
        rival
            .vault
            .replace_prekeys(
                &rival.database,
                rival.signer().registration_id(),
                rival.device_id().to_crypto(),
                &held.sealed,
                &held.prekeys,
            )
            .unwrap();
    });
    device.at(ROTATED);
    let old = device.current();

    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing(), "nothing left");
    assert_eq!(device.record(), None, "no record");
    assert_eq!(device.retired(), None, "no rotated set");
    assert_eq!(device.current(), old);
    assert_eq!(device.signed_version(), 1, "no raised counter");

    drop(armed);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
}

#[tokio::test]
async fn a_rival_raise_of_the_counter_rolls_back_the_set_and_the_record() {
    let device = Device::published();
    let rival = device.rival();
    let mut raised = 1_u64;
    let armed = set_between_read_and_write(move || {
        raised += 1;
        let mut record = vec![1];
        record.extend_from_slice(&raised.to_be_bytes());
        record.extend_from_slice(&1_u64.to_be_bytes());
        rival
            .database
            .put(SIGNED_FLOOR_RECORD_NAME, &record)
            .unwrap();
    });
    device.at(ROTATED);
    let old = device.current();

    let (_, node) = device.step(BundleNode::confirming()).await;

    assert!(node.saw_nothing(), "nothing left");
    assert_eq!(device.record(), None, "no record");
    assert_eq!(device.retired(), None, "the set is the one before");
    assert_eq!(device.current(), old);
    let rival_version = device.signed_version();

    drop(armed);
    let (_, node) = device.step(BundleNode::confirming()).await;
    assert_rotated(&device, old, rival_version + 1, ROTATED, &node);
}

/// What another handle reads when the request leaves: the record, whether a
/// retired pair is held, and the signed bundle version.
type AtRequest = (Option<Vec<u8>>, bool, u64);

#[tokio::test]
async fn the_record_the_set_and_the_counter_are_on_disk_when_the_request_leaves() {
    let device = Device::published();
    let rival = device.rival();
    let seen: std::rc::Rc<std::cell::RefCell<Option<AtRequest>>> = std::rc::Rc::default();
    let at_request = std::rc::Rc::clone(&seen);
    let _armed = set_before_answer(move || {
        let retired = held_of(&rival)
            .and_then(|held| held.retired_prekey_ids())
            .is_some();
        *at_request.borrow_mut() = Some((
            record_of(&rival),
            retired,
            signed_floor_of(&rival).bundle_version,
        ));
    });
    device.at(ROTATED);

    let (_, node) = device.step(BundleNode::confirming()).await;

    let observed = seen.borrow_mut().take();
    assert!(observed.is_some(), "a bundle reached the node");
    let (record, retired, version) = observed.unwrap();
    assert_eq!(record, device.record(), "the record was written");
    assert!(record.is_some());
    assert!(retired, "the rotated set was written");
    assert_eq!(version, 2, "the counter was raised");
    assert_eq!(node.bundles.len(), 1);
}

// ---- the seed: opened only when the rotation is due --------------------------

#[tokio::test]
async fn a_damaged_sealed_seed_stops_only_a_due_step_and_nothing_is_written() {
    let device = Device::published();
    let mut sealed = device
        .profile
        .database
        .get("seed.sealed.v1")
        .unwrap()
        .unwrap()
        .to_vec();
    sealed[40] ^= 0x01;
    device
        .profile
        .database
        .put("seed.sealed.v1", &sealed)
        .unwrap();
    let before = device.snapshot();

    device.at(CREATED + DAY);
    let (not_due, node) = device.step(BundleNode::confirming()).await;
    assert!(not_due.is_ok(), "the seed is not opened: {not_due:?}");
    assert!(node.saw_nothing());

    device.at(ROTATED);
    let (due, node) = device.step(BundleNode::confirming()).await;

    assert!(
        matches!(due, Err(RotationError::Profile(_))),
        "the seed does not open: {due:?}"
    );
    assert!(node.saw_nothing());
    assert_eq!(device.snapshot(), before);
}

#[tokio::test]
async fn a_damaged_sealed_seed_does_not_stop_a_step_that_holds_a_retired_pair() {
    // A rotation at `ROTATED` whose bundle no node confirmed: the retired pair
    // is held and unstamped.
    let device = Device::published();
    let old = device.current();
    device.at(ROTATED);
    let (_, node) = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert_rotated(&device, old, 2, ROTATED, &node);
    let current = device.current();
    let record = device.record();
    let seed = device
        .profile
        .database
        .get("seed.sealed.v1")
        .unwrap()
        .unwrap()
        .to_vec();
    let mut damaged = seed.clone();
    damaged[40] ^= 0x01;
    device
        .profile
        .database
        .put("seed.sealed.v1", &damaged)
        .unwrap();

    // The held steps read the record against the sealed set, never the seed.
    let confirmed_at = ROTATED + DAY;
    device.at(confirmed_at);
    let (result, node) = device.step(BundleNode::confirming()).await;

    assert!(result.is_ok(), "the seed is not opened: {result:?}");
    assert_eq!(
        node.only_bundle().encode().unwrap(),
        record.as_ref().unwrap()[9..],
        "the kept bytes, byte for byte"
    );
    assert_eq!(device.record(), record, "the record stays");
    assert_eq!(device.signed_version(), 2, "no re-sign");
    assert_eq!(device.retired(), Some(old), "both pairs kept");

    device.at(confirmed_at + GRACE - 1);
    let (result, _) = device.step(BundleNode::answering(Answer::TimedOut)).await;
    assert!(result.is_ok(), "still no seed: {result:?}");
    assert_eq!(device.retired(), Some(old), "the grace of the stamp runs");

    // The confirmation stamped at its time: the pair goes at the stamp plus
    // 30 days (the silent bound would have stamped one second ago and kept it).
    device
        .profile
        .database
        .put("seed.sealed.v1", &seed)
        .unwrap();
    device.at(confirmed_at + GRACE);
    let (result, _) = device.step(BundleNode::confirming()).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        device.retired(),
        Some(current),
        "the stamped pair is wiped and the due pair rotates"
    );
}
