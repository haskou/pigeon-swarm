// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only: an account whose first device has a change to report. A real `pigeon-node` serves the
//! account; its first device is made and published through the `sdk` (real Argon2id, real
//! signatures); a second device recovers from the seed and lists itself, so the `DeviceList` the
//! node serves differs from the one the first device knows. The first device then observes the
//! served list through the public check of the `sdk`, which is how the core raises a notice. The
//! `cli` is not involved in raising it.
//!
//! One copy serves the integration tests (`tests/notices.rs`) and the unit
//! tests of `src/notices.rs` (`#[path]`, as `kdf_slots` is shared). Every
//! profile here is made and opened in the environment the including crate root
//! names (`notice_fixture_environment`), but for a test that passes its own: the unit tests, which run the commands
//! in process, give the test cost of the commands; `tests/notices.rs`, which
//! spawns the product binary, gives the product cost (ADR 0002 section 2.3) without a key store
//! (ADR 0008 section 2.13).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

// The node helper of `pigeon-libp2p-client`, shared with these tests (ADR 0028 section 2.4).
#[path = "../../../libp2p-client/tests/support/node_process.rs"]
pub mod node_process;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    Confirmation, DeviceAccount, DeviceFingerprint, DeviceIdentity, Handle, HandleLimits,
    NetworkId, NetworkNodes, NodeRoles, OwnDeviceEvents, Profile, PublishRequest,
    RecoveryCandidate, RegistrationId, SEED_GROUP_LEN, begin_identity,
    handle::{FullHandle, PublicationState},
    new_device_draft::ProfileEnvironment,
    node_address::{ThirdPartyAddresses, TypedNodes},
    own_recheck::{UniformDraw, check_own_device_list},
    recovery::begin_recovery_in,
};

use self::node_process::NodeProcess;

/// The addresses of the nodes this test process started. Each test runs in a process of its own,
/// so this is the list of nodes its party typed.
static TYPED_NODES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Records `address`, a node this test started, as typed by its party. [`NodeProcess::address`]
/// calls it for every address it gives out.
pub fn type_node(address: &str) {
    TYPED_NODES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(address.to_owned());
}

/// The connector of a party that typed the nodes of [`type_node`] and lets no address someone else
/// wrote reach an internal address.
pub fn connector() -> Libp2pConnector {
    let typed = TYPED_NODES.lock().unwrap_or_else(PoisonError::into_inner);
    Libp2pConnector::new(
        TypedNodes::new(typed.iter().map(String::as_str)),
        ThirdPartyAddresses::PublicOnly,
    )
}

/// The device key of the SDK as the lower crates hold it, through its bytes: the SDK offers no
/// conversion, and the records the tests read are built below it.
pub fn lower_key(
    key: &pigeon_sdk::DeviceAuthPublicKey,
) -> pigeon_crypto::device_auth::DeviceAuthPublicKey {
    pigeon_crypto::device_auth::DeviceAuthPublicKey::from_serialized(&key.serialize()).unwrap()
}

/// The device key of the lower crates as the SDK names it, through its bytes.
pub fn sdk_key(
    key: &pigeon_crypto::device_auth::DeviceAuthPublicKey,
) -> pigeon_sdk::DeviceAuthPublicKey {
    pigeon_sdk::DeviceAuthPublicKey::from_serialized(&key.serialize()).unwrap()
}

/// The device id of the lower crates as the SDK names it.
pub fn sdk_device(id: pigeon_crypto::device::DeviceId) -> pigeon_sdk::DeviceId {
    pigeon_sdk::DeviceId::new(id.get()).unwrap()
}

/// The public network, which the node serves and the first device enters.
const NETWORK: &[u8] = b"public";
/// One-time prekeys each device publishes.
const PREKEYS: usize = 3;

/// The password of every profile of the fixture. The marker lets a test prove
/// that no output carries it.
pub const PASSWORD: &str = "PASSWORD-MARKER notice fixture";

/// A node with an account of two devices, and the first device's profile on
/// disk, closed. The first device has not observed the second one yet.
pub struct Fixture {
    /// The node; killed when the fixture drops.
    pub node: NodeProcess,
    /// The address of the node, ending in `/p2p/<peer-id>`.
    pub address: String,
    /// The recovery seed text of the account.
    pub seed: String,
    /// The profile of the first device.
    pub first_profile: PathBuf,
    /// The profile of the second device, which the first one has to notice.
    pub second_profile: PathBuf,
    /// The directory of both profiles.
    pub directory: tempfile::TempDir,
}

/// A multi-thread runtime like the product binary's, for the test that drives
/// the `sdk` against the node.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A node that serves an account of one device, and the seed of that account.
pub struct OneDevice {
    /// The node; killed when this drops.
    pub node: NodeProcess,
    /// The address of the node, ending in `/p2p/<peer-id>`.
    pub address: String,
    /// The recovery seed text of the account: the 64 characters of the seed.
    pub seed: String,
    /// The seed as `create-identity` showed it: 80 characters, each group of
    /// four followed by its check letter.
    pub checked_seed: String,
    /// The profile of the first device.
    pub first_profile: PathBuf,
    /// The directory of the profile.
    pub directory: tempfile::TempDir,
}

/// Starts a node that takes new identities for the network `public`. A test sends in half a second
/// what people send in days, all from one address, so the node takes a longer burst: it leaves a
/// request over its rate without an answer.
fn identity_node() -> (NodeProcess, String) {
    identity_node_with(&["--request-burst", "200"])
}

/// As [`identity_node`], with `extra` flags of the node.
pub fn identity_node_with(extra: &[&str]) -> (NodeProcess, String) {
    let mut flags = vec![
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        "16",
        "--allow-new-identities",
        "--max-identities",
        "10",
    ];
    flags.extend_from_slice(extra);
    let node = NodeProcess::spawn_with(&flags);
    let address = node.address();
    (node, address)
}

/// Makes one node with one account: the first device created and published, the
/// way `create-identity` does it. Nothing recovers it yet.
pub fn account_with_one_device() -> OneDevice {
    account_with_one_device_in(&super::notice_fixture_environment())
}

/// As [`account_with_one_device`], with the profile of the first device made in
/// `environment`.
pub fn account_with_one_device_in(environment: &ProfileEnvironment) -> OneDevice {
    account_at(identity_node(), environment)
}

/// As [`account_with_one_device`], at a node that the test started.
pub fn account_with_one_device_at(node: (NodeProcess, String)) -> OneDevice {
    account_at(node, &super::notice_fixture_environment())
}

fn account_at(
    (node, address): (NodeProcess, String),
    environment: &ProfileEnvironment,
) -> OneDevice {
    let directory = tempfile::tempdir().unwrap();
    let first_profile = directory.path().join("first.db");
    let SeedTexts { canonical, checked } = runtime().block_on(create_first_device(
        &address,
        &first_profile,
        environment,
        &[NETWORK],
    ));
    OneDevice {
        node,
        address,
        seed: canonical,
        checked_seed: checked,
        first_profile,
        directory,
    }
}

/// Makes the fixture: one node, the first device created and published, then
/// a second device recovered from the seed.
pub fn account_with_a_second_device() -> Fixture {
    let (node, address) = identity_node();
    let directory = tempfile::tempdir().unwrap();
    let first_profile = directory.path().join("first.db");
    let second_profile = directory.path().join("second.db");
    let seed = runtime().block_on(async {
        let environment = super::notice_fixture_environment();
        let seed = create_first_device(&address, &first_profile, &environment, &[NETWORK])
            .await
            .canonical;
        let candidate = recovery_of(&address, &seed).await;
        candidate
            .activate(
                &connector(),
                &second_profile,
                PASSWORD.as_bytes(),
                PREKEYS,
                &SystemClock,
            )
            .await
            .unwrap();
        seed
    });
    Fixture {
        node,
        address,
        seed,
        first_profile,
        second_profile,
        directory,
    }
}

/// Opens the profile at `path` with `password` in the environment of the
/// fixture, as a command of the including crate would.
pub fn reopen(path: &Path, password: &[u8]) -> Profile {
    Profile::open_existing_in(path, password, &super::notice_fixture_environment()).unwrap()
}

/// Runs `act` on the owned handle of the profile at `path`, which is closed when this returns.
pub fn on_handle<T>(path: &Path, act: impl AsyncFnOnce(&Handle) -> T) -> T {
    let profile = reopen(path, PASSWORD.as_bytes());
    runtime().block_on(async {
        let (limits, clock) = (HandleLimits::default(), Arc::new(SystemClock));
        let handle = Handle::spawn(limits, clock, connector(), || Ok(profile))
            .await
            .unwrap();
        let done = act(&handle).await;
        handle.close().await.unwrap();
        done
    })
}

/// Publishes `name` as the username of the account of the profile at `path`, at the node at
/// `address` in the public network, found by the full username alone, which is returned.
pub fn publish_username(address: &str, path: &Path, name: &str) -> FullHandle {
    let public = NetworkId::public();
    let roles = NodeRoles::choose(&[address.to_owned()]).unwrap();
    on_handle(path, async |handle| {
        let state = PublicationState::FullHandleOnly;
        let published = handle.publish_username(&public, &roles, name, state).await;
        published.unwrap();
        let status = handle.username_status(&public).await.unwrap().unwrap();
        status.full_username.unwrap()
    })
}

/// Damages the directory records of the running `node`, so it answers a lookup of a username with a
/// refusal: both files of its database, because the newest pages are only in the write-ahead log.
/// The node must not have answered a lookup before: it can keep the pages that it read.
pub fn damage_the_directory(node: &NodeProcess) {
    use pigeon_test_support::files;

    for name in ["directory.db", "directory.db-wal"] {
        let path = node.data_dir().join(name);
        let length = files::read(&path).unwrap().len();
        files::write(&path, vec![0xa5; length]).unwrap();
    }
}

/// The recovery candidate of `seed_text` on the node at `address`, in the
/// environment of the fixture: every profile it makes is at that cost.
pub async fn recovery_of(address: &str, seed_text: &str) -> RecoveryCandidate {
    begin_recovery_in(
        &connector(),
        address,
        seed_text,
        super::notice_fixture_environment(),
    )
    .await
    .unwrap()
}

/// The seed of a new account in the two spellings the CLI deals with (spec
/// §3.13.3): the text `create-identity` shows, and the seed itself.
pub struct SeedTexts {
    /// The 80 characters shown: per group, its 4 characters and its check letter.
    pub checked: String,
    /// The 64 characters of the seed, without the letters.
    pub canonical: String,
}

/// Characters of a group in the displayed text: its seed characters, then its
/// check letter.
const DISPLAYED_GROUP_LEN: usize = SEED_GROUP_LEN + 1;

impl SeedTexts {
    /// Splits the text the SDK displays into its two spellings.
    pub fn of_displayed(checked: &str) -> Self {
        let canonical = checked
            .chars()
            .enumerate()
            .filter(|(index, _)| index % DISPLAYED_GROUP_LEN < SEED_GROUP_LEN)
            .map(|(_, character)| character)
            .collect();
        Self {
            checked: checked.to_owned(),
            canonical,
        }
    }
}

/// Creates and publishes the first device the way `create-identity` does, its
/// profile in `environment`, and returns the seed texts. The profile is closed when this returns.
pub async fn create_first_device(
    address: &str,
    profile: &Path,
    environment: &ProfileEnvironment,
    networks: &[&[u8]],
) -> SeedTexts {
    let (mut identity, seed) = new_identity_in(profile, environment);
    identity
        .publish(
            &connector(),
            &PublishRequest {
                node_address: address.to_owned(),
                networks: networks.iter().map(|network| network.to_vec()).collect(),
                one_time_prekeys: PREKEYS,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    seed
}

/// A node that serves the first device of an account whose first publication was lost after the
/// records were signed and kept: the node answered the probe and then stopped answering for the
/// send. The profile is closed.
pub struct LostFirstSend {
    /// The node, running again; killed when this drops.
    pub node: NodeProcess,
    /// The address of the node, ending in `/p2p/<peer-id>`.
    pub address: String,
    /// The profile of the device: signed and kept, no node confirmed it.
    pub profile: PathBuf,
    /// The directory of the profile.
    pub directory: tempfile::TempDir,
}

/// The clock of a signature that freezes `node` the first time it is read: the records are signed
/// after the probe connection closed, so the connection that sends then meets a node that does not
/// answer.
pub struct FreezingClock {
    node_process_id: u32,
    frozen: std::sync::atomic::AtomicBool,
}

impl FreezingClock {
    /// The clock that freezes `node` at its first reading.
    pub fn of(node: &NodeProcess) -> Self {
        Self {
            node_process_id: node.process_id(),
            frozen: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl pigeon_platform::clock::Clock for FreezingClock {
    fn now(&self) -> std::time::SystemTime {
        if !self.frozen.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let status = std::process::Command::new("kill")
                .arg("-STOP")
                .arg(self.node_process_id.to_string())
                .status()
                .expect("cannot run kill");
            assert!(status.success(), "kill -STOP failed");
        }
        pigeon_platform::clock::Clock::now(&SystemClock)
    }
}

/// Makes the first device the way `create-identity` does, and loses its first send after the
/// records are signed and kept: [`new_identity`] under [`PASSWORD`], a first publication that ends
/// in a failure of the send, and a node that answers again.
pub fn lost_first_send() -> LostFirstSend {
    lost_first_send_at(&[])
}

/// As [`lost_first_send`], at a node started with the `extra` flags.
pub fn lost_first_send_at(extra: &[&str]) -> LostFirstSend {
    let (node, address) = identity_node_with(extra);
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("lost.db");
    let (mut identity, _seed) = new_identity(&profile);
    let clock = FreezingClock::of(&node);
    let lost = runtime().block_on(identity.publish(
        &connector(),
        &PublishRequest {
            node_address: address.clone(),
            networks: vec![NETWORK.to_vec()],
            one_time_prekeys: PREKEYS,
        },
        &clock,
    ));
    assert!(lost.is_err(), "the first send must be lost");
    node.resume();
    drop(identity);
    LostFirstSend {
        node,
        address,
        profile,
        directory,
    }
}

/// Makes the first device of a new account the way `create-identity` does, up
/// to the profile: the seed was shown and confirmed, the profile is on disk
/// under [`PASSWORD`], and nothing was published.
pub fn new_identity(profile: &Path) -> (DeviceIdentity, SeedTexts) {
    new_identity_in(profile, &super::notice_fixture_environment())
}

/// As [`new_identity`], in `environment`.
fn new_identity_in(
    profile: &Path,
    environment: &ProfileEnvironment,
) -> (DeviceIdentity, SeedTexts) {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, seed) = pending
        .expose_for_display(|text| {
            let start = group * DISPLAYED_GROUP_LEN;
            (
                text[start..start + SEED_GROUP_LEN].to_owned(),
                SeedTexts::of_displayed(text),
            )
        })
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    let identity = confirmed
        .open_profile_in(profile, PASSWORD.as_bytes(), environment)
        .unwrap();
    (identity, seed)
}

/// A profile that was made and never published, opened, with no node behind it
/// (nothing here dials): for the tests of a command that must stop before it
/// reaches the network. The directory holds the profile at `offline.db` and
/// goes with the returned guard.
pub fn unpublished_profile() -> (tempfile::TempDir, Profile) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("offline.db");
    drop(new_identity(&path));
    let profile = reopen(&path, PASSWORD.as_bytes());
    (directory, profile)
}

/// The draw of the check: the first node, the only one there is.
struct FirstNode;

impl UniformDraw for FirstNode {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
}

/// Opens the first device's profile and takes its event stream, which holds
/// the report of the pending notices (the stream a front end reads at unlock).
pub fn open_first_device(fixture: &Fixture) -> (Profile, OwnDeviceEvents) {
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    let events = profile.own_device_events().unwrap().unwrap();
    (profile, events)
}

/// Makes the device fetch and observe the own `DeviceList` once, as the
/// periodic check of the `sdk` does (ADR 0027 section 2.2). The notice the
/// core raises is stored, and the event is queued on the stream of `profile`.
pub fn check_own_list(profile: &Profile, fixture: &Fixture) {
    observe_served_list(profile, &fixture.seed, &fixture.address);
}

/// Makes the device of `profile`, which belongs to the account of the seed
/// text `seed_text`, fetch and observe the own `DeviceList` that the node at
/// `address` serves, as [`check_own_list`] does.
pub fn observe_served_list(profile: &Profile, seed_text: &str, address: &str) {
    let account =
        DeviceAccount::from_seed_bytes(seed_text.as_bytes(), RegistrationId::generate()).unwrap();
    let account_id = account.account_id().unwrap();
    let public = NetworkId::public();
    check_own_list_in(profile, &account_id, &public, address);
}

/// The check of the own `DeviceList` in `network` at the node at `address`, by the device of
/// `profile`, which belongs to `account_id`.
pub fn check_own_list_in(
    profile: &Profile,
    account_id: &pigeon_sdk::AccountId,
    network: &NetworkId,
    address: &str,
) {
    let records = profile.published_records(account_id).unwrap().unwrap();
    runtime()
        .block_on(check_own_device_list(
            profile,
            &connector(),
            &FirstNode,
            network,
            &[address.to_owned()],
            account_id,
            records.identity_doc().keys(),
        ))
        .unwrap();
}

/// The node at `address` as the one node of the public network: what a revocation in every network
/// of an account in that network alone takes.
pub fn public_node(address: &str) -> [NetworkNodes; 1] {
    [NetworkNodes::new(
        NetworkId::public(),
        vec![address.to_owned()],
    )]
}

/// The device of the profile at `profile`, which is under [`PASSWORD`], removes itself from its
/// account at the node at `address`.
pub fn remove_at_the_node(address: &str, profile: &Path) {
    let device = reopen(profile, PASSWORD.as_bytes());
    let authorization = device.authorize(PASSWORD.as_bytes()).unwrap();
    runtime()
        .block_on(device.revoke_own_key_in_networks(
            authorization,
            &connector(),
            &public_node(address),
        ))
        .unwrap();
}

/// Opens the first device's profile and observes the own list once: the
/// profile comes back open with its stream, which carries the event.
pub fn observe_own_list(fixture: &Fixture) -> (Profile, OwnDeviceEvents) {
    let (profile, events) = open_first_device(fixture);
    check_own_list(&profile, fixture);
    (profile, events)
}

/// The fingerprint text of the second device's key, as the device itself
/// shows it: read from its own profile.
pub fn second_device_fingerprint(fixture: &Fixture) -> String {
    let profile = reopen(&fixture.second_profile, PASSWORD.as_bytes());
    let key = profile.device_public_key().unwrap();
    DeviceFingerprint::of(&key).to_string()
}

/// The device id the second device was listed under.
pub fn second_device_id(fixture: &Fixture) -> u8 {
    reopen(&fixture.second_profile, PASSWORD.as_bytes())
        .device_id()
        .get()
}

/// One row as `devices` prints it: `device <id>  fingerprint <XXXX-XXXX-XXXX-XXXX>  <state>`
/// and `  (this device)` after the state of the row of the running device.
pub fn row(id: u8, fingerprint: &str, state: &str, this_device: bool) -> String {
    let mark = if this_device { "  (this device)" } else { "" };
    format!("device {id}  fingerprint {fingerprint}  {state}{mark}")
}

/// The lines of `stdout` that are rows.
pub fn rows_of(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .filter(|line| line.starts_with("device "))
        .collect()
}

/// The SDK id of the account whose keys are `keys`, built from the two public
/// identity keys the way a client builds it.
pub fn sdk_account_of(
    keys: &pigeon_crypto::identity_records::AccountKeys,
) -> pigeon_sdk::AccountId {
    let identity =
        pigeon_sdk::IdentityPublicKey::from_serialized(&keys.identity_public_key().serialize())
            .unwrap();
    let identity_pq =
        pigeon_sdk::IdentityPqPublicKey::from_bytes(keys.identity_pq_public_key().as_bytes())
            .unwrap();
    pigeon_sdk::AccountId::of(&identity, &identity_pq)
}

/// The SDK id of the temporary identity of a new device, as its linking code
/// carries it.
pub fn sdk_temporary_id(
    identity: &pigeon_crypto::identity_records::linking_bundle::temporary::TemporaryIdentity,
) -> pigeon_sdk::LinkingTemporaryId {
    let key =
        pigeon_sdk::IdentityPublicKey::from_serialized(&identity.identity_public_key().serialize())
            .unwrap();
    pigeon_sdk::LinkingTemporaryId::of(&key)
}
