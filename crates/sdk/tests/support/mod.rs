// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the `sdk` tests: a root key from the real
//! password-only unlock chain (Argon2id at the test cost of ADR 0002 section
//! 2.3, amendment 2026-11-10: the fixture reads and writes no key file), a real
//! `SQLCipher` database file per device and `DeviceState::load_or_create` on
//! it. No doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod displayed_seed;
pub mod existing;
pub mod fake_network;
#[path = "../../src/faulty.rs"]
pub mod faulty;
pub mod ids;
pub mod mailboxes;
pub mod node_process;
pub mod raw_mailbox_responder;
pub mod recording_connector;
pub mod test_seed;

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};

use faulty::{FaultPlan, Faulty};
use pigeon_core::account::Account;
use pigeon_core::registration::FirstRecords;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::{RecordSigner, device_list::DeviceSet};
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_crypto::{
    kdf::UnlockBudget,
    local_protection::{
        MonotonicClock, PasswordRule, RootKey, UnlockEnvironment, UpgradeGate,
        create_password_only,
        database_key::{DatabaseKey, WrappedDatabaseKey, create_database_key, open_database_key},
    },
    password::Password,
};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_proto::{directory::RecordKind, identity_records::NetworkId};
use pigeon_sdk::{
    DatabaseVault, InboxOutcome, Libp2pConnector, MailboxVault as _, Profile, Receiver,
    UserAuthorization,
    directory::DirectoryClient,
    libp2p_node::{ClassU, Libp2pNode},
    linking::LinkingGuard,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::ProfileEnvironment,
    port::{DirectoryConnector, IntroNode, OwnMailboxNode, SendPermit},
};
use pigeon_store::{database::Database, device_state::DeviceState, own_mailboxes::OwnMailbox};

struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// The environment of every profile, recovery and identity an integration test
/// opens when its subject is not the Argon2id cost: the default environment of
/// the product entries ([`ProfileEnvironment::for_open`]) with the test cost of
/// ADR 0002 section 2.3 (amendment 2026-11-10), which only the `test-support`
/// build of `pigeon-crypto` can name. Only the cost moves; the memory reading,
/// the clocks, the T1 store and the raise attempt stay the product's. A test
/// whose assertion depends on the product cost (rule R-REAL) opens through the
/// default entries instead.
pub fn test_cost_environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy())
}

/// The password of the profiles of [`confirmed_profile_for_seed`].
pub const CONFIRMATION_PASSWORD: &[u8] = b"sdk test confirmation password";

/// A real profile of the account of `seed_text` and its password
/// confirmation, made the way the product makes them: the password typed again
/// (`Profile::authorize`, Argon2id at the cost of the profile, here the test
/// cost of [`test_cost_environment`], twice). The account is the one
/// `Account::from_seed_bytes` gives, device id 1. The profile is what
/// `ExistingDevice::send` runs the removed-state refusal on (ADR 0027 section
/// 2.4); keep the folder for as long as the profile is used.
pub fn confirmed_profile_for_seed(
    seed_text: &[u8],
) -> (tempfile::TempDir, Profile, UserAuthorization) {
    const PASSWORD: &[u8] = CONFIRMATION_PASSWORD;
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory.path().join("confirmation.db"),
        PASSWORD,
        seed_text,
        &test_cost_environment(),
    )
    .unwrap();
    let authorization = profile.authorize(PASSWORD).unwrap();
    (directory, profile, authorization)
}

/// The profile root key, derived once per test process: every test device
/// has its own database, but they share one unlock. It is derived at the test
/// cost: no key file carries it, so no product reader meets its header.
pub fn root_key() -> &'static RootKey {
    static ROOT_KEY: OnceLock<RootKey> = OnceLock::new();
    ROOT_KEY.get_or_init(|| {
        let password = Password::for_set("sdk test device password").unwrap();
        let (memory, clock, gate) = (
            UnknownMemory,
            ManualMonotonicClock::stepping(Duration::from_millis(1)),
            UpgradeGate::new(),
        );
        let environment = UnlockEnvironment {
            password_rule: PasswordRule::Optional,
            memory: &memory,
            clock: &clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &gate,
            kdf_cost: pigeon_crypto::kdf::cost::test_cost::policy(),
        };
        #[expect(
            clippy::disallowed_methods,
            reason = "a fixture root key for the integration tests, never a profile"
        )]
        let made = create_password_only(&password, &environment).unwrap();
        made.0
    })
}

/// One device's profile on disk: its database file and the means to reopen it.
pub struct TestProfile {
    directory: tempfile::TempDir,
    wrapped_database_key: WrappedDatabaseKey,
}

impl TestProfile {
    /// Creates a new profile with an empty database.
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (database_key, wrapped_database_key) = create_database_key(root_key()).unwrap();
        let path = Self::path_in(&directory);
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: a test profile is a bare database in a temporary directory"
        )]
        let created = Database::create(&path, &database_key);
        drop(created.unwrap());
        Self {
            directory,
            wrapped_database_key,
        }
    }

    /// Where the database of this profile is (it is gone when the profile is
    /// dropped).
    pub fn database_path(&self) -> PathBuf {
        Self::path_in(&self.directory)
    }

    fn path_in(directory: &tempfile::TempDir) -> PathBuf {
        directory.path().join("profile.db")
    }

    /// Opens the database again, the way a restart does.
    pub fn open_database(&self) -> Database {
        let key: DatabaseKey = open_database_key(root_key(), &self.wrapped_database_key).unwrap();
        Database::open(&Self::path_in(&self.directory), &key).unwrap()
    }

    /// The device state of this profile: created on first use, loaded after.
    pub fn device_state(&self) -> DeviceState {
        DeviceState::load_or_create(&self.open_database(), root_key()).unwrap()
    }

    /// The mailbox keys of this profile: a vault over a real database and the
    /// real root key, with no double in the key path.
    pub fn vault(&self) -> TestVault {
        DatabaseVault::new(self.open_database(), root_key())
    }
}

/// The [`MailboxVault`] of a test profile: the vault of the SDK over a test
/// database and the shared test root key.
pub type TestVault = DatabaseVault<&'static RootKey>;

/// The sender of a test that plays a party with no profile under test: a
/// device that holds a seed and publishes a list, the node a test writes a
/// record to by hand, a mailbox registered or written to on the wire. Its
/// permits come from a vault that is no profile, through
/// `MailboxVault::refuse_when_removed`: such a vault has no observed set
/// and never refuses.
pub struct TestSender {
    vault: TestVault,
    _profile: TestProfile,
}

impl TestSender {
    /// A sender over a fresh test database.
    pub fn new() -> Self {
        let profile = TestProfile::new();
        Self {
            vault: profile.vault(),
            _profile: profile,
        }
    }

    /// The permit of one send.
    pub fn permit(&self) -> SendPermit<'_> {
        self.vault.refuse_when_removed().unwrap()
    }
}

/// The seed of the account behind a [`LinkingHolder`].
const HOLDER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// A device that holds a linking state timed by the clocks of the test: the
/// one its profile makes. The tests of the existing device's side use it where
/// they need a linking state with a clock they move by hand; the state is the
/// profile's, so there is no other way to make one and each holder has exactly
/// one.
pub struct LinkingHolder {
    linking: pigeon_sdk::linking::OwnLinking,
    /// Kept open (and its file locked) for as long as the holder lives. A
    /// profile is `Send` and not `Sync`; the mutex makes the holder both.
    _profile: std::sync::Mutex<Profile>,
    _directory: tempfile::TempDir,
}

impl LinkingHolder {
    /// A holder whose state reads `clock` and times the wait on `monotonic`,
    /// its profile at the test cost ([`test_cost_environment`]).
    pub fn new(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_in(
            &directory.path().join("holder.db"),
            b"sdk test holder password",
            HOLDER_SEED,
            &test_cost_environment().with_linking_clocks(clock, monotonic),
        )
        .unwrap();
        Self {
            linking: profile.linking().clone(),
            _profile: std::sync::Mutex::new(profile),
            _directory: directory,
        }
    }

    /// The state, for the duration of the guard.
    pub async fn lock(&self) -> LinkingGuard<'_> {
        self.linking.lock().await
    }
}

/// The plaintext of an outcome that must be a message, its sender confirmed or
/// not: a receiver confirms a sender only after a list fetch of its own open
/// (`InboxOutcome::UnconfirmedMessage`), which these flows do not all make.
pub fn message(outcome: InboxOutcome) -> zeroize::Zeroizing<Vec<u8>> {
    match outcome {
        InboxOutcome::Message(plaintext, _) | InboxOutcome::UnconfirmedMessage(plaintext) => {
            plaintext
        }
        InboxOutcome::Control => panic!("a message was expected, a control message arrived"),
        InboxOutcome::Linking(_) => {
            panic!("the linking handler took a blob, no linking is pending")
        }
    }
}

/// A `DeviceList` of `account` at `version` with `devices`, signed with the
/// account's keys: the way a test plays a sibling device or a node that serves
/// a list. This is the one place the integration tests call the signer that
/// `crates/sdk/clippy.toml` bans; the product has no such call outside its
/// reviewed sites.
pub fn signed_device_list(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: test helper that signs lists of a test account"
    )]
    let list = signer.device_list(version, devices, &[]);
    list.unwrap()
}

/// The first records of `account` as the device whose authentication key is
/// `device_key`, listing `networks`: the way a test plays a device that has
/// just been created. This is the one place the integration tests call
/// `registration::first_records`, which `crates/sdk/clippy.toml` bans; the unit
/// tests use `test_signing`, which an integration test cannot reach because it
/// is `cfg(test)` inside the library.
pub fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> FirstRecords {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: test helper that signs the first records of a test account"
    )]
    let records = pigeon_core::registration::first_records(account, device_key, networks, clock);
    records.unwrap()
}

/// Publishes the own list of `account` at `version` listing `devices` at the node at `address`
/// and lets `profile` observe it as the node serves it.
pub async fn publish_and_observe(
    (profile, account, account_id): (&Profile, &Account, &AccountId),
    address: &str,
    version: u64,
    devices: &DeviceSet,
) {
    let sender = TestSender::new();
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
    let list = signed_device_list(account, version, devices);
    directory
        .publish_record(RecordKind::DeviceList, list, sender.permit())
        .await
        .unwrap();
    directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .observe(profile, account_id, account.keys().unwrap())
        .unwrap();
}

/// The wall clock in milliseconds since the epoch.
pub fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// Every blob in the mailbox at `address`, oldest first.
pub async fn blobs_of(address: &str, mailbox: &OwnMailbox) -> Vec<Vec<u8>> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// Waits until `inbox` yields a text message and returns its plaintext.
pub async fn text_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) -> Vec<u8> {
    loop {
        match inbox
            .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Message(plaintext, _) | InboxOutcome::UnconfirmedMessage(plaintext) => {
                return plaintext.to_vec();
            }
            InboxOutcome::Control => {}
            InboxOutcome::Linking(_) => panic!("the linking took a blob of a messaging step"),
        }
    }
}

/// Waits until `inbox` yields a control message (a grant-only message).
pub async fn control_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) {
    match inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await
        .unwrap()
    {
        InboxOutcome::Control => {}
        InboxOutcome::Message(..) | InboxOutcome::UnconfirmedMessage(_) => {
            panic!("a grant-only message was expected, a text arrived")
        }
        InboxOutcome::Linking(_) => panic!("the linking took a blob of a messaging step"),
    }
}

/// How long a device may wait for a message that was already sent.
pub const MESSAGE_WAIT: Duration = Duration::from_secs(60);

/// The versions of the grants of `mailbox` that `profile` keeps.
pub fn kept_versions(
    profile: &Profile,
    mailbox: &pigeon_store::own_mailboxes::OwnMailbox,
) -> Vec<u64> {
    profile
        .received_grants()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == mailbox.mailbox_id())
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

/// A connection to `address` through which `plan` sees every request.
pub async fn through(
    address: &str,
    plan: &FaultPlan,
) -> DirectoryClient<Faulty<<Libp2pConnector as DirectoryConnector>::Node>> {
    DirectoryClient::new(Faulty::new(
        Libp2pConnector.connect_directory(address).await.unwrap(),
        plan.clone(),
    ))
}

/// The lowercase hexadecimal text of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}
