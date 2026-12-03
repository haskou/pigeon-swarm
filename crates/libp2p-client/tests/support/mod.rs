// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the integration tests of the adapters, and the node processes, connectors
//! and records they share. The profile, the network names and the fault plan are one source with
//! `pigeon-sdk`, included by path. No doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod displayed_seed;
pub mod existing;
#[path = "../../../sdk/src/faulty.rs"]
pub mod faulty;
pub mod ids;
pub mod mailboxes;
#[path = "../../../sdk/tests/support/networks.rs"]
pub mod networks;
pub mod node_process;
pub mod raw_mailbox_responder;
pub mod recording_connector;
#[path = "../../../sdk/tests/support/test_profile.rs"]
pub mod test_profile;
pub mod test_seed;

use std::{
    path::Path,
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
use pigeon_crypto::local_protection::{
    MonotonicClock, RootKey, create_password_only, database_key::DatabaseKey,
};
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassU, Libp2pNode},
};
use pigeon_proto::{directory::RecordKind, identity_records::NetworkId};
use pigeon_sdk::{
    InboxOutcome, MailboxVault as _, Profile, Receiver,
    directory::DirectoryClient,
    linking::LinkingGuard,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    port::{DirectoryConnector, IntroNode, OwnMailboxNode, SendPermit},
};
use pigeon_store::{database::Database, own_mailboxes::OwnMailbox};

pub use test_profile::*;

/// The profile root key, derived once per test process: every test device
/// has its own database, but they share one unlock.
pub fn root_key() -> &'static RootKey {
    static ROOT_KEY: OnceLock<RootKey> = OnceLock::new();
    ROOT_KEY.get_or_init(|| {
        root_key_by(|password, environment| {
            #[expect(
                clippy::disallowed_methods,
                reason = "a fixture root key for the integration tests, never a profile"
            )]
            let made = create_password_only(password, environment).unwrap();
            made.0
        })
    })
}

/// The empty database of a [`TestProfile`] at `path`.
pub fn create_database(path: &Path, database_key: &DatabaseKey) -> Database {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site: a test profile is a bare database in a temporary directory"
    )]
    let created = Database::create(path, database_key);
    created.unwrap()
}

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
/// the member `clippy.toml` bans; the product has no such call outside its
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
/// `registration::first_records`, which the member `clippy.toml` bans; the unit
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
