// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the integration tests of the adapters, and the node processes, connectors
//! and records they share. The profile, the network names and the fault plan are one source with
//! `pigeon-sdk`, included by path. No doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

pub mod bundle_wire;
pub mod contact;
pub mod displayed_seed;
pub mod existing;
#[path = "../../../sdk/src/faulty.rs"]
pub mod faulty;
pub mod ids;
pub mod invitation;
pub mod log_capture;
pub mod mailboxes;
#[path = "../../../sdk/tests/support/networks.rs"]
pub mod networks;
pub mod node_process;
pub mod only_node;
pub mod raw_mailbox_responder;
pub mod recording_connector;
pub mod rotating;
#[path = "../../../sdk/tests/support/test_profile.rs"]
pub mod test_profile;
pub mod test_seed;
pub mod username;

use std::{
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};

use faulty::{FaultPlan, Faulty};
use pigeon_core::account::Account;
use pigeon_core::registration::FirstRecords;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::{RecordSigner, device_list::DeviceSet};
use pigeon_crypto::local_protection::MonotonicClock;
use pigeon_crypto::write_grant::ReceivedWriteGrant;
use pigeon_libp2p_client::{
    Libp2pConnector,
    directory_node::Libp2pDirectoryNode,
    libp2p_node::{ClassN, ClassU, Libp2pNode},
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    AccountId, InboxOutcome, NetworkNodes, Profile, Receiver, RecordKind,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::TransportError,
    linking::LinkingGuard,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{
        DirectoryConnector, IntroNode, NetworkEntry, NodeConnector, OwnMailboxNode, SendPermit,
    },
};
use pigeon_store::own_mailboxes::OwnMailbox;

pub use test_profile::*;

/// The addresses of the nodes that the scenario of this test process started: the party of the
/// test typed each of them, so they are the typed nodes of its connector. A test that dials a node
/// it did not start does not register it, and the dial is then judged as one of an address written
/// by someone else.
static TYPED_NODES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Records that the party of the test typed the node at `address`.
pub fn type_node(address: &str) {
    TYPED_NODES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(address.to_owned());
}

/// The connector of the party of the test: it typed the nodes that the test started
/// ([`type_node`]), and the setting for the addresses that others wrote is the default
/// (`PublicOnly`). The one place where the tests build a connector.
pub fn connector() -> Libp2pConnector {
    let typed = TYPED_NODES.lock().unwrap_or_else(PoisonError::into_inner);
    Libp2pConnector::new(
        TypedNodes::new(typed.iter().map(String::as_str)),
        ThirdPartyAddresses::PublicOnly,
    )
}

/// A class U connection in the public network to the node at `address`, which the test started.
pub async fn connect_own(address: &str) -> Result<Libp2pNode<ClassU>, TransportError> {
    connector()
        .connect_own(&pigeon_sdk::NetworkId::public(), address)
        .await
}

/// A class N connection in the public network to the node at `address`, which the test started.
pub async fn connect_outbound(address: &str) -> Result<Libp2pNode<ClassN>, TransportError> {
    connector()
        .connect_outbound(NetworkEntry::public(), address)
        .await
}

/// A directory connection in the public network to the node at `address`, which the test started.
pub async fn connect_directory(address: &str) -> Result<Libp2pDirectoryNode, TransportError> {
    connector()
        .connect_directory(NetworkEntry::public(), address)
        .await
}

/// The node at `address`, which the test started, as the one node of the public network: what a
/// revocation in every network of an account in that network alone takes.
pub fn public_node(address: &str) -> [NetworkNodes; 1] {
    [NetworkNodes::new(
        pigeon_sdk::NetworkId::public(),
        vec![address.to_owned()],
    )]
}

/// The account of a [`TestProfile`]: an account other than the one under test,
/// for whom a served list of the account under test is the list of a contact.
/// A test that plays no device of that account reads a served list this way.
pub fn another_account() -> &'static OwnAccount {
    static ACCOUNT: OnceLock<OwnAccount> = OnceLock::new();
    ACCOUNT.get_or_init(|| OwnAccount::of_profile(&TestProfile::new()))
}

/// The sender of a test that plays a party with no profile under test: a
/// device that holds a seed and publishes a list, the node a test writes a
/// record to by hand, a mailbox registered or written to on the wire. Its
/// permits come from a profile that has observed no list of its own, so it
/// never refuses.
pub struct TestSender {
    profile: TestProfile,
}

impl TestSender {
    /// A sender over a fresh test profile.
    pub fn new() -> Self {
        Self {
            profile: TestProfile::new(),
        }
    }

    /// The permit of one send.
    pub fn permit(&self) -> SendPermit<'_> {
        self.profile.send_permit_for_test().unwrap()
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

/// The plaintext of an outcome of `profile` that must be a message, its sender confirmed or
/// not: a receiver confirms a sender only after a list fetch of its own open
/// (`InboxOutcome::UnconfirmedMessage`), which these flows do not all make. For a message
/// request it is the newest text the profile stores with the request.
pub fn message(profile: &Profile, outcome: InboxOutcome) -> zeroize::Zeroizing<Vec<u8>> {
    match outcome {
        InboxOutcome::Message(plaintext, _) | InboxOutcome::UnconfirmedMessage(plaintext) => {
            plaintext
        }
        InboxOutcome::MessageRequest { account } => {
            newest_text(profile.message_request_texts(&account).unwrap())
        }
        InboxOutcome::Control => panic!("a message was expected, a control message arrived"),
        InboxOutcome::Linking(_) => {
            panic!("the linking handler took a blob, no linking is pending")
        }
    }
}

/// The newest of the `texts` of a message request, every text of which was kept.
pub fn newest_text(texts: pigeon_sdk::MessageRequestTexts) -> zeroize::Zeroizing<Vec<u8>> {
    assert!(!texts.text_not_kept(), "every text of the request was kept");
    let newest = texts.into_texts().pop();
    newest.expect("the request holds a text").into_text()
}

/// [`message`] for the profile that `handle` serves.
pub async fn message_through(
    handle: &pigeon_sdk::Handle,
    outcome: InboxOutcome,
) -> zeroize::Zeroizing<Vec<u8>> {
    match outcome {
        InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text) => text,
        InboxOutcome::MessageRequest { account } => {
            newest_text(handle.message_request_texts(&account).await.unwrap())
        }
        InboxOutcome::Control | InboxOutcome::Linking(_) => panic!("a message was expected"),
    }
}

/// A `DeviceList` of `account` at `version` with `devices`, signed with the
/// account's keys: the way a test plays a sibling device or a node that serves
/// a list. The signer of the product is private to `pigeon-crypto`, so the
/// tests call its test-only twin (feature `test-support`).
pub fn signed_device_list(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = account.identity().unwrap();
    let identity_pq = account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    signer.device_list_for_tests(version, devices).unwrap()
}

/// The first records of `account` as the device whose authentication key is
/// `device_key`, listing `networks`: the way a test plays a device that has
/// just been created, through the test-only twin of `registration::first_records`
/// (`pigeon-core`, feature `test-support`), which makes the creation witness of
/// `account` itself.
pub fn first_records(
    account: &Account,
    device_key: &DeviceAuthKey,
    networks: Vec<NetworkId>,
    clock: &dyn Clock,
) -> FirstRecords {
    pigeon_core::registration::first_records_for_tests(account, device_key, networks, clock)
        .unwrap()
}

/// Publishes the own list of `account` at `version` listing `devices` at the node at `address`
/// and lets `profile` observe it as the node serves it.
pub async fn publish_and_observe(
    profile: &Profile,
    account: &Account,
    account_id: &AccountId,
    address: &str,
    version: u64,
    devices: &DeviceSet,
) {
    let sender = TestSender::new();
    let mut directory = DirectoryClient::new(
        connector()
            .connect_directory(NetworkEntry::public(), address)
            .await
            .unwrap(),
    );
    let list = signed_device_list(account, version, devices);
    directory
        .publish_record(RecordKind::DeviceList, list, sender.permit())
        .await
        .unwrap();
    let records = profile.published_records(account_id).unwrap().unwrap();
    directory
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .observe(profile, account_id, records.identity_doc().keys())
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
    connect_own(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// Waits until `inbox`, the receiver of `profile`, yields a text message and returns its plaintext.
pub async fn text_of<N: OwnMailboxNode, I: IntroNode>(
    profile: &Profile,
    inbox: &mut Receiver<'_, N, I>,
) -> Vec<u8> {
    loop {
        match inbox
            .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Control => {}
            other => return message(profile, other).to_vec(),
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
        InboxOutcome::Message(..)
        | InboxOutcome::UnconfirmedMessage(_)
        | InboxOutcome::MessageRequest { .. } => {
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
        .received_grants_for_test()
        .unwrap()
        .iter()
        .map(|(_, grant)| grant)
        .filter(|grant| *grant.mailbox_id() == mailbox.mailbox_id())
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

/// Publishes to the node at `to` the records of the account that the node at `from` serves: no node
/// copies them to another one by itself.
pub async fn relay_records(from: &str, to: &str, account_id: [u8; 32]) {
    let [mut source, mut target] = [
        DirectoryClient::new(
            connector()
                .connect_directory(NetworkEntry::public(), from)
                .await
                .unwrap(),
        ),
        DirectoryClient::new(
            connector()
                .connect_directory(NetworkEntry::public(), to)
                .await
                .unwrap(),
        ),
    ];
    let identity_doc = source
        .fetch_record(FetchKind::IdentityDoc, account_id)
        .await
        .unwrap();
    // The relay is no device of the account: it reads the list as a contact.
    let list = source.fetch_device_list(account_id).await.unwrap();
    let device_list = list.of_contact(another_account()).unwrap();
    let sender = TestSender::new();
    for (kind, record) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        let sent = target.publish_record(kind, record, sender.permit()).await;
        sent.unwrap();
    }
}

/// A connection to `address` through which `plan` sees every request.
pub async fn through(
    address: &str,
    plan: &FaultPlan,
) -> DirectoryClient<Faulty<<Libp2pConnector as DirectoryConnector>::Node>> {
    DirectoryClient::new(Faulty::new(
        connector()
            .connect_directory(NetworkEntry::public(), address)
            .await
            .unwrap(),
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
