// SPDX-License-Identifier: AGPL-3.0-only
//! The world of the flow: three real `pigeon-node` binaries with a relay in
//! front of each, the account A with its devices (linked by the F06 path), the
//! accepted contact B, one manual clock for the profiles of A, and what the
//! scene keeps to read the flow afterwards.
//!
//! Layout of the nodes (the F06 layout, `f06_link_device.rs`): node 0 holds the
//! bundles, the one-time prekeys and the intro queues of every device and the
//! first copy of every record; node 1 holds the mailboxes of the devices of A;
//! node 2 holds the mailbox of B. The devices of A name node 1 first and node 0
//! second on their card, so a sender `Put`s into the mailbox of each device at
//! node 1 and falls back to the intro queue at node 0.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the linking and the messaging futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, UNIX_EPOCH},
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, mailbox_registration::MailboxRegistration, prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::clock::{Clock as _, ManualClock, SystemClock};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_sdk::{
    DeviceAccount, Libp2pConnector, MailboxVault as _, NodeRoles, Profile, PublishRequest,
    directory::{DirectoryClient, FetchKind},
    libp2p_node::{ClassU, Libp2pNode},
    new_device_draft::DraftEnvironment,
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;
use zeroize::Zeroizing;

use super::{
    Device, Devices, linking, logs,
    node_store::{self, Registration},
    oracle,
    relay::Relay,
    support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess},
    tap::{Actor, Wire},
};

/// The network of the flow.
pub const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// One-time prekeys each device publishes.
pub const PREKEYS: usize = 3;
/// The requests a second, and the burst, the test nodes serve to one connection
/// (the limit is raised for the same reason as in `sibling_rotation.rs`).
const REQUESTS_PER_SECOND: &str = "200";
/// The node that holds bundles, prekeys, intro queues and the first copy of the
/// records.
pub const BUNDLE_NODE: usize = 0;
/// The node that holds the mailboxes of the devices of A.
pub const ACCOUNT_NODE: usize = 1;
/// The node that holds the mailbox of B.
pub const CONTACT_NODE: usize = 2;

/// The password of the first device of A.
pub const PASSWORD_FIRST: &str = "f07 first device password";
/// The password of the second device of A.
pub const PASSWORD_SECOND: &str = "f07 second device password";
/// The password of the third device of A.
pub const PASSWORD_THIRD: &str = "f07 third device password";
/// The password of the contact.
pub const PASSWORD_CONTACT: &str = "f07 contact password";

/// The network of the flow as a type.
pub fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// One device of the flow: its profile, opened with its password alone.
pub struct Member {
    /// The profile.
    pub profile: Profile,
    /// The account handle the SDK takes.
    pub handle: DeviceAccount,
    /// The account of the device.
    pub account_id: AccountId,
    /// The database file of the profile.
    pub path: PathBuf,
    /// The password of the profile.
    pub password: &'static str,
    /// The connector this device uses.
    pub actor: Actor,
}

impl Member {
    /// The device `path` holds, opened with the password alone in `environment`.
    pub fn open(
        path: &Path,
        password: &'static str,
        actor: Actor,
        environment: &DraftEnvironment,
    ) -> Self {
        let profile =
            Profile::open_existing_in(path, password.as_bytes(), environment).expect("opens");
        let handle = profile.device_account().expect("the stored seed opens");
        let account_id = handle.account_id().unwrap();
        Self {
            profile,
            handle,
            account_id,
            path: path.to_owned(),
            password,
            actor,
        }
    }
}

/// The state of the running flow.
pub struct World {
    /// Which devices A has.
    pub devices: Devices,
    /// The nodes.
    pub nodes: Vec<NodeProcess>,
    /// The relays in front of the nodes: the traffic of the flow.
    pub relays: Vec<Relay>,
    /// The addresses the devices dial (the relays').
    pub addresses: Vec<String>,
    /// The folder of the profiles of the flow.
    pub folder: tempfile::TempDir,
    /// The folder of the copies the deadline probe opens.
    pub probes: tempfile::TempDir,
    /// The manual clock of the profiles of A.
    pub clock: ManualClock,
    /// What every connector wrote down.
    pub wire: Wire,
    /// The permits of the actions of the test itself.
    pub sender: support::TestSender,
    /// The first device of A.
    pub first: Member,
    /// The device that gets revoked.
    pub second: Member,
    /// The sibling of the three-device case.
    pub third: Option<Member>,
    /// The contact B.
    pub contact: Member,
    /// The seed of A and the seed of B.
    pub seeds: [Zeroizing<String>; 2],
    /// The account of the second device, to sign its prekey batches.
    pub second_account: Account,
    /// The private prekeys that go with those batches.
    pub second_prekeys: PrivatePrekeys,
    /// The sequence number of the next prekey batch of the second device.
    pub prekey_sequence: u64,
    /// What the node held for each remaining mailbox before the revocation.
    pub before: BTreeMap<Actor, Registration>,
    /// The time of the clock at the revocation, in Unix seconds.
    pub revoked_at: Option<u64>,
    /// How far past the revocation the clock stands.
    pub offset: Duration,
    /// The deadline each device drew, once read.
    pub deadlines: Mutex<BTreeMap<Actor, Duration>>,
}

/// The seconds since the Unix epoch of `clock`.
pub fn unix_secs(clock: &ManualClock) -> u64 {
    clock
        .now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
}

/// The environment of a profile of A: the test cost and the manual clock.
pub fn environment_of(clock: &ManualClock) -> DraftEnvironment {
    support::test_cost_environment().with_wall_clock(clock.wall_clock())
}

/// The nodes a device of A reads its mailbox and its intro queue at.
pub fn account_roles(addresses: &[String]) -> NodeRoles {
    NodeRoles::choose(&[
        addresses[ACCOUNT_NODE].clone(),
        addresses[BUNDLE_NODE].clone(),
    ])
    .unwrap()
}

/// The nodes B reads its mailbox and its intro queue at.
pub fn contact_roles(addresses: &[String]) -> NodeRoles {
    NodeRoles::choose(&[
        addresses[CONTACT_NODE].clone(),
        addresses[BUNDLE_NODE].clone(),
    ])
    .unwrap()
}

/// A node that takes mailboxes and the records of new identities of the network
/// `public`, and its address.
fn spawn_node() -> (NodeProcess, String) {
    let node = NodeProcess::spawn_with(&[
        "--allow-new-mailboxes",
        "--max-mailboxes",
        "16",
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

/// A new account whose derived keys are not their own clamping (the oracle would
/// answer one value for two secrets, and the scan could not tell a plant of one
/// from a plant of the other).
fn fresh_identity() -> (
    Box<pigeon_sdk::ConfirmedIdentity>,
    support::displayed_seed::SeedTexts,
) {
    loop {
        let (confirmed, texts) = confirm_new_identity();
        let derived = oracle::derive(&texts.canonical);
        if derived.identity_okm != derived.identity_clamped {
            return (confirmed, texts);
        }
    }
}

/// A directory connection to `address`.
pub async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// A new account made the way F01 makes it (a seed shown and confirmed, a
/// profile at the test cost, the records, the bundle and the one-time prekeys
/// published at `node_address`), then closed. Returns its seed.
async fn create_account(path: &Path, password: &str, node_address: &str) -> Zeroizing<String> {
    let (confirmed, texts) = fresh_identity();
    let identity = confirmed
        .open_profile_in(path, password.as_bytes(), support::test_cost_environment())
        .unwrap();
    identity
        .publish(
            &Libp2pConnector,
            &PublishRequest {
                node_address: node_address.to_owned(),
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: PREKEYS,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    drop(identity);
    Zeroizing::new(texts.canonical)
}

/// Copies the two records of the account of `member` from the node `from` to
/// every node of `to`, which is what the replication of the swarms will do
/// (shortcut (a) of the head of `f07_revoke_device.rs`). The copy of the list
/// goes through the observation step of `member` (ADR 0027 section 2.2).
pub async fn replicate_records(member: &Member, from: &str, to: &[String]) {
    let mut source = directory_of(from).await;
    let identity_doc = source
        .fetch_record(FetchKind::IdentityDoc, *member.account_id.as_bytes())
        .await
        .unwrap();
    let records = member
        .profile
        .published_records(&member.account_id)
        .unwrap()
        .unwrap();
    let device_list = source
        .fetch_device_list(*member.account_id.as_bytes())
        .await
        .unwrap()
        .observe(
            &member.profile,
            &member.account_id,
            records.identity_doc().keys(),
        )
        .unwrap()
        .into_bytes();
    for (kind, bytes) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        for address in to {
            directory_of(address)
                .await
                .publish_record(
                    kind,
                    bytes.clone(),
                    member.profile.refuse_when_removed().unwrap(),
                )
                .await
                .unwrap();
        }
    }
}

/// The existing device accepts `contact`: it holds the contact's records and
/// has accepted it as a correspondent, so the provisioning carries it to the
/// new device (ADR 0025 section 2.8.2).
fn accept_as_correspondent(existing: &Member, contact: &Member) {
    let records = contact
        .profile
        .published_records(&contact.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    existing
        .profile
        .accept_contact(&contact.account_id, identity_doc, device_list)
        .unwrap();
    existing
        .profile
        .add_correspondent(&contact.account_id)
        .unwrap();
}

/// Makes the mailbox of `profile` in the network of the flow and registers it at
/// `address`.
async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile.create(&network(), &SystemClock).unwrap();
    let record = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .register(&record, profile.refuse_when_removed().unwrap())
        .await
        .unwrap();
    profile.mark_registered(&mailbox, address).unwrap();
    mailbox
}

/// The path of the database of the profile `name`, in a folder of its own inside
/// `folder`; the folder goes away with `folder`.
pub fn profile_path(folder: &Path, name: &str) -> PathBuf {
    let home = tempfile::Builder::new()
        .prefix(name)
        .tempdir_in(folder)
        .unwrap()
        .keep();
    home.join("profile.db")
}

/// Copies every file of the folder of a profile into the existing folder `into`
/// and returns the path of the database inside it: a copy of a profile can be
/// asked what it holds at another time without touching the profile itself.
pub fn copy_profile(path: &Path, into: &Path) -> PathBuf {
    for entry in std::fs::read_dir(path.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            copy_file(&entry.path(), &into.join(entry.file_name()));
        }
    }
    into.join(path.file_name().unwrap())
}

/// Copies one file of a test profile.
fn copy_file(from: &Path, to: &Path) {
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (PS-868, PS-809): the test copies the files of its own temporary profile, never the profile of a user"
    )]
    let copied = std::fs::copy(from, to);
    copied.unwrap();
}

impl World {
    /// The nodes, the accounts, the devices, the contact and their messages.
    pub async fn start(devices: Devices) -> Self {
        logs::install();
        let mut nodes = Vec::new();
        let mut relays = Vec::new();
        for _ in 0..3 {
            let (node, address) = spawn_node();
            relays.push(Relay::in_front_of(&address));
            nodes.push(node);
        }
        let addresses: Vec<String> = relays.iter().map(|r| r.address().to_owned()).collect();
        let folder = tempfile::tempdir().unwrap();
        let clock = ManualClock::at_unix_secs(
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let paths = |name: &str| profile_path(folder.path(), name);
        let (first_path, contact_path, second_path) =
            (paths("first"), paths("contact"), paths("second"));
        let third_path = (devices == Devices::Three).then(|| paths("third"));
        let seed_a = create_account(&first_path, PASSWORD_FIRST, &addresses[BUNDLE_NODE]).await;
        let seed_b = create_account(&contact_path, PASSWORD_CONTACT, &addresses[BUNDLE_NODE]).await;
        let first = Member::open(
            &first_path,
            PASSWORD_FIRST,
            Actor::First,
            &environment_of(&clock),
        );
        let contact = Member::open(
            &contact_path,
            PASSWORD_CONTACT,
            Actor::Contact,
            &support::test_cost_environment(),
        );
        for member in [&first, &contact] {
            replicate_records(member, &addresses[BUNDLE_NODE], &addresses[1..]).await;
        }
        accept_as_correspondent(&first, &contact);
        registered_mailbox(&first.profile, &addresses[ACCOUNT_NODE]).await;

        // The third device is linked first, so the second one carries its grant
        // from the existing device (the grants of the provisioning, ADR 0021
        // section 2.5).
        let environment = environment_of(&clock);
        let third = if let Some(third_path) = &third_path {
            linking::link_device(&first, &addresses, third_path, PASSWORD_THIRD, &clock).await;
            Some(Member::open(
                third_path,
                PASSWORD_THIRD,
                Actor::Third,
                &environment,
            ))
        } else {
            None
        };
        linking::link_device(&first, &addresses, &second_path, PASSWORD_SECOND, &clock).await;
        let second = Member::open(&second_path, PASSWORD_SECOND, Actor::Second, &environment);
        let (second_account, second_prekeys) = second_prekey_material(&seed_a, &second);
        let mut world = Self {
            devices,
            nodes,
            relays,
            addresses,
            folder,
            probes: tempfile::tempdir().unwrap(),
            clock,
            wire: Wire::default(),
            sender: support::TestSender::new(),
            first,
            second,
            third,
            contact,
            seeds: [seed_a, seed_b],
            second_account,
            second_prekeys,
            prekey_sequence: 10,
            before: BTreeMap::new(),
            revoked_at: None,
            offset: Duration::ZERO,
            deadlines: Mutex::new(BTreeMap::new()),
        };
        world.establish_messages().await;
        world.remember_registrations();
        world
    }

    /// The device of the flow named by the story.
    pub fn member(&self, device: Device) -> &Member {
        match device {
            Device::First => &self.first,
            Device::Second => &self.second,
            Device::Third => self.third.as_ref().expect("the three-device case"),
        }
    }

    /// The devices of A that stay after the revocation.
    pub fn remaining(&self) -> Vec<Device> {
        let mut remaining = vec![Device::First];
        if self.third.is_some() {
            remaining.push(Device::Third);
        }
        remaining
    }

    /// The address of the node at `index`, as the devices dial it.
    pub fn node(&self, index: usize) -> &str {
        &self.addresses[index]
    }

    /// The data directory of the node at `index`.
    pub fn data_dir(&self, index: usize) -> &Path {
        self.nodes[index].data_dir()
    }

    /// What the nodes hold for `mailbox`: the registration of the node that
    /// holds one at the highest version.
    pub fn registration_of(&self, mailbox: &MailboxId) -> Option<Registration> {
        self.nodes
            .iter()
            .filter_map(|node| node_store::registration(node.data_dir(), mailbox))
            .max_by_key(|registration| registration.version)
    }

    /// The mailbox of `member` in the network of the flow.
    pub fn mailbox_of(member: &Member) -> OwnMailbox {
        member
            .profile
            .load(&network())
            .unwrap()
            .expect("the device has a mailbox")
    }

    fn remember_registrations(&mut self) {
        for device in self.remaining() {
            let mailbox = Self::mailbox_of(self.member(device));
            let held = self
                .registration_of(&mailbox.mailbox_id())
                .expect("a node holds the mailbox");
            self.before.insert(self.member(device).actor, held);
        }
    }
}

/// The account of the second device and the private prekeys of a throwaway first
/// record set, to sign the prekey batches the scene publishes for it.
fn second_prekey_material(seed: &str, second: &Member) -> (Account, PrivatePrekeys) {
    let account = Account::for_device(
        crate::support::test_seed::from_provisioning(seed.as_bytes()).unwrap(),
        second.profile.device_id(),
        RegistrationId::generate(),
    );
    let first = support::first_records(
        &account,
        second.profile.device_for_test().auth_key(),
        vec![network()],
        &SystemClock,
    );
    (account, first.private_prekeys)
}
