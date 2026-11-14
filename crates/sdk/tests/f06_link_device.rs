// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F06 (docs/flows.yaml, card PS-698): link a second device to an account
//! by QR code with confirmation of the account number, on the public network,
//! with two real devices and real nodes (spec section 7.2; ADR 0025 sections
//! 2.8.3 to 2.8.5).
//!
//! The devices, the linking, the profiles and the nodes are the product's own
//! code, with three shortcuts that the last paragraph lists:
//!
//! - three real `pigeon-node` binaries over TCP on the loopback address, all
//!   serving the network `public` (the test copies the account's records to
//!   the nodes the way replication will);
//! - the existing device A1 is a real profile on disk (`SQLCipher`, Argon2id at
//!   its production cost) made by the F01 path and reopened with its password
//!   alone (`Profile::open`, `device_account`); it links through the profile's
//!   one linking state and reads its mailbox through `ProfileInbox::open_or_link`
//!   (rule A1 of ADR 0025 section 2.8.4);
//! - the new device A2 is the real `NewDeviceLinking` with the real
//!   `MemoryDrafter`, activated into a real profile, which then publishes its
//!   bundle and one-time prekeys (card PS-817);
//! - the contact B is a second account with its own real profile and records.
//!
//! The steps, in order: the invitation, the QR text scanned by A1, the account
//! number (spec section 3.2 step 3) shown alike on both screens, and different
//! from the step-2 check code, and confirmed on both devices, the
//! provisioning, the reply, `DeviceList` v2, the bundle, and the first message
//! both ways, each sealed from the bundle the other side fetched from a node. Then the new device restarts: the
//! test drops every handle and runs the real `pigeon-cli receive` as a separate
//! process that opens the profile with the password alone (criterion 3).
//!
//! The shortcuts of this test, each until a later card gives the product the
//! path (none of them fakes crypto):
//!
//! - (a) the account's records are copied from one node to the others, where
//!   the nodes will replicate them (PS-032);
//! - (b) the write key of a mailbox is handed from one device to the other,
//!   where a contact will put with the write grant it received (PS-503, joint
//!   with PS-438; the grants travel in the messages since PS-502, and the
//!   carried grants of the linking itself are the product's);
//! - (c) the first message to a device is composed in the test from the
//!   `pigeon-core` primitives (`resolve_peer`, `OutboundConversation`,
//!   `seal_from_device`), where the SDK will have its own call for it (PS-438).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

mod support;

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    identity_records::device_list::{DeviceStatus, VerifiedDeviceList},
    mailbox_registration::MailboxRegistration,
    seed::Seed,
    write_grant::WriteGrant,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::{
    clock::{Clock as _, SystemClock},
    monotonic::ManualMonotonicClock,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    Confirmation, ContactCard, DeviceAccount, InboxOutcome, Libp2pConnector, LinkingCode,
    MailboxVault as _, Messenger, PeerPins, Profile, PublishRequest, SEED_GROUP_LEN, SharedVault,
    begin_identity,
    directory::{DirectoryClient, FetchKind},
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, LinkingState, NewDeviceLinking, NodeAddresses,
        OwnDevice, ReplyEvent, ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    linking_code::CheckCode,
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, NodeConnector as _, OutboundNode as _, OwnMailboxNode as _},
    resolve_peer,
};
use pigeon_store::own_mailboxes::OwnMailbox;
use support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const EXISTING_PASSWORD: &str = "f06 existing device password";
const NEW_DEVICE_PASSWORD: &str = "f06 new device password";
const CONTACT_PASSWORD: &str = "f06 contact password";
/// One-time prekeys each device publishes: enough for a first message each way.
const PREKEYS: usize = 3;
/// What the contact writes to the new device and what it answers.
const TO_NEW_DEVICE: &[u8] = b"F06 first message, contact to new device";
const TO_CONTACT: &[u8] = b"F06 first message, new device to contact";
/// What the contact writes to the restarted new device.
const AFTER_RESTART: &[u8] = b"F06 message after the restart of the new device";
/// How long the restarted `pigeon-cli receive` may take to write its card and
/// to see the message.
const CLI_WAIT: Duration = Duration::from_secs(120);

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A node that takes mailboxes and the records of new identities of the
/// network `public`.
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
    ]);
    let address = node.address();
    (node, address)
}

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// A device of the test: its profile, opened with the password alone, and the
/// account it keeps, as the handle the SDK takes and as the core account the
/// test needs to play a contact (the first message of a device is sealed with
/// the keys of the account, which only `pigeon-core` can do).
struct Device {
    profile: Profile,
    handle: DeviceAccount,
    account: Account,
    account_id: AccountId,
    /// The seed text the account was made from, for the devices linked to it.
    seed_text: String,
}

impl Device {
    /// Opens the profile at `path` the way every start after the first does:
    /// the password alone (PS-826).
    fn reopened(path: &Path, password: &str, seed_text: &str) -> Self {
        let profile = Profile::open(path, password.as_bytes()).expect("opens with the password");
        let handle = profile.device_account().expect("the stored seed opens");
        let account = Account::for_device(
            Seed::parse_typed(seed_text).expect("the seed text of the account"),
            profile.device_id(),
            profile.device().registration_id(),
        );
        let account_id = handle.account_id().unwrap();
        assert_eq!(account.account_id().unwrap(), account_id);
        Self {
            profile,
            handle,
            account,
            account_id,
            seed_text: seed_text.to_owned(),
        }
    }
}

/// The first device of a new account, created and published the way F01 does
/// (a seed shown and confirmed, a profile, the records, the bundle and the
/// one-time prekeys), then closed and opened again with the password alone.
async fn first_device(path: &Path, password: &str, node_address: &str) -> Device {
    let mut pending = begin_identity().unwrap();
    let group = pending.confirmation_group();
    let (answer, seed_text) = pending
        .expose_for_display(|text| {
            (
                text[group * SEED_GROUP_LEN..(group + 1) * SEED_GROUP_LEN].to_owned(),
                text.to_owned(),
            )
        })
        .unwrap();
    let Confirmation::Confirmed(confirmed) = pending.confirm(&answer).unwrap() else {
        panic!("the asked group was refused");
    };
    let identity = confirmed.open_profile(path, password.as_bytes()).unwrap();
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
    Device::reopened(path, password, &seed_text)
}

/// Copies the account's two records from `from` to every node of `to`, which
/// is what the replication of the swarms will do. `profile` is the device of
/// the account that reads them: its own served list goes through the
/// observation step (ADR 0027 section 2.2), and it sends the copies.
async fn replicate_records(profile: &Profile, account_id: &AccountId, from: &str, to: &[String]) {
    let mut source = directory_of(from).await;
    let identity_doc = source
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
        .unwrap();
    let records = profile.published_records(account_id).unwrap().unwrap();
    let device_list = source
        .fetch_device_list(*account_id.as_bytes())
        .await
        .unwrap()
        .observe(profile, account_id, records.identity_doc().keys())
        .unwrap()
        .into_bytes();
    for (kind, bytes) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        for address in to {
            directory_of(address)
                .await
                .publish_record(kind, bytes.clone(), profile.refuse_when_removed().unwrap())
                .await
                .unwrap();
        }
    }
}

/// The existing device accepts `contact`: it holds the contact's records and
/// has accepted it as a correspondent, so the provisioning carries it to the
/// new device (ADR 0025 section 2.8.2).
fn accept_as_correspondent(existing: &Device, contact: &Device) {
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

/// A mailbox of the device in `network`, from its profile, registered at the
/// node `address` and recorded as registered there.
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

/// Every blob in the mailbox at `address`, oldest first.
async fn blobs_of(address: &str, mailbox: &OwnMailbox) -> Vec<Vec<u8>> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// Writes `blob` into `mailbox` at `address` with its write key, over a class
/// N connection, as a contact that holds the key does; `sender` is the
/// profile of that contact.
async fn put_into(address: &str, mailbox: &OwnMailbox, blob: Vec<u8>, sender: &Profile) {
    Libp2pConnector
        .connect_outbound(address)
        .await
        .unwrap()
        .put(
            &mailbox.mailbox_id(),
            blob,
            mailbox.write_key(),
            now_ms(),
            sender.refuse_when_removed().unwrap().into(),
        )
        .await
        .unwrap();
}

/// The first message of `sender` to the device `to_device` of `to_account`,
/// sealed from the bundle and the one-time prekey the node at `directory_node`
/// hands out, with the sender's own signed records attached (ADR 0011 section
/// 2.6). `own_records` are the sender's `IdentityDoc` and `DeviceList` bytes
/// and its verified list.
async fn first_message(
    directory_node: &str,
    sender: (&Account, &pigeon_crypto::device_auth::DeviceAuthKey),
    own_records: (&VerifiedDeviceList, &[u8], &[u8]),
    to_account: &AccountId,
    to_device: DeviceId,
    text: &[u8],
) -> Vec<u8> {
    let mut directory = directory_of(directory_node).await;
    let own = sender.0.account_id().unwrap();
    let peer = resolve_peer(
        &mut directory,
        to_account,
        to_device,
        &PeerPins::default(),
        &own,
    )
    .await
    .expect("the contact resolves the device from the node");
    let mut conversation = OutboundConversation::start_to_device(
        sender.0,
        peer.device(),
        peer.bundle(),
        peer.one_time_prekey(),
        Arc::new(SystemClock),
    )
    .unwrap();
    let (list, identity_doc, device_list) = own_records;
    let sending = SendingDevice::new(sender.1, list, identity_doc, device_list).unwrap();
    conversation
        .seal_from_device(
            &OutgoingPayload::text(text),
            SizeClass::MailboxPut,
            &sending,
        )
        .unwrap()
}

/// What `device` reads from `blob` through its profile inbox, the linking
/// handler first (rule A1).
async fn opened_message(device: &Device, blob: &[u8]) -> Vec<u8> {
    let mut inbox = device.profile.inbox(Arc::new(SystemClock));
    match inbox.open_or_link(&device.handle, blob).await.unwrap() {
        InboxOutcome::Message(plaintext) => plaintext.to_vec(),
        InboxOutcome::Control => panic!("a message was expected, a control message arrived"),
        InboxOutcome::Linking(_) => panic!("a message was expected, the linking took the blob"),
    }
}

/// Path of `pigeon-cli` next to the test binaries, built first if needed (the
/// same way the node is: the `sdk` and the `cli` never see each other as
/// crates, so the test runs the binary an operator runs).
fn cli_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        let test_binary = std::env::current_exe().unwrap();
        // <target>/<profile>/deps/<test binary> -> <target>/<profile>
        let profile_dir = test_binary.parent().and_then(Path::parent).unwrap();
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.args(["build", "--locked", "-p", "pigeon-cli"]);
        if profile_dir
            .file_name()
            .is_some_and(|name| name == "release")
        {
            build.arg("--release");
        }
        let status = build
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("cannot run cargo to build pigeon-cli");
        assert!(status.success(), "cargo build -p pigeon-cli failed");
        let binary = profile_dir.join("pigeon-cli");
        assert!(binary.exists(), "no pigeon-cli at {}", binary.display());
        binary
    })
}

/// The node that holds the invitation, the new device's mailbox and the bundles.
const NEW_DEVICE_NODE: usize = 0;
/// The node that holds the mailbox of the existing device.
const EXISTING_DEVICE_NODE: usize = 1;
/// The node that holds the mailbox of the contact.
const CONTACT_NODE: usize = 2;

/// The world of the flow: three real nodes, the existing device A1 and the
/// contact B, each the first device of its own account.
struct Flow {
    _nodes: Vec<NodeProcess>,
    addresses: Vec<String>,
    directory: tempfile::TempDir,
    existing: Device,
    contact: Device,
}

impl Flow {
    /// The nodes, and the two accounts published on the first one and copied to
    /// the others.
    async fn start() -> Self {
        let spawned: Vec<(NodeProcess, String)> = (0..3).map(|_| spawn_node()).collect();
        let addresses: Vec<String> = spawned.iter().map(|(_, address)| address.clone()).collect();
        let nodes = spawned.into_iter().map(|(node, _)| node).collect();
        let directory = tempfile::tempdir().unwrap();
        let existing = first_device(
            &directory.path().join("existing.db"),
            EXISTING_PASSWORD,
            &addresses[NEW_DEVICE_NODE],
        )
        .await;
        let contact = first_device(
            &directory.path().join("contact.db"),
            CONTACT_PASSWORD,
            &addresses[NEW_DEVICE_NODE],
        )
        .await;
        for device in [&existing, &contact] {
            replicate_records(
                &device.profile,
                &device.account_id,
                &addresses[NEW_DEVICE_NODE],
                &addresses[1..],
            )
            .await;
        }
        accept_as_correspondent(&existing, &contact);
        Self {
            _nodes: nodes,
            addresses,
            directory,
            existing,
            contact,
        }
    }

    fn node(&self, index: usize) -> &str {
        &self.addresses[index]
    }

    /// Step 1, the invitation: the new device publishes it on its node and
    /// shows the text code that a QR code carries.
    async fn invite(
        &self,
    ) -> (
        NewDeviceLinking<Libp2pConnector>,
        zeroize::Zeroizing<String>,
    ) {
        let linking = NewDeviceLinking::publish(
            Libp2pConnector,
            &self.addresses[NEW_DEVICE_NODE..=NEW_DEVICE_NODE],
            Arc::new(SystemClock),
            Arc::new(ManualMonotonicClock::stopped()),
        )
        .await
        .expect("the invitation is published");
        let code_text = linking.code().unwrap().to_text();
        assert!(
            LinkingCode::parse(&code_text).is_ok(),
            "the code text parses back"
        );
        (linking, code_text)
    }

    /// Steps 2 and 3: A1 reads the code text as scanned (a QR scan, so the
    /// check codes are compared on screen, not typed), checks the bundle at
    /// the node, confirms the number it shows and provisions the seed, the
    /// records and the grant of its own mailbox through the node's intro queue.
    /// Returns that mailbox, on A1's node, where the new device's reply goes.
    async fn scan_and_provision(
        &self,
        linking: &mut NewDeviceLinking<Libp2pConnector>,
        code_text: &str,
    ) -> OwnMailbox {
        let existing = &self.existing;
        let mailbox = registered_mailbox(&existing.profile, self.node(EXISTING_DEVICE_NODE)).await;
        let existing_key = existing.profile.device().auth_key().public_key().unwrap();
        let carried = CarriedGrant::new(
            GrantSender::of_device(&existing.account_id, &existing_key),
            WriteGrant::new(
                network(),
                mailbox.mailbox_id(),
                mailbox.write_key(),
                mailbox.registration_version(),
            ),
        );
        let existing_linking = existing.profile.linking().clone();
        let offer = existing_linking
            .lock()
            .await
            .offer(&Libp2pConnector, code_text, CodeOrigin::Scanned)
            .await
            .expect("E1 to E7");
        let existing_screen = offer.check_code().to_display_text();
        assert_eq!(
            existing_screen.split(' ').count(),
            4,
            "the step-2 check code is shown in four groups"
        );
        let confirmed = offer.confirm_displayed_match().expect("E8");
        let records = existing
            .profile
            .published_records(&existing.account_id)
            .unwrap()
            .unwrap();
        let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
        let receipt = existing_linking
            .lock()
            .await
            .send(
                confirmed,
                existing
                    .profile
                    .authorize(EXISTING_PASSWORD.as_bytes())
                    .unwrap(),
                &existing.profile,
                &OwnDevice {
                    account: &existing.handle,
                    device_key: existing.profile.device().auth_key(),
                    identity_doc,
                    device_list,
                    verified_device_list: records.device_list(),
                },
                vec![carried],
            )
            .await
            .expect("E9");
        assert_eq!(
            (
                receipt.correspondents_sent,
                receipt.correspondents_not_carried
            ),
            (1, 0),
            "the provisioning carries the one correspondent the existing device accepted"
        );
        assert_eq!(linking.poll().await, Ok(Watch::Accepted));
        assert_eq!(linking.carried_grant_count(), 1);
        let new_device_screen = linking.account_number().expect("shown once accepted");
        let existing_account_number = existing_linking
            .lock()
            .await
            .pending()
            .expect("the provisioning started a pending linking")
            .account_number();
        assert_eq!(
            new_device_screen.to_display_text(),
            existing_account_number.to_display_text(),
            "step 3: the user sees the same account number on both screens"
        );
        assert!(
            new_device_screen.matches(&existing_account_number.to_display_text()),
            "step 3: the comparison of the two account numbers succeeds"
        );
        assert_eq!(
            new_device_screen,
            CheckCode::of(&existing.account_id),
            "step 3: the number is the account number of the account being linked"
        );
        assert_ne!(
            new_device_screen.to_display_text(),
            existing_screen,
            "step 3 is not the step-2 check code of the temporary account"
        );
        mailbox
    }

    /// The new device's user confirms the account number, then the reply goes to
    /// A1's mailbox with the new device's own mailbox registered on its node.
    async fn reply(
        &self,
        linking: &mut NewDeviceLinking<Libp2pConnector>,
        drafter: &MemoryDrafter,
    ) {
        linking.confirm_safety_number().unwrap();
        let nodes = NodeAddresses {
            own_node: self.node(NEW_DEVICE_NODE).to_owned(),
            reply_node: self.node(EXISTING_DEVICE_NODE).to_owned(),
            directory_nodes: self.addresses.clone(),
        };
        assert_eq!(
            linking
                .send_reply(&Libp2pConnector, drafter, &nodes)
                .await
                .unwrap(),
            ReplyOutcome::Sent
        );
        assert_eq!(linking.state(), LinkingState::Waiting);
    }

    /// Step 4: A1 reads the reply through the A1 path (the linking handler
    /// first), confirms the account number and lists the new device: `DeviceList`
    /// v2 is signed and published, and the new device's grants are stored.
    async fn existing_lists_the_new_device(&self, mailbox: &OwnMailbox) {
        let existing = &self.existing;
        let blobs = blobs_of(self.node(EXISTING_DEVICE_NODE), mailbox).await;
        let [reply] = blobs.as_slice() else {
            panic!("one reply expected, got {}", blobs.len());
        };
        let mut inbox = existing.profile.inbox(Arc::new(SystemClock));
        let outcome = inbox.open_or_link(&existing.handle, reply).await.unwrap();
        assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
        let existing_linking = existing.profile.linking().clone();
        existing_linking
            .lock()
            .await
            .pending()
            .expect("a linking is pending")
            .confirm_safety_number();
        let records = existing
            .profile
            .published_records(&existing.account_id)
            .unwrap()
            .unwrap();
        let (identity_doc, _) = records.records_to_hand_out().unwrap();
        let mut directory = directory_of(self.node(NEW_DEVICE_NODE)).await;
        let listed = existing_linking
            .lock()
            .await
            .apply_reply(StepFour {
                directory: &mut directory,
                profile: &existing.profile,
                account: &existing.handle,
                identity_doc: records.identity_doc(),
                identity_doc_bytes: identity_doc,
                held_device_list: records.kept_list(),
            })
            .await
            .expect("A6 to A9")
            .expect("a held, confirmed reply");
        assert_eq!(listed.device_id(), id(2));
        assert_eq!(listed.list_version(), 2);
        replicate_records(
            &existing.profile,
            &existing.account_id,
            self.node(NEW_DEVICE_NODE),
            &self.addresses[1..],
        )
        .await;
        // DeviceList v2 as another node serves it to the contact: two active
        // devices, A1 as 1 and the new key as 2.
        let served = directory_of(self.node(CONTACT_NODE))
            .await
            .fetch_device_list(*existing.account_id.as_bytes())
            .await
            .unwrap()
            .of_contact(&self.contact.account_id)
            .unwrap();
        let list =
            VerifiedDeviceList::verify(&served, records.identity_doc().keys(), None).unwrap();
        assert_eq!(list.version(), 2);
        assert_eq!(list.devices().active().len(), 2);
        assert_eq!(
            list.devices().status(listed.device_key()),
            Some(DeviceStatus::Active(id(2)))
        );
    }

    /// Step 5: the new device sees the listing, activates its profile and
    /// publishes its bundle and one-time prekeys on its node. Returns the path
    /// of the profile; nothing of the device is kept open.
    async fn activate_and_publish(
        &self,
        linking: &mut NewDeviceLinking<Libp2pConnector>,
        drafter: &MemoryDrafter,
    ) -> PathBuf {
        let WaitEnd::Linked(linked) =
            tokio::time::timeout(Duration::from_secs(120), linking.wait(&Libp2pConnector))
                .await
                .expect("the wait ends")
                .unwrap()
        else {
            panic!("the verified listing lists the device");
        };
        assert_eq!(linked.device_id(), id(2));
        let path = self.directory.path().join("new-device.db");
        let profile =
            tokio::task::block_in_place(|| drafter.activate(&linked, &path)).expect("activation");
        let published = publish_new_device_keys(
            &linked,
            &profile,
            &Libp2pConnector,
            self.node(NEW_DEVICE_NODE),
            PREKEYS,
            &SystemClock,
        )
        .await
        .expect("the bundle and the one-time prekeys are published");
        assert_eq!(published.device_list_version, 2);
        assert_eq!(published.one_time_prekeys_stored, 3);
        path
    }

    /// Step 6, the first message both ways, each from the bundle the other side
    /// fetched from a node. The contact writes to the new device (the test
    /// hands it the write key of the new device's mailbox) and the new device
    /// answers into the contact's mailbox.
    async fn first_messages_both_ways(&self, new_device: &Device, new_mailbox: &OwnMailbox) {
        let contact = &self.contact;
        let contact_mailbox = registered_mailbox(&contact.profile, self.node(CONTACT_NODE)).await;
        let contact_records = contact
            .profile
            .published_records(&contact.account_id)
            .unwrap()
            .unwrap();
        let (contact_doc, contact_list) = contact_records.records_to_hand_out().unwrap();
        // The bundle and the one-time prekeys live on the node each device
        // published them to, not on every node.
        let to_new_device = first_message(
            self.node(NEW_DEVICE_NODE),
            (&contact.account, contact.profile.device().auth_key()),
            (contact_records.device_list(), contact_doc, contact_list),
            &new_device.account_id,
            id(2),
            TO_NEW_DEVICE,
        )
        .await;
        put_into(
            self.node(NEW_DEVICE_NODE),
            new_mailbox,
            to_new_device,
            &contact.profile,
        )
        .await;
        let blobs = blobs_of(self.node(NEW_DEVICE_NODE), new_mailbox).await;
        let [first] = blobs.as_slice() else {
            panic!("one first message expected, got {}", blobs.len());
        };
        assert_eq!(opened_message(new_device, first).await, TO_NEW_DEVICE);
        assert!(
            new_device
                .profile
                .contact(&contact.account_id)
                .unwrap()
                .is_some(),
            "the sender is stored as a contact of the new device"
        );

        // The new device's own records for the message: the account's
        // `IdentityDoc` and the v2 `DeviceList` its node serves (it lists the
        // new device as device 2). A new device keeps only its observation
        // baseline at activation, no own records, so the list is read through
        // the observation exit with the new device's profile, under the account
        // keys the owner device holds; an own list never leaves through the
        // contact exit (ADR 0027 section 2.2).
        let owner_records = self
            .existing
            .profile
            .published_records(&self.existing.account_id)
            .unwrap()
            .unwrap();
        let account_keys = owner_records.identity_doc().keys();
        let mut new_device_node = directory_of(self.node(NEW_DEVICE_NODE)).await;
        let own_doc = new_device_node
            .fetch_record(FetchKind::IdentityDoc, *new_device.account_id.as_bytes())
            .await
            .unwrap();
        let own_list = new_device_node
            .fetch_device_list(*new_device.account_id.as_bytes())
            .await
            .unwrap()
            .observe(&new_device.profile, &new_device.account_id, account_keys)
            .unwrap()
            .into_bytes();
        let own_verified = VerifiedDeviceList::verify(&own_list, account_keys, None).unwrap();
        assert_eq!(own_verified.version(), 2);
        let to_contact = first_message(
            self.node(NEW_DEVICE_NODE),
            (&new_device.account, new_device.profile.device().auth_key()),
            (&own_verified, &own_doc, &own_list),
            &contact.account_id,
            id(1),
            TO_CONTACT,
        )
        .await;
        put_into(
            self.node(CONTACT_NODE),
            &contact_mailbox,
            to_contact,
            &new_device.profile,
        )
        .await;
        let blobs = blobs_of(self.node(CONTACT_NODE), &contact_mailbox).await;
        let [reply] = blobs.as_slice() else {
            panic!("one first message expected, got {}", blobs.len());
        };
        assert_eq!(opened_message(contact, reply).await, TO_CONTACT);
    }

    /// Step 7, the restart: the caller has dropped every handle on the new
    /// device's profile, so the lock on the file is free, and the real
    /// `pigeon-cli receive` runs as a separate process. It is given the
    /// password and nothing else (no seed) and must open the same profile: the
    /// card it writes names the same account and the same mailbox, and a
    /// message of the contact arrives.
    async fn restarted_cli_receives(self, new_device_path: &Path, new_mailbox: &OwnMailbox) {
        let card_path = self.directory.path().join("new-device.card");
        let mut child = Command::new(cli_binary())
            .args(["receive", "--profile"])
            .arg(new_device_path)
            .args([
                "--node",
                self.node(NEW_DEVICE_NODE),
                "--network",
                NETWORK_HEX,
            ])
            .arg("--card-out")
            .arg(&card_path)
            .args(["--expect-stdin", "--timeout-secs", "100"])
            .env_remove("SSLKEYLOGFILE")
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot start pigeon-cli");
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(NEW_DEVICE_PASSWORD.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.write_all(AFTER_RESTART).unwrap();
        drop(stdin);
        let finished = tokio::task::spawn_blocking(move || child.wait_with_output());

        let card = card_written(&card_path).await;
        assert_eq!(card.account_id(), self.existing.account_id);
        assert_eq!(*card.mailbox_id(), new_mailbox.mailbox_id());
        // The contact writes to the restarted device from the card, with the
        // same write key as before.
        let Device {
            profile, handle, ..
        } = self.contact;
        let messenger = Messenger::new(
            Libp2pConnector,
            handle,
            SharedVault::new(profile),
            Arc::new(SystemClock),
        );
        messenger
            .send(&card, AFTER_RESTART, new_mailbox.write_key())
            .await
            .unwrap();

        let output = tokio::time::timeout(CLI_WAIT, finished)
            .await
            .expect("the restarted device ends")
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "pigeon-cli receive: {stderr}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "payload matches\n");
        assert!(stderr.contains("profile opened"), "{stderr}");
        assert!(!stderr.contains(NEW_DEVICE_PASSWORD), "{stderr}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_device_is_linked_by_qr_and_exchanges_first_messages_with_a_contact() {
    let flow = Flow::start().await;
    let (mut linking, code_text) = flow.invite().await;
    let existing_mailbox = flow.scan_and_provision(&mut linking, &code_text).await;
    let drafter = MemoryDrafter::new(NEW_DEVICE_PASSWORD, DraftEnvironment::system()).unwrap();
    flow.reply(&mut linking, &drafter).await;
    flow.existing_lists_the_new_device(&existing_mailbox).await;
    let new_device_path = flow.activate_and_publish(&mut linking, &drafter).await;

    // The new device is used from its profile alone from here on: the password
    // opens it, and the account is the stored seed's.
    let new_device = Device::reopened(
        &new_device_path,
        NEW_DEVICE_PASSWORD,
        &flow.existing.seed_text,
    );
    assert_eq!(new_device.profile.device_id(), id(2));
    assert_eq!(new_device.account_id, flow.existing.account_id);
    // The correspondent the existing device accepted arrived with the
    // provisioning (ADR 0025 section 2.8.2); the contact's first message below
    // adds none (ADR 0021 section 2.5).
    assert!(
        new_device
            .profile
            .is_correspondent(&flow.contact.account_id)
            .unwrap(),
        "the new device holds the correspondent the existing device accepted"
    );
    let new_mailbox = new_device
        .profile
        .load(&network())
        .unwrap()
        .expect("a mailbox");
    flow.first_messages_both_ways(&new_device, &new_mailbox)
        .await;

    drop(new_device);
    flow.restarted_cli_receives(&new_device_path, &new_mailbox)
        .await;
}

/// The contact card that `pigeon-cli receive` writes once its inbox is ready;
/// the file is read again until it decodes, because it appears while it is
/// written.
async fn card_written(path: &Path) -> ContactCard {
    let deadline = SystemClock.now() + CLI_WAIT;
    loop {
        if let Ok(bytes) = std::fs::read(path)
            && let Ok(card) = ContactCard::decode(&bytes)
        {
            return card;
        }
        assert!(
            SystemClock.now() < deadline,
            "the restarted device wrote no card"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
