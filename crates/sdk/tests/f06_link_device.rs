// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F06 (docs/flows.yaml, card PS-698): link a second device to an account
//! by QR code with confirmation of the account number, on the public network,
//! with two real devices and real nodes (spec section 7.2; ADR 0025 sections
//! 2.8.3 to 2.8.5).
//!
//! The devices, the linking, the profiles, the messages and the nodes are the
//! product's own code, with the shortcut that the last paragraph lists:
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
//! provisioning, the reply, `DeviceList` v2, the bundle, and then the messages
//! between the contact and the account, **all through the product's
//! `Messenger`** (the sequence of SL-HOLD-PS502-r2 D1, steps 2 and 4 on the new
//! device): the contact's first message reaches both devices through their
//! intro queues (no grant exists, and the first message carries none that the
//! receiver may store); the new device accepts the contact, a correspondent the
//! provisioning carried, and its grant reaches the contact; the contact's second
//! message goes by `Put` to the new device, which granted its mailbox, and by
//! the intro queue to the existing device; the new device stores the grant the
//! second message carries and answers by `Put` into the mailbox the contact
//! granted. The new device sends with the records it kept at its activation
//! (spec section 3.8.10). The route of each message is asserted. Then the new
//! device restarts: the test drops every handle and runs the real
//! `pigeon-cli receive` as a separate process that opens the profile with the
//! password alone (criterion 3).
//!
//! No write key is handed from one device to another and no message is composed
//! from `pigeon-core` primitives: the grants travel inside the messages.
//!
//! The one shortcut of this test, until a later card gives the product the path
//! (it fakes no crypto):
//!
//! - (a) the account's records are copied from one node to the others, where
//!   the nodes will replicate them (PS-032).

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
    time::Duration,
};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    identity_records::device_list::{DeviceStatus, VerifiedDeviceList},
    mailbox_registration::MailboxRegistration,
    write_grant::WriteGrant,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::{
    clock::{Clock as _, SystemClock},
    monotonic::ManualMonotonicClock,
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    ContactCard, DeviceAccount, InboxOutcome, Libp2pConnector, LinkingCode, MailboxVault as _,
    Messenger, NodeRoles, Profile, PublishRequest, Receiver,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, LinkingState, NewDeviceLinking, NodeAddresses,
        OwnDevice, ReplyEvent, ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    linking_code::CheckCode,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, IntroNode, OwnMailboxNode},
};
use pigeon_store::own_mailboxes::OwnMailbox;
use support::displayed_seed::confirm_new_identity;
use support::node_process::NodeProcess;

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
const EXISTING_PASSWORD: &str = "f06 existing device password";
const NEW_DEVICE_PASSWORD: &str = "f06 new device password";
const CONTACT_PASSWORD: &str = "f06 contact password";
/// One-time prekeys each device publishes: a first message takes one.
const PREKEYS: usize = 3;
/// What the contact writes to the account, first through the intro queues and
/// then by `Put` where a grant is held, and what the existing device answers.
const TO_ACCOUNT: &[u8] = b"F06 first message, contact to the account";
const TO_ACCOUNT_AGAIN: &[u8] = b"F06 second message, contact to the account";
const TO_CONTACT: &[u8] = b"F06 answer, existing device to contact";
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
/// account it keeps, as the handle the SDK takes.
struct Device {
    profile: Profile,
    handle: DeviceAccount,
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
        let account_id = handle.account_id().unwrap();
        Self {
            profile,
            handle,
            account_id,
            seed_text: seed_text.to_owned(),
        }
    }
}

/// The first device of a new account, created and published the way F01 does
/// (a seed shown and confirmed, a profile, the records, the bundle and the
/// one-time prekeys), then closed and opened again with the password alone.
async fn first_device(path: &Path, password: &str, node_address: &str) -> Device {
    let (confirmed, seed_text) = confirm_new_identity();
    let seed_text = seed_text.canonical;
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
            "step 3 is not the step-2 check code of the temporary id"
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
            .of_contact(&OwnAccount::of_profile(&self.contact.profile))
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
        assert_eq!(
            usize::try_from(published.one_time_prekeys_stored).unwrap(),
            PREKEYS
        );
        path
    }

    /// Step 6, the messages between the contact and the account, all through
    /// the product's `Messenger` (no key is handed over, no message is composed
    /// from core primitives): the sequence of SL-HOLD-PS502-r2 D1, with the new
    /// device as the account's sender.
    ///
    /// 1. the contact sends to the account's card: no grant exists, so both
    ///    devices of the account get the first message through their intro
    ///    queues, and the new device reads it, verifies the sender's records,
    ///    stores the sender as a contact and keeps the grant the message
    ///    carries, after one fetch of the sender's list (PS-1307);
    /// 2. the new device accepts the contact (a correspondent the provisioning
    ///    carried): a grant-only message of its mailbox goes by `Put` into the
    ///    mailbox the contact granted, and the contact stores the grant;
    /// 3. the contact sends again, to the card of the new device: the new
    ///    device, which granted its mailbox, is written to by `Put`, the existing
    ///    device, which granted nothing, by its intro queue; the new device
    ///    stores the grant the message carries;
    /// 4. the new device answers by `Put` into the mailbox the contact granted
    ///    with its second message, and the contact reads it there.
    #[expect(
        clippy::cognitive_complexity,
        reason = "one scripted scenario of four numbered steps, each a call and its assertions (32/25 at the PS-1378 adoption)"
    )]
    async fn messages_through_the_product(&self, new_device: &Device) {
        let (contact, existing) = (&self.contact, &self.existing);
        let clock = || Arc::new(SystemClock);
        // The contact's mailbox is at its own node, and it holds its bundle at
        // the first node: the card names the mailbox node first.
        let contact_roles = NodeRoles::choose(&[
            self.node(CONTACT_NODE).to_owned(),
            self.node(NEW_DEVICE_NODE).to_owned(),
        ])
        .unwrap();
        let existing_roles = NodeRoles::choose(&[
            self.node(EXISTING_DEVICE_NODE).to_owned(),
            self.node(NEW_DEVICE_NODE).to_owned(),
        ])
        .unwrap();
        let new_roles = NodeRoles::choose(&[self.node(NEW_DEVICE_NODE).to_owned()]).unwrap();
        let contact_messenger = Messenger::new(Libp2pConnector, &contact.profile, clock()).unwrap();
        let existing_messenger =
            Messenger::new(Libp2pConnector, &existing.profile, clock()).unwrap();
        let new_messenger = Messenger::new(Libp2pConnector, &new_device.profile, clock()).unwrap();
        let mut contact_inbox = contact_messenger
            .publish_inbox(&network(), &contact_roles)
            .await
            .unwrap();
        let mut existing_inbox = existing_messenger
            .publish_inbox(&network(), &existing_roles)
            .await
            .unwrap();
        let mut new_inbox = new_messenger
            .publish_inbox(&network(), &new_roles)
            .await
            .unwrap();
        let contact_card = contact_messenger
            .contact_card(&contact_roles)
            .await
            .unwrap();
        let account_card = existing_messenger
            .contact_card(&existing_roles)
            .await
            .unwrap();
        assert_eq!(account_card.account_bytes(), existing.account_id.as_bytes());
        // The new device registered its mailbox at its own node, which is not the
        // first node of the account's card above: a card of one node, the new
        // device's, is where a `Put` for it goes.
        let new_card = new_messenger.contact_card(&new_roles).await.unwrap();
        assert_eq!(new_card.account_bytes(), existing.account_id.as_bytes());

        // 1. The first message, by the intro queue, to both devices.
        let carried = grant_count(new_device);
        let first = contact_messenger
            .send(&mut contact_inbox, &account_card, &network(), TO_ACCOUNT)
            .await
            .unwrap();
        assert_eq!(
            first.devices(),
            &[(id(1), Delivery::Intro), (id(2), Delivery::Intro)],
            "no grant exists yet: both devices get the first message through their intro queues"
        );
        assert_eq!(text_of(&mut new_inbox).await, TO_ACCOUNT);
        assert!(
            new_device
                .profile
                .contact(&contact.account_id)
                .unwrap()
                .is_some(),
            "the sender is stored as a contact of the new device"
        );
        assert_eq!(text_of(&mut existing_inbox).await, TO_ACCOUNT);
        // On a 0x01 record: kept after one fetch of the contact's list (PS-1307).
        assert_eq!(
            grant_count(new_device),
            carried + 1,
            "the first grant is kept"
        );

        // 2. The new device accepts the contact: the grant goes to it.
        let accepted = new_messenger
            .accept(&mut new_inbox, &contact_card, &network())
            .await
            .unwrap();
        assert_eq!(
            accepted.devices(),
            &[(id(1), Delivery::Put)],
            "the device holds the grant the contact's first message carried, so it writes by Put"
        );
        control_of(&mut contact_inbox).await;
        assert_eq!(contact.profile.received_grants().unwrap().len(), 1);

        // 3. The second message: `Put` where a grant is held, the intro queue
        // elsewhere.
        let second = contact_messenger
            .send(&mut contact_inbox, &new_card, &network(), TO_ACCOUNT_AGAIN)
            .await
            .unwrap();
        assert_eq!(
            second.devices(),
            &[(id(1), Delivery::Intro), (id(2), Delivery::Put)],
            "the device that granted its mailbox is written to by Put, the other by its intro queue"
        );
        assert_eq!(text_of(&mut new_inbox).await, TO_ACCOUNT_AGAIN);
        assert_eq!(text_of(&mut existing_inbox).await, TO_ACCOUNT_AGAIN);
        // The grant of the second message replaces the first: one per sender and network.
        assert_eq!(
            grant_count(new_device),
            carried + 1,
            "one grant of the contact"
        );

        // 4. The answer, by `Put` into the mailbox the contact granted.
        let answer = new_messenger
            .send(&mut new_inbox, &contact_card, &network(), TO_CONTACT)
            .await
            .unwrap();
        assert_eq!(answer.devices(), &[(id(1), Delivery::Put)]);
        assert_eq!(text_of(&mut contact_inbox).await, TO_CONTACT);
    }

    /// Step 7, the restart: the caller has dropped every handle on the new
    /// device's profile, so the lock on the file is free, and the real
    /// `pigeon-cli receive` runs as a separate process. It is given the
    /// password and nothing else (no seed) and must open the same profile: the
    /// card it writes names the same account and the same mailbox, and a
    /// message of the contact arrives.
    async fn restarted_cli_receives(self, new_device_path: &Path) {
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
        assert_eq!(card.account_bytes(), self.existing.account_id.as_bytes());
        // The contact writes to the restarted device from the card: the account
        // the card claims is proven through the node's directory, and the
        // message reaches the device by `Put`: it granted its mailbox to the
        // contact in step 2, at the node this card names (a `Put` the node
        // refuses would fall back to the intro queue, ADR 0021 section 2.7, and
        // is a defect here, not a route to accept).
        let contact_roles = NodeRoles::choose(&[
            self.node(CONTACT_NODE).to_owned(),
            self.node(NEW_DEVICE_NODE).to_owned(),
        ])
        .unwrap();
        let profile = &self.contact.profile;
        let messenger = Messenger::new(Libp2pConnector, profile, Arc::new(SystemClock)).unwrap();
        let mut inbox = messenger
            .publish_inbox(&network(), &contact_roles)
            .await
            .unwrap();
        let report = messenger
            .send(&mut inbox, &card, &network(), AFTER_RESTART)
            .await
            .unwrap();
        assert!(
            report.devices().contains(&(id(2), Delivery::Put)),
            "the restarted device got the message by Put into the mailbox it granted: {:?}",
            report.devices()
        );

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
    flow.messages_through_the_product(&new_device).await;

    drop(new_device);
    flow.restarted_cli_receives(&new_device_path).await;
}

/// How long a device may wait for a message that was already sent.
const MESSAGE_WAIT: Duration = Duration::from_secs(60);

/// The next message `inbox` yields, its sender confirmed or not, skipping
/// control messages.
fn grant_count(device: &Device) -> usize {
    device.profile.received_grants().unwrap().len()
}

async fn text_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) -> Vec<u8> {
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
async fn control_of<N: OwnMailboxNode, I: IntroNode>(inbox: &mut Receiver<'_, N, I>) {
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
