// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of the existing device reach the linked device
//! (ADR 0025 section 2.8.2, "Payload layout"; spec sections 3.8.7 and 3.8.10),
//! against the real `pigeon-node` binary over TCP on the loopback address, with
//! the real linking of F06 (an invitation, the provisioning through the node's
//! intro queue, the reply, `DeviceList` v2, the activation of a real profile
//! with Argon2id at the test cost of ADR 0002 section 2.3, so the module runs
//! outside the `argon2-heavy` group). Three accounts made the way F01 makes
//! them: the existing device E, a correspondent C that E accepted, and D, who
//! wrote to E first but whom E never accepted.
//!
//! The linked device N is the account's second device. Its grant gate (ADR 0021
//! section 2.5) answers for C and refuses D, which shows the set N received is
//! the set of E and not the set of E's contacts; and the grant it seals for C
//! is a blob that C opens and stores, which needs the records N keeps as its own
//! from its activation (spec section 3.8.10: the `IdentityDoc` of the
//! provisioning and the `DeviceList` that listed it).
//!
//! The same linked device is the second recipient of a send to the account's
//! card, which shows what a send does when no card node takes the ticket of one
//! device of the account (ADR 0021 section 2.7), and it sends a first message of
//! its own.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_crypto::{
    account::AccountId, device::DeviceId, mailbox_registration::MailboxRegistration,
    write_grant::WriteGrant,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    ContactCard, DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger,
    NodeRoles, Profile, PublishRequest, SizeClass,
    directory::DirectoryClient,
    error::{GrantRefusal, SdkError},
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice,
        ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    messenger::{Delivery, DeviceUnreachable, MIN_RECEIVE_POLL_INTERVAL},
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::support::{
    self, displayed_seed::confirm_new_identity, message, node_process::NodeProcess,
    recording_connector::Recording,
};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test node serves to one connection.
const REQUESTS_PER_SECOND: &str = "200";
const PASSWORD: &str = "linked correspondents test password";
const NEW_DEVICE_PASSWORD: &str = "linked correspondents new device password";
/// The one-time prekeys the linked device publishes: one per first message it
/// is sent in these tests.
const NEW_DEVICE_PREKEYS: usize = 3;
/// How long a device waits for a message in its mailbox or intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(30);

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes mailboxes and the records of new identities of the network
/// `public`.
///
/// It serves [`REQUESTS_PER_SECOND`] requests a second to one connection, with a
/// burst of as many (`--requests-per-second`, `--request-burst`, spec section
/// 4.5). The node drops, unanswered, every request of a connection over its
/// bucket (default 10 a second, burst 20), and a connection that closes keeps
/// its bucket parked under its source prefix until the bucket is full again, so
/// the next connection of that prefix takes it over as it was spent; every
/// connection of a test comes from the one loopback prefix. At the test cost the
/// linking, the seals and the sends of a test follow one another faster than the
/// default bucket refills (the first test failed with an unanswered request in a
/// full run), so the limit is raised; no test of this module is about the
/// limiter, which has its own tests in `pigeon-node`.
fn node() -> (NodeProcess, String) {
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

async fn directory_of(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap())
}

/// One account's first device: its profile and the handle the SDK takes.
struct Party {
    profile: Profile,
    handle: DeviceAccount,
    account_id: AccountId,
    device: DeviceId,
    _directory: tempfile::TempDir,
}

impl Party {
    /// A new account created and published at `address` the way F01 does, then
    /// reopened with its password alone, with a mailbox in `public`.
    async fn published_at(address: &str) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), support::test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = Profile::open_existing_in(
            &path,
            PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let handle = profile.device_account().unwrap();
        let account_id = handle.account_id().unwrap();
        let device = profile.device_id();
        profile.create(&network(), &SystemClock).unwrap();
        Self {
            profile,
            handle,
            account_id,
            device,
            _directory: directory,
        }
    }

    /// Seals `text` for the device of `to` from what the node serves.
    async fn seal_text(
        &self,
        directory: &mut DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>,
        to: &Self,
        text: &[u8],
    ) -> Vec<u8> {
        self.seal_text_for(directory, (&to.account_id, to.device), text)
            .await
    }

    /// Seals `text` for device `device` of the account `peer`, from what the
    /// node serves.
    async fn seal_text_for(
        &self,
        directory: &mut DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>,
        (peer, device): (&AccountId, DeviceId),
        text: &[u8],
    ) -> Vec<u8> {
        self.profile
            .seal_for_device(
                &self.handle,
                directory,
                peer,
                device,
                text,
                &network(),
                SizeClass::MailboxPut,
                Arc::new(SystemClock),
            )
            .await
            .unwrap()
    }

    /// What this device reads from `blob` through its profile inbox.
    async fn open(&self, blob: &[u8]) -> InboxOutcome {
        self.profile
            .inbox(Arc::new(SystemClock))
            .open_or_link(&self.handle, blob)
            .await
            .unwrap()
    }

    /// Reads `blob` through the profile inbox; it must be a message, its sender
    /// confirmed or not.
    async fn read(&self, blob: &[u8]) {
        assert!(matches!(
            self.open(blob).await,
            InboxOutcome::Message(..) | InboxOutcome::UnconfirmedMessage(_)
        ));
    }
}

/// The mailbox of `profile` in `public`, registered at the node `address` and
/// recorded as registered there.
async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile.load(&network()).unwrap().expect("a mailbox");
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

/// The part of the linking up to the reply, from the invitation to the new
/// device's reply in the mailbox of `existing`: the provisioning carries the
/// own grant of `existing` and whatever correspondents its profile holds; the
/// receipt must count `expected_correspondents` of them. `more_grants` are the
/// grants of correspondents' mailboxes that `existing` holds and carries as
/// well. Returns the mailbox of `existing`, where the reply waits.
async fn provision_and_reply(
    existing: &Party,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    address: &str,
    (expected_correspondents, more_grants): (usize, Vec<CarriedGrant>),
) -> OwnMailbox {
    let code_text = linking.code().unwrap().to_text();
    let mailbox = registered_mailbox(&existing.profile, address).await;
    let existing_key = existing.profile.device().auth_key().public_key().unwrap();
    let own_grant = CarriedGrant::new(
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
        .offer(&Libp2pConnector, &code_text, CodeOrigin::Scanned)
        .await
        .expect("E1 to E7");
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
            existing.profile.authorize(PASSWORD.as_bytes()).unwrap(),
            &existing.profile,
            &OwnDevice {
                account: &existing.handle,
                device_key: existing.profile.device().auth_key(),
                identity_doc,
                device_list,
                verified_device_list: records.device_list(),
            },
            std::iter::once(own_grant).chain(more_grants).collect(),
        )
        .await
        .expect("E9");
    assert_eq!(receipt.correspondents_sent, expected_correspondents);
    assert_eq!(receipt.correspondents_not_carried, 0);

    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    linking.confirm_safety_number().unwrap();
    let nodes = NodeAddresses {
        own_node: address.to_owned(),
        reply_node: address.to_owned(),
        directory_nodes: vec![address.to_owned()],
    };
    assert_eq!(
        linking
            .send_reply(&Libp2pConnector, drafter, &nodes)
            .await
            .unwrap(),
        ReplyOutcome::Sent
    );
    mailbox
}

/// Step four on `existing`: it reads the reply in `mailbox`, confirms the
/// account number and signs and publishes `DeviceList` v2, which lists the new
/// device.
async fn list_the_new_device(existing: &Party, mailbox: &OwnMailbox, address: &str) {
    let replies = Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap();
    let [reply] = replies.as_slice() else {
        panic!("one reply expected, got {}", replies.len());
    };
    existing
        .profile
        .inbox(Arc::new(SystemClock))
        .open_or_link(&existing.handle, reply)
        .await
        .unwrap();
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
    let mut directory = directory_of(address).await;
    existing_linking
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
}

/// Links a new device to `existing` through the node at `address`, the way F06
/// does with one node for everything, publishes its bundle and one-time prekeys
/// there, and returns the path of the profile the activation wrote.
async fn link_new_device(
    existing: &Party,
    address: &str,
    folder: &Path,
    expected_correspondents: usize,
) -> PathBuf {
    link_new_device_carrying(
        existing,
        address,
        folder,
        (expected_correspondents, Vec::new()),
    )
    .await
}

/// [`link_new_device`] with the grants of correspondents' mailboxes that the
/// existing device carries besides its own.
async fn link_new_device_carrying(
    existing: &Party,
    address: &str,
    folder: &Path,
    carried: (usize, Vec<CarriedGrant>),
) -> PathBuf {
    let drafter = MemoryDrafter::new(
        NEW_DEVICE_PASSWORD,
        DraftEnvironment::system().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy()),
    )
    .unwrap();
    let mut linking = NewDeviceLinking::publish(
        Libp2pConnector,
        &[address.to_owned()],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()),
    )
    .await
    .expect("the invitation is published");
    let mailbox = provision_and_reply(existing, &mut linking, &drafter, address, carried).await;
    list_the_new_device(existing, &mailbox, address).await;
    let WaitEnd::Linked(linked) =
        tokio::time::timeout(Duration::from_secs(120), linking.wait(&Libp2pConnector))
            .await
            .expect("the wait ends")
            .unwrap()
    else {
        panic!("the verified listing lists the device");
    };
    let path = folder.join("new-device.db");
    let profile =
        tokio::task::block_in_place(|| drafter.activate(&linked, &path)).expect("activation");
    publish_new_device_keys(
        &linked,
        &profile,
        &Libp2pConnector,
        address,
        NEW_DEVICE_PREKEYS,
        &SystemClock,
    )
    .await
    .expect("the bundle and the one-time prekeys of the new device are published");
    drop(profile);
    path
}

/// C and D both write to E first, so both are contacts of E; E accepts only C.
async fn accept_only(
    existing: &Party,
    (friend, stranger): (&Party, &Party),
    directory: &mut DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node>,
) {
    for sender in [friend, stranger] {
        let first = sender.seal_text(directory, existing, b"a request").await;
        existing.read(&first).await;
        assert!(
            existing
                .profile
                .contact(&sender.account_id)
                .unwrap()
                .is_some()
        );
    }
    existing
        .profile
        .accept_correspondent(
            &existing.handle,
            directory,
            &friend.account_id,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await
        .unwrap();
    assert!(
        !existing
            .profile
            .is_correspondent(&stranger.account_id)
            .unwrap()
    );
}

/// ADR 0021 section 2.5 and ADR 0025 section 2.8.2: the device linked to an
/// account answers the correspondents the existing device accepted, and nobody
/// else. E accepted C and never accepted D, who is a contact of E all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_grants_a_correspondent_the_existing_device_accepted() {
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let stranger = Party::published_at(&address).await;
    let mut directory = directory_of(&address).await;

    accept_only(&existing, (&friend, &stranger), &mut directory).await;

    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 1).await;

    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let handle = linked.device_account().unwrap();
    assert_eq!(linked.device_id(), DeviceId::new(2).unwrap());
    assert!(linked.is_correspondent(&friend.account_id).unwrap());
    assert!(!linked.is_correspondent(&stranger.account_id).unwrap());

    // The grant gate of the linked device: the stranger is refused before
    // anything is sealed.
    let refused = linked
        .seal_grant_only_for_device(
            &handle,
            &mut directory,
            &stranger.account_id,
            stranger.device,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await;
    assert!(matches!(
        refused,
        Err(SdkError::GrantNotSent(GrantRefusal::NotACorrespondent))
    ));

    // The correspondent passes it, and the blob the linked device seals with
    // the records it kept at activation is one that the correspondent opens and
    // stores: C wrote to N first, so N holds C's records and a session with C.
    // C learns of the new device from the records the account serves now (a
    // send through `Messenger` fetches them; this test seals below it).
    let records = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    friend
        .profile
        .accept_contact(&existing.account_id, identity_doc, device_list)
        .unwrap();
    let first = friend
        .seal_text_for(
            &mut directory,
            (&existing.account_id, linked.device_id()),
            b"a first message to the linked device",
        )
        .await;
    let outcome = linked
        .inbox(Arc::new(SystemClock))
        .open_or_link(&handle, &first)
        .await
        .unwrap();
    // No list fetched in this open confirmed C's device yet, so the message
    // may come without a confirmed sender; it opens either way.
    assert!(matches!(
        outcome,
        InboxOutcome::Message(..) | InboxOutcome::UnconfirmedMessage(_)
    ));
    assert!(friend.profile.received_grants().unwrap().is_empty());
    let grant = linked
        .seal_grant_only_for_device(
            &handle,
            &mut directory,
            &friend.account_id,
            friend.device,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await
        .expect("the linked device seals a grant-only message with the records it kept");
    assert!(matches!(friend.open(&grant).await, InboxOutcome::Control));
    let held = friend.profile.received_grants().unwrap();
    assert_eq!(held.len(), 1, "C stored the grant of the linked device");
    assert_eq!(held[0].network_id(), &network());
}

/// Spec section 3.8.10, "Success is activation": the activation keeps the
/// `IdentityDoc` of the provisioning and the `DeviceList` that listed the
/// device, as the existing device signed and published them, so the linked
/// device holds the records of its account the way a first device does and never
/// signs that version again.
#[tokio::test(flavor = "multi_thread")]
async fn the_activated_device_keeps_the_activation_list_as_its_own_records() {
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;

    // A fresh open: the records are in the profile, not in memory.
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();

    let kept = linked
        .published_records(&existing.account_id)
        .unwrap()
        .expect("a linked device keeps its own records");
    let signed_by_existing = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .expect("the existing device kept the records it signed");
    assert_eq!(kept.device_list().version(), 2);
    assert_eq!(
        kept.kept_list().bytes(),
        signed_by_existing.kept_list().bytes(),
        "the list that listed the device, byte for byte"
    );
    assert_eq!(
        kept.identity_doc_bytes(),
        signed_by_existing.identity_doc_bytes()
    );
    assert!(kept.is_settled());
    assert_eq!(
        kept.device_list()
            .active_device(linked.device_id())
            .map(|holder| *holder.key()),
        Some(linked.device().auth_key().public_key().unwrap())
    );
}

/// ADR 0021 section 2.7: a send to an account walks the card nodes for each
/// device of the account. A device that no card node takes the ticket of is
/// reported as unreachable, with no cause, and the other devices are sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_no_card_node_delivers_is_device_unreachable_and_the_others_are_sent() {
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let sender = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let (first, second) = (existing.device, linked.device_id());
    assert_eq!(
        (first, second),
        (DeviceId::new(1).unwrap(), DeviceId::new(2).unwrap())
    );
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let card = ContactCard::new(&existing.account_id, std::slice::from_ref(&address)).unwrap();
    let recording = Recording::new();
    let sending =
        Messenger::new(recording.clone(), &sender.profile, Arc::new(SystemClock)).unwrap();
    let mut outbox = sending.publish_inbox(&network(), &roles).await.unwrap();
    // The node takes no ticket for the first device of the account.
    recording.refuse_intro_for(first);

    let report = sending
        .send(&mut outbox, &card, &network(), b"to both devices")
        .await
        .unwrap();

    assert_eq!(
        report.devices(),
        &[
            (
                first,
                Delivery::Unreachable(DeviceUnreachable { device: first })
            ),
            (second, Delivery::Intro),
        ]
    );
    assert!(!report.delivered_to_all());
    // The other device got the message in its intro queue.
    let receiving = Messenger::new(Libp2pConnector, &linked, Arc::new(SystemClock)).unwrap();
    let mut inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    assert_eq!(
        message(
            inbox
                .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
        )
        .as_slice(),
        b"to both devices"
    );
}

/// A newly linked device sends a first message to a contact of the account, and
/// the contact reads it (spec section 3.8.10: the device keeps its own records
/// from its activation, so its first send needs nothing else): the delivery is
/// the intro queue of the contact's device, one ticket and no `Put`, and the
/// bundle of the contact was fetched for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_with_its_own_records_sends_a_first_message_the_contact_reads() {
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path(), 0).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let card = ContactCard::new(&friend.account_id, std::slice::from_ref(&address)).unwrap();
    let recording = Recording::new();
    let sending = Messenger::new(recording.clone(), &linked, Arc::new(SystemClock)).unwrap();
    let mut outbox = sending.publish_inbox(&network(), &roles).await.unwrap();
    recording.clear();

    let sent = sending
        .send(
            &mut outbox,
            &card,
            &network(),
            b"from a linked device with its own records",
        )
        .await
        .unwrap();

    assert_eq!(sent.devices(), &[(friend.device, Delivery::Intro)]);
    assert!(sent.delivered_to_all());
    let whats: Vec<_> = recording
        .events()
        .into_iter()
        .map(|event| event.what)
        .collect();
    assert_eq!(
        whats.iter().filter(|what| **what == "send_intro").count(),
        1,
        "one ticket, one blob: {whats:?}"
    );
    assert_eq!(
        whats.iter().filter(|what| **what == "fetch_bundle").count(),
        1,
        "the bundle of the contact's device was fetched once: {whats:?}"
    );
    assert!(!whats.contains(&"put"), "no grant is held: {whats:?}");
    let receiving =
        Messenger::new(Libp2pConnector, &friend.profile, Arc::new(SystemClock)).unwrap();
    let mut inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    assert_eq!(
        message(
            inbox
                .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
        )
        .as_slice(),
        b"from a linked device with its own records"
    );
}

/// Spec sections 3.8.10 and 4.5.5, "New device": the linked device sends the
/// one grant-only message to the correspondent whose grant the provisioning
/// carried when it opens its inbox, the correspondent opens it, and a restart of
/// the device with the same profile sends nothing again, to a real node.
///
/// The `Put` is kept back by the recording connector, so the blob the device
/// sent is the one the correspondent opens here through the public reader; what
/// the correspondent's receiver stores of it is the next test's.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_sends_its_grant_to_a_carried_correspondent_once_across_a_restart() {
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let mut directory = directory_of(&address).await;

    // C wrote to E first and E made it a correspondent; E holds the grant of
    // C's mailbox, which the provisioning carries.
    let request = friend
        .seal_text(&mut directory, &existing, b"a request")
        .await;
    existing.read(&request).await;
    existing
        .profile
        .add_correspondent(&friend.account_id)
        .unwrap();
    let friend_mailbox = registered_mailbox(&friend.profile, &address).await;
    let friend_key = friend.profile.device().auth_key().public_key().unwrap();
    let carried = CarriedGrant::new(
        GrantSender::of_device(&friend.account_id, &friend_key),
        WriteGrant::new(
            network(),
            friend_mailbox.mailbox_id(),
            friend_mailbox.write_key(),
            friend_mailbox.registration_version(),
        ),
    );
    let folder = tempfile::tempdir().unwrap();
    let path =
        link_new_device_carrying(&existing, &address, folder.path(), (1, vec![carried])).await;
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();

    // The first open of the linked device: one grant-only message, by `Put`
    // into the mailbox the carried grant names.
    let first_run = Recording::new();
    first_run.hold_puts();
    {
        let linked = Profile::open_existing_in(
            &path,
            NEW_DEVICE_PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let messenger = Messenger::new(first_run.clone(), &linked, Arc::new(SystemClock)).unwrap();
        let _inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
    }
    let held = first_run.held_puts();
    assert_eq!(held.len(), 1, "one grant-only message for the one device");
    assert_eq!(held[0].0, friend_mailbox.mailbox_id());
    assert!(
        !first_run
            .events()
            .iter()
            .any(|event| event.what == "send_intro"),
        "a carried grant that the node accepts needs no intro"
    );
    assert!(matches!(
        friend.open(&held[0].1).await,
        InboxOutcome::Control
    ));

    // The restart: the same profile, a new process's worth of state. Nothing
    // is fetched and nothing is sent for the correspondent again.
    let second_run = Recording::new();
    second_run.hold_puts();
    {
        let linked = Profile::open_existing_in(
            &path,
            NEW_DEVICE_PASSWORD.as_bytes(),
            &support::test_cost_environment(),
        )
        .unwrap();
        let messenger = Messenger::new(second_run.clone(), &linked, Arc::new(SystemClock)).unwrap();
        let _inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
    }
    assert_eq!(second_run.held_puts().len(), 0);
    let whats: Vec<_> = second_run
        .events()
        .into_iter()
        .map(|event| event.what)
        .collect();
    for sent_again in ["put", "send_intro", "fetch_bundle"] {
        assert!(
            !whats.contains(&sent_again),
            "{sent_again} after a restart: {whats:?}"
        );
    }
}

/// Spec section 4.5.5, "New device", and ADR 0021 section 2.5 (card PS-1307),
/// against the real node: C accepted the account of E and N, so when N opens its
/// inbox the `Put` of its one grant-only message reaches C's mailbox; C's
/// receiver opens it on a `0x01` record, fetches the account's `DeviceList` once
/// on the class N connection, and keeps the grant. A send of C to the account
/// then writes to N by `Put` with that grant and spends no ticket on N, and N
/// reads the message.
#[tokio::test(flavor = "multi_thread")]
async fn a_correspondent_keeps_the_grant_of_the_linked_device_and_its_put_reaches_it_with_no_intro()
{
    let (_node, address) = node();
    let existing = Party::published_at(&address).await;
    let friend = Party::published_at(&address).await;
    let mut directory = directory_of(&address).await;

    // C wrote to E first, so C accepted E's account; E made C a correspondent
    // and holds the grant of C's mailbox, which the provisioning carries.
    let request = friend
        .seal_text(&mut directory, &existing, b"a request")
        .await;
    existing.read(&request).await;
    existing
        .profile
        .add_correspondent(&friend.account_id)
        .unwrap();
    friend
        .profile
        .add_correspondent(&existing.account_id)
        .unwrap();
    let friend_mailbox = registered_mailbox(&friend.profile, &address).await;
    let friend_key = friend.profile.device().auth_key().public_key().unwrap();
    let carried = CarriedGrant::new(
        GrantSender::of_device(&friend.account_id, &friend_key),
        WriteGrant::new(
            network(),
            friend_mailbox.mailbox_id(),
            friend_mailbox.write_key(),
            friend_mailbox.registration_version(),
        ),
    );
    let folder = tempfile::tempdir().unwrap();
    let path =
        link_new_device_carrying(&existing, &address, folder.path(), (1, vec![carried])).await;
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();

    // N opens its inbox: its one grant-only message reaches C's mailbox.
    let new_device = Messenger::new(Libp2pConnector, &linked, Arc::new(SystemClock)).unwrap();
    let mut new_device_inbox = new_device.publish_inbox(&network(), &roles).await.unwrap();

    // C's receiver opens it, fetches the list once and keeps the grant.
    let recording = Recording::new();
    let receiving =
        Messenger::new(recording.clone(), &friend.profile, Arc::new(SystemClock)).unwrap();
    let mut friend_inbox = receiving.publish_inbox(&network(), &roles).await.unwrap();
    recording.clear();
    let outcome = friend_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await
        .unwrap();
    assert!(matches!(outcome, InboxOutcome::Control));
    let held = friend.profile.received_grants().unwrap();
    assert_eq!(held.len(), 1, "C kept the grant of the linked device");
    assert_eq!(held[0].network_id(), &network());
    let fetches = recording
        .events()
        .into_iter()
        .filter(|event| event.what == "fetch_record")
        .count();
    assert_eq!(fetches, 1, "one fetch of the account's list");

    // C writes to the account: the linked device by `Put` with the grant it
    // kept, E (which granted C nothing) by its intro queue.
    let card = ContactCard::new(&existing.account_id, std::slice::from_ref(&address)).unwrap();
    recording.clear();
    let sent = receiving
        .send(
            &mut friend_inbox,
            &card,
            &network(),
            b"to the linked device",
        )
        .await
        .unwrap();
    assert_eq!(
        sent.devices(),
        &[
            (existing.device, Delivery::Intro),
            (linked.device_id(), Delivery::Put)
        ]
    );
    let intros = recording
        .events()
        .into_iter()
        .filter(|event| event.what == "send_intro")
        .count();
    assert_eq!(intros, 1, "one ticket, for E only, none for the new device");
    assert_eq!(
        message(
            new_device_inbox
                .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap()
        )
        .as_slice(),
        b"to the linked device"
    );
}
