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
//! the set of E and not the set of E's contacts. A grant itself is sealed by a
//! device that holds its own records, and a newly linked device keeps none yet
//! (the first send of a linked device is a later card), so the gate is the
//! observable point here; the seal that follows it is not.
//!
//! The same linked device is the second recipient of a send to the account's
//! card, which shows what a send does when no card node takes the ticket of one
//! device of the account (ADR 0021 section 2.7).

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
        self.profile
            .seal_for_device(
                &self.handle,
                directory,
                &to.account_id,
                to.device,
                text,
                &network(),
                SizeClass::MailboxPut,
                Arc::new(SystemClock),
            )
            .await
            .unwrap()
    }

    /// Reads `blob` through the profile inbox; it must be a message, its sender
    /// confirmed or not.
    async fn read(&self, blob: &[u8]) {
        let outcome = self
            .profile
            .inbox(Arc::new(SystemClock))
            .open_or_link(&self.handle, blob)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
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
/// receipt must count `expected_correspondents` of them. Returns the mailbox of
/// `existing`, where the reply waits.
async fn provision_and_reply(
    existing: &Party,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    address: &str,
    expected_correspondents: usize,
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
            vec![own_grant],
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
    let mailbox = provision_and_reply(
        existing,
        &mut linking,
        &drafter,
        address,
        expected_correspondents,
    )
    .await;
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

    // Both write to E first, so both are contacts of E; E accepts only C.
    for sender in [&friend, &stranger] {
        let first = sender
            .seal_text(&mut directory, &existing, b"a request")
            .await;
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
            &mut directory,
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
    // anything is sealed, and the correspondent passes it.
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
    let admitted = linked
        .seal_grant_only_for_device(
            &handle,
            &mut directory,
            &friend.account_id,
            friend.device,
            &network(),
            SizeClass::MailboxPut,
            Arc::new(SystemClock),
        )
        .await;
    assert!(
        !matches!(admitted, Err(SdkError::GrantNotSent(_))),
        "the gate let the correspondent of the existing device through"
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

/// A newly linked device keeps no records of its own yet (its first send is a
/// later card), so a send from it fails closed: for every device of the
/// recipient a typed failure that a later send may retry, and nothing reaches
/// a node that would spend a prekey or a ticket or write a blob.
#[tokio::test(flavor = "multi_thread")]
async fn a_linked_device_without_its_own_records_sends_nothing_and_spends_no_prekey_or_ticket() {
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
            b"from a device with no records",
        )
        .await
        .unwrap();
    // The same device accepts the friend: the grant-only message is sealed by
    // the same path and fails closed the same way.
    let accepted = sending
        .accept(&mut outbox, &card, &network())
        .await
        .unwrap();

    for report in [&sent, &accepted] {
        assert_eq!(
            report.devices(),
            &[(
                friend.device,
                Delivery::Failed(SdkError::OwnRecordsNotPublished)
            )]
        );
        assert!(!report.delivered_to_all());
    }
    let costly: Vec<_> = recording
        .events()
        .into_iter()
        .filter(|event| ["fetch_bundle", "send_intro", "put"].contains(&event.what))
        .collect();
    assert_eq!(costly, [], "no bundle fetch, no ticket, no Put");
}
