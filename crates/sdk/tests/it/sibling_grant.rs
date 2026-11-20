// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step against the real `pigeon-node` binary over TCP on the
//! loopback address (spec section 4.5.7, "The account's own remaining devices",
//! row W9 of section 3.2.1; spec section 4.5.5, own-device keep rule). Two
//! devices of one account made the way F06 makes them: the existing device E (a
//! new account published as F01 does) and the linked device N (the invitation,
//! the provisioning through the node's intro queue, the reply, `DeviceList` v2,
//! the activation). E then runs the sibling step with the grant of its mailbox
//! at the next registration version; N reads its intro queue and keeps it, and
//! the node holds no `Put` in N's mailbox.
//!
//! The linking helpers are the ones of `linked_correspondents.rs`, trimmed to
//! what this test needs (that file keeps them private).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{path::Path, sync::Arc, time::Duration};

use pigeon_crypto::{
    account::AccountId, mailbox_registration::MailboxRegistration, write_grant::WriteGrant,
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles, Profile,
    PublishRequest,
    directory::DirectoryClient,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice,
        ReplyOutcome, StepFour, WaitEnd,
    },
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const NETWORK: &[u8] = b"public";
/// `NETWORK` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test node serves to one connection
/// (the limit is raised for the same reason as in `linked_correspondents.rs`).
const REQUESTS_PER_SECOND: &str = "200";
const PASSWORD: &str = "sibling grant test password";
const NEW_DEVICE_PASSWORD: &str = "sibling grant new device password";
/// The one-time prekeys the linked device publishes: one per first message it
/// is sent in this test.
const NEW_DEVICE_PREKEYS: usize = 3;
/// How long the linked device waits for the blob in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// A node that takes mailboxes and the records of new identities of the network
/// `public`.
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

/// The existing device: a new account created and published at `address` the
/// way F01 does, then reopened with its password alone, with a mailbox in
/// `public`.
struct Existing {
    profile: Profile,
    handle: DeviceAccount,
    account_id: AccountId,
    _directory: tempfile::TempDir,
}

impl Existing {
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
                &pigeon_platform::clock::SystemClock,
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
        profile.create(&network(), &SystemClock).unwrap();
        Self {
            profile,
            handle,
            account_id,
            _directory: directory,
        }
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

/// Every blob in the mailbox at `address`, oldest first.
async fn blobs_of(address: &str, mailbox: &OwnMailbox) -> Vec<Vec<u8>> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap()
}

/// The linking up to the reply (E1 to E9, then the new device's reply); returns
/// the mailbox of `existing`, where the reply waits.
async fn provision_and_reply(
    existing: &Existing,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    address: &str,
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
    existing_linking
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
    assert_eq!(
        linking.poll().await,
        Ok(pigeon_sdk::linking::Watch::Accepted)
    );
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
async fn list_the_new_device(existing: &Existing, mailbox: &OwnMailbox, address: &str) {
    let replies = blobs_of(address, mailbox).await;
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
    let mut directory =
        DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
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
/// does with one node for everything, publishes its bundle and one-time
/// prekeys there, and returns the path of the profile the activation wrote.
async fn link_new_device(existing: &Existing, address: &str, folder: &Path) -> std::path::PathBuf {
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
    let mailbox = provision_and_reply(existing, &mut linking, &drafter, address).await;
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

/// Spec section 4.5.7 (Q13) and section 4.5.5: after a rotation the owner
/// device leaves the new grant in the intro queue of its sibling, never in the
/// sibling's mailbox, and the sibling reads it and keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotating_device_hands_its_new_grant_to_a_linked_sibling_through_the_intro_queue() {
    let (_node, address) = node();
    let existing = Existing::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&existing, &address, folder.path()).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    // N opens its inbox: its mailbox in `public` is registered at the node.
    let sibling = Messenger::new(Libp2pConnector, &linked, Arc::new(SystemClock)).unwrap();
    let mut sibling_inbox = sibling.publish_inbox(&network(), &roles).await.unwrap();
    let sibling_mailbox = linked.load(&network()).unwrap().expect("a mailbox");

    // E rotated: its mailbox is at the next registration version.
    let mailbox = existing
        .profile
        .load(&network())
        .unwrap()
        .expect("a mailbox");
    let next_version = mailbox.registration_version() + 1;
    let grant = WriteGrant::new(
        network(),
        mailbox.mailbox_id(),
        mailbox.write_key(),
        next_version,
    );
    let report = existing
        .profile
        .send_sibling_grants(
            &existing.handle,
            &Libp2pConnector,
            &[address.as_str()],
            &grant,
            Arc::new(SystemClock),
        )
        .await
        .unwrap();

    assert_eq!((report.sent(), report.pending()), (1, 0), "one sibling");
    assert!(
        blobs_of(&address, &sibling_mailbox).await.is_empty(),
        "the node holds no Put in the mailbox of the sibling"
    );
    let outcome = sibling_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the sibling reads a control message from its intro queue"
    );
    let held = linked.received_grants().unwrap();
    assert_eq!(held.len(), 1, "the sibling keeps one grant");
    assert_eq!(held[0].network_id(), &network());
    let kept = held[0].received_grant().expect("a received grant");
    assert_eq!(*kept.mailbox_id(), mailbox.mailbox_id());
    assert_eq!(kept.registration_version(), next_version);
}
