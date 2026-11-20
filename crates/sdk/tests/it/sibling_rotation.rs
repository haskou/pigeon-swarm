// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step inside the run of the rotation, against the real
//! `pigeon-node` binary over TCP on the loopback address (spec section 4.5.7,
//! "The account's own remaining devices", Q13; rows W5 and W9 of section 3.2.1;
//! ADR 0021 section 2.6). Two devices of one account made the way F06 makes
//! them: the rotating device E (a new account published as F01 does, on a wall
//! clock the test moves) and the linked device N. E then sees a list that adds a
//! third device and one that revokes it, which draws the deadline of the
//! rotation; past every deadline, one run of the rotation registers version 2
//! of E's mailbox and leaves the grant of that version in N's intro queue, and
//! N reads it there and keeps it. The node holds no `Put` in N's mailbox.
//!
//! The linking helpers are the ones of `sibling_grant.rs` and
//! `linked_correspondents.rs`, trimmed to what this test needs (those files
//! keep them private).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking and the run futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{path::Path, sync::Arc, time::Duration};

use pigeon_core::account::Account;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::DeviceSet, mailbox_registration::MailboxRegistration,
    registration_id::RegistrationId, write_grant::ReceivedWriteGrant, write_grant::WriteGrant,
};
use pigeon_net::directory::RecordKind;
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
};
use pigeon_sdk::{
    DeviceAccount, InboxOutcome, Libp2pConnector, MailboxVault as _, Messenger, NodeRoles, Profile,
    PublishRequest,
    directory::DirectoryClient,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, CodeOrigin, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice,
        ReplyOutcome, StepFour, WaitEnd,
    },
    messenger::{MIN_RECEIVE_POLL_INTERVAL, RotationGrantDelivery, RoundOutcome, RoundReport},
    new_device_draft::{DraftEnvironment, MemoryDrafter, publish_new_device_keys},
    port::{DirectoryConnector, OwnMailboxNode as _},
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::grants::network;
use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

/// `public` as the hexadecimal the node's `--served-network` flag takes.
const NETWORK_HEX: &str = "7075626c6963";
/// The requests a second, and the burst, the test node serves to one connection
/// (the limit is raised for the same reason as in `linked_correspondents.rs`).
const REQUESTS_PER_SECOND: &str = "200";
const PASSWORD: &str = "sibling rotation test password";
const NEW_DEVICE_PASSWORD: &str = "sibling rotation new device password";
/// The one-time prekeys the linked device publishes.
const NEW_DEVICE_PREKEYS: usize = 3;
/// How long the linked device waits for the blob in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);
/// Past every deadline the delay setting can draw (spec section 4.5.7: 48 h
/// at most).
const PAST_EVERY_DEADLINE: Duration = Duration::from_hours(49);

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

/// Device E: a new account published at `address` the way F01 does, reopened
/// with its password on a wall clock the test moves, with a mailbox in
/// `public` and its account keys (from the seed it was shown) to sign the own
/// lists of the test.
struct Rotating {
    profile: Profile,
    handle: DeviceAccount,
    account: Account,
    account_id: AccountId,
    clock: ManualClock,
    _directory: tempfile::TempDir,
}

impl Rotating {
    async fn published_at(address: &str) -> Self {
        let (confirmed, texts) = confirm_new_identity();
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
                    networks: vec![network().as_bytes().to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let clock = ManualClock::at_unix_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let environment = support::test_cost_environment().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &environment).unwrap();
        profile.create(&network(), &SystemClock).unwrap();
        let handle = profile.device_account().unwrap();
        let account =
            Account::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let account_id = account.account_id().unwrap();
        Self {
            profile,
            handle,
            account,
            account_id,
            clock,
            _directory: directory,
        }
    }

    /// Publishes the own list at `version` listing `devices` and lets E observe
    /// it as a node serves it.
    async fn publish_and_observe(&self, address: &str, version: u64, devices: &DeviceSet) {
        let sender = support::TestSender::new();
        let mut directory =
            DirectoryClient::new(Libp2pConnector.connect_directory(address).await.unwrap());
        let list = support::signed_device_list(&self.account, version, devices);
        directory
            .publish_record(RecordKind::DeviceList, list, sender.permit())
            .await
            .unwrap();
        directory
            .fetch_device_list(*self.account_id.as_bytes())
            .await
            .unwrap()
            .observe(
                &self.profile,
                &self.account_id,
                self.account.keys().unwrap(),
            )
            .unwrap();
    }

    /// A third device is listed and then revoked, both seen by E: the
    /// observation draws the pending mark of the rotation. N stays active.
    async fn revoke_a_third_device(&self, address: &str) {
        let published = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("published records");
        let version = published.device_list().version();
        let mut devices = published.device_list().devices().clone();
        let third = DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        devices.add(DeviceId::new(3).unwrap(), third).unwrap();
        self.publish_and_observe(address, version + 1, &devices)
            .await;
        devices.revoke(&third).unwrap();
        self.publish_and_observe(address, version + 2, &devices)
            .await;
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
    existing: &Rotating,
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
async fn list_the_new_device(existing: &Rotating, mailbox: &OwnMailbox, address: &str) {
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
async fn link_new_device(existing: &Rotating, address: &str, folder: &Path) -> std::path::PathBuf {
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

/// The versions of the grants of `mailbox` that `profile` keeps.
fn kept_versions(profile: &Profile, mailbox: &OwnMailbox) -> Vec<u64> {
    profile
        .received_grants()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.received_grant())
        .filter(|grant| *grant.mailbox_id() == mailbox.mailbox_id())
        .map(ReceivedWriteGrant::registration_version)
        .collect()
}

/// Spec section 4.5.7 (Q13): once the deadline has passed, one run registers
/// version + 1 and leaves its grant in the intro queue of the remaining
/// sibling, never in the sibling's mailbox; the sibling reads it from there and
/// keeps the grant of the new version, and the round is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_due_rotation_leaves_the_grant_of_the_next_version_in_the_intro_queue_of_a_linked_sibling()
 {
    let (_node, address) = node();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&rotating, &address, folder.path()).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    // N opens its inbox: its mailbox in `public` is registered at the node.
    let sibling = Messenger::new(Libp2pConnector, &linked, Arc::new(SystemClock)).unwrap();
    let mut sibling_inbox = sibling.publish_inbox(&network(), &roles).await.unwrap();
    let sibling_mailbox = linked.load(&network()).unwrap().expect("a mailbox");
    rotating.revoke_a_third_device(&address).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let own = Messenger::new(Libp2pConnector, &rotating.profile, Arc::new(SystemClock)).unwrap();

    let report = own
        .run_due_rotations(
            &network(),
            &roles,
            &RotationGrantDelivery::new(&own, &roles),
        )
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = report.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    let after = rotating.profile.load(&network()).unwrap().unwrap();
    assert_eq!(after.registration_version(), 2, "version 2 registered");
    assert!(
        rotating.profile.due_rotation_rounds().unwrap().is_empty(),
        "the round is gone"
    );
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
    assert_eq!(
        kept_versions(&linked, &after),
        vec![2],
        "the sibling keeps the grant of the new version, and only it"
    );
}
