// SPDX-License-Identifier: AGPL-3.0-only
//! The owned handle against the real `pigeon-node` binary: two accounts made the way F01 makes them,
//! each one served by a `Handle` through the public `Handle::spawn`, and every result checked
//! against the value the operation must give (the same flows run on `Messenger` and `Receiver` in
//! `send.rs`). The operations that need no node are tested next to the handle, in the crate.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use self::gated::{Gated, Hold};

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_sdk::{
    AccountId, ContactCard, DeviceId, Handle, HandleError, HandleLimits, InboxOutcome, NodeRoles,
    OutgoingText, Profile, PublishRequest, ReceiverId,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL},
};

mod gated;
mod kept_offline;
mod linking;
mod local_reads;
mod lock_bound;
mod owner_stack;
mod silent_node;
mod slow_line;
mod slow_work;
mod strangers;
mod unsent;

use crate::support::username::roles_of;
use crate::support::{
    self, displayed_seed::confirm_new_identity, networks::network, node_process::NodeProcess,
};

const PASSWORD: &[u8] = b"handle it password";
const WAIT: Duration = Duration::from_secs(30);

/// A published account on disk, with no profile open.
struct Account {
    _directory: tempfile::TempDir,
    path: PathBuf,
    identity: AccountId,
    device: DeviceId,
}

impl Account {
    async fn published_at(address: &str) -> Self {
        let (confirmed, _) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(&path, PASSWORD, &support::test_cost_environment())
            .unwrap();
        identity
            .publish(
                &crate::support::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![b"public".to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let profile = open(&path).unwrap();
        let account_id = profile.device_account().unwrap().account_id().unwrap();
        let device = profile.device_id();
        drop(profile);
        Self {
            _directory: directory,
            path,
            identity: account_id,
            device,
        }
    }

    /// A handle that opens this account's profile on its owner thread.
    async fn handle(&self) -> Handle {
        handle_at(self.path.clone()).await
    }
}

/// A handle that opens the profile at `path` on its owner thread.
async fn handle_at(path: PathBuf) -> Handle {
    Handle::spawn(
        HandleLimits::default(),
        Arc::new(SystemClock),
        crate::support::connector(),
        move || open(&path),
    )
    .await
    .unwrap()
}

fn open(path: &std::path::Path) -> Result<Profile, pigeon_sdk::ProfileError> {
    Profile::open_existing_in(path, PASSWORD, &support::test_cost_environment())
}

/// One account served by its handle, with its inbox published at `roles`.
struct Device {
    account: Account,
    handle: Handle,
    receiver: ReceiverId,
    card: ContactCard,
}

impl Drop for Device {
    /// Ends the owner thread before the test returns, and waits until it was joined (`close`
    /// completes only then): a process that exits while the thread still runs, even only its
    /// thread-local destructors, can fault inside the C libraries that finish with it, and the
    /// test would fail with a signal after it passed. The wait runs on a thread of its own, as a
    /// drop may run inside the runtime of the test.
    fn drop(&mut self) {
        let ended = self.handle.close();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(ended)
            });
        });
    }
}

impl Device {
    async fn start(address: &str, roles: &NodeRoles) -> Self {
        let account = Account::published_at(address).await;
        let handle = account.handle().await;
        Self::over(account, handle, roles).await
    }

    /// A device whose own mailbox confirms stop at the returned hold.
    async fn start_gated(address: &str, roles: &NodeRoles) -> (Self, Arc<Hold>) {
        let account = Account::published_at(address).await;
        let hold = Arc::new(Hold::default());
        let path = account.path.clone();
        let handle = Handle::spawn(
            HandleLimits::default(),
            Arc::new(SystemClock),
            Gated {
                hold: Arc::clone(&hold),
                connector: crate::support::connector(),
            },
            move || open(&path),
        )
        .await
        .unwrap();
        (Self::over(account, handle, roles).await, hold)
    }

    async fn over(account: Account, handle: Handle, roles: &NodeRoles) -> Self {
        let receiver = handle.publish_inbox(&network(), roles).await.unwrap();
        let card = handle
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap();
        Self {
            account,
            handle,
            receiver,
            card,
        }
    }

    async fn send(&self, to: &ContactCard, text: &[u8]) -> pigeon_sdk::messenger::SendReport {
        let text = OutgoingText::new(text.to_vec()).unwrap();
        self.handle
            .send(self.receiver, to, &network(), text)
            .await
            .unwrap()
    }

    /// The next outcome that is not a control message.
    async fn next_outcome(&self) -> InboxOutcome {
        loop {
            let outcome = self
                .handle
                .receive(self.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap();
            if !matches!(outcome, InboxOutcome::Control) {
                return outcome;
            }
        }
    }

    async fn next_message(&self) -> Vec<u8> {
        support::message_through(&self.handle, self.next_outcome().await)
            .await
            .to_vec()
    }

    /// Waits until a control message (a grant-only message) was read.
    async fn next_control(&self) {
        while !matches!(
            self.handle
                .receive(self.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL)
                .await
                .unwrap(),
            InboxOutcome::Control
        ) {}
    }
}

async fn two_devices(address: &str) -> (Device, Device) {
    let roles = roles_of(address);
    (
        Device::start(address, &roles).await,
        Device::start(address, &roles).await,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn contact_card_names_the_account_and_the_node_of_the_roles() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let alice = Device::start(&address, &roles_of(&address)).await;

    let expected = ContactCard::new(&alice.account.identity, std::slice::from_ref(&address));

    assert_eq!(alice.card, expected.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn add_contact_gives_both_sides_the_same_safety_number() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;

    let of_bob = alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    let of_alice = bob
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();

    assert_eq!(of_bob.account_id(), bob.account.identity);
    assert_eq!(of_alice.account_id(), alice.account.identity);
    assert_eq!(
        of_bob.safety_number().digits(),
        of_alice.safety_number().digits()
    );
    assert_eq!(of_bob.safety_number().digits().len(), 60);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_send_reaches_the_intro_queue_and_receive_reads_it() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;

    let report = alice.send(&bob.card, b"hello bob").await;

    assert_eq!(report.devices(), &[(bob.account.device, Delivery::Intro)]);
    assert_eq!(bob.next_message().await, b"hello bob");
    assert!(
        bob.handle.poll(bob.receiver).await.unwrap().is_none(),
        "the first poll read it and this poll confirmed it: nothing is left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_gives_the_sender_a_grant_and_its_next_send_is_a_put() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    alice.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");

    let accepted = bob
        .handle
        .accept(bob.receiver, &alice.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    alice.next_control().await;
    let second = alice.send(&bob.card, b"second").await;

    assert!(accepted.taken_for_every_device());
    assert_eq!(second.devices(), &[(bob.account.device, Delivery::Put)]);
    assert_eq!(bob.next_message().await, b"second");
    bob.handle.confirm_delivered(bob.receiver).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn confirm_senders_names_the_account_the_node_proved_and_the_next_read_names_the_sender() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    // Bob added Alice, so her message is one of a contact and no message request.
    bob.handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    alice.send(&bob.card, b"hello bob").await;

    let confirmed = bob
        .handle
        .confirm_senders(&pigeon_sdk::NetworkId::public(), &alice.card)
        .await
        .unwrap();
    let outcome = bob.next_outcome().await;

    assert_eq!(confirmed, alice.account.identity);
    let InboxOutcome::Message(text, sender) = outcome else {
        panic!("the open fetched Alice's list: the message names its sender");
    };
    assert_eq!(text.as_slice(), b"hello bob");
    assert_eq!(sender.account_id(), alice.account.identity);
    assert_eq!(sender.device_id(), alice.account.device);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_card_for_a_node_that_serves_nothing_of_the_account_sends_nothing() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_other_node, other_address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let misleading =
        ContactCard::new(&bob.account.identity, std::slice::from_ref(&other_address)).unwrap();

    let sent = alice
        .handle
        .send(
            alice.receiver,
            &misleading,
            &network(),
            OutgoingText::new(b"never sent".to_vec()).unwrap(),
        )
        .await;

    assert!(
        matches!(sent, Err(HandleError::Sdk(_))),
        "the error of the messenger: {sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_handle_releases_the_profile_for_another_open() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, _bob) = two_devices(&address).await;
    assert!(
        open(&alice.account.path).is_err(),
        "the owner thread holds the file"
    );

    alice.handle.close().await.unwrap();

    assert!(open(&alice.account.path).is_ok());
}

/// Two devices that know each other (Bob accepted Alice), with Bob's own mailbox confirms behind a
/// hold, and the two messages Alice put in his mailbox. Bob took the first and has not confirmed it.
async fn bob_between_two_messages(address: &str) -> (Device, Device, Arc<Hold>) {
    let roles = roles_of(address);
    let alice = Device::start(address, &roles).await;
    let (bob, hold) = Device::start_gated(address, &roles).await;
    alice.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    bob.handle
        .accept(bob.receiver, &alice.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    alice.next_control().await;
    // Alice answered the accept into Bob's intro queue, never by `Put` (ADR 0021 section 2.16):
    // Bob reads that control message first, so only the two messages are left in his mailbox.
    bob.next_control().await;
    alice.send(&bob.card, b"second").await;
    alice.send(&bob.card, b"third").await;
    assert_eq!(bob.next_message().await, b"second");
    (alice, bob, hold)
}

/// Waits until a confirm waits at the hold: the owner opened the third message and parked it.
async fn until_a_confirm_waits(hold: &Hold) {
    timeout(&TokioTimer, WAIT, async {
        while !hold.is_waiting() {
            TokioTimer.sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the owner thread reached the confirm of the last read");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receive_that_the_caller_dropped_unread_loses_no_message() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    alice.send(&bob.card, b"hello bob").await;
    let unread = bob
        .handle
        .receive(bob.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL);
    // The owner reads, opens and answers in milliseconds; nobody takes the answer.
    TokioTimer.sleep(Duration::from_secs(2)).await;

    drop(unread);

    assert_eq!(bob.next_message().await, b"hello bob");
    assert!(
        bob.handle.poll(bob.receiver).await.unwrap().is_none(),
        "the message came back once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_while_a_read_confirms_hands_the_message_it_opened_to_the_waiting_call() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_alice, bob, hold) = bob_between_two_messages(&address).await;
    hold.hold(true);
    let waiting = bob
        .handle
        .receive(bob.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL);
    until_a_confirm_waits(&hold).await;

    bob.handle.close().await.unwrap();

    let outcome = waiting
        .await
        .expect("the call gets the message, not `Closed`");
    let read = support::message_through(&bob.handle, outcome).await;
    assert_eq!(read.to_vec(), b"third");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receive_dropped_while_its_read_confirms_leaves_the_message_for_the_next_read() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (_alice, bob, hold) = bob_between_two_messages(&address).await;
    hold.hold(true);
    let waiting = bob
        .handle
        .receive(bob.receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL);
    until_a_confirm_waits(&hold).await;

    drop(waiting);
    hold.hold(false);

    assert_eq!(bob.next_message().await, b"third");
    assert!(bob.handle.poll(bob.receiver).await.unwrap().is_none());
}

/// `confirm_delivered` is what tells the node that the message the caller read is stored: before it
/// the own mailbox was told nothing of that message, after it exactly the one blob, and a second
/// call has nothing left to confirm. The first message goes by the intro queue, so the second one,
/// which goes by a `Put` into the own mailbox after the accept, is the one that is counted.
#[tokio::test(flavor = "multi_thread")]
async fn confirm_delivered_confirms_the_blob_of_the_message_that_was_read_and_nothing_more() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let alice = Device::start(&address, &roles).await;
    let (bob, hold) = Device::start_gated(&address, &roles).await;
    alice.send(&bob.card, b"first").await;
    assert_eq!(bob.next_message().await, b"first");
    bob.handle
        .accept(bob.receiver, &alice.card, &network())
        .await
        .unwrap()
        .into_reply()
        .unwrap();
    alice.next_control().await;
    alice.send(&bob.card, b"second").await;
    assert_eq!(bob.next_message().await, b"second");
    let before = hold.confirmed();

    bob.handle.confirm_delivered(bob.receiver).await.unwrap();
    let after = hold.confirmed();
    bob.handle.confirm_delivered(bob.receiver).await.unwrap();

    assert_eq!(
        after.len(),
        before.len() + 1,
        "the one blob of the message that was read"
    );
    assert_eq!(
        hold.confirmed(),
        after,
        "a second call has nothing to confirm"
    );
}
