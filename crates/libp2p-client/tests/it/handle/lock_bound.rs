// SPDX-License-Identifier: AGPL-3.0-only
//! The lock bound (ADR 0028 section 2.9, the limits table, row "Shutdown") with the real connector
//! and the real key derivation. A close while a command waits for a node that took the TCP
//! connection and then says nothing: the dial would end only at a limit of the connector, and the
//! close does not wait for it.

use pigeon_crypto::local_protection::MonotonicClock as _;
use pigeon_platform::monotonic::SuspendCountingClock;
use pigeon_sdk::{
    GatePassword, NewPassword,
    error::{SdkError, TransportError},
    new_device_draft::ProfileEnvironment,
};
use tokio::net::{TcpListener, TcpStream};

use super::*;

/// The longest a close may take, whatever a node does (ADR 0028 section 2.9, "The lock bound").
const LOCK_BOUND: Duration = Duration::from_secs(5);

/// An address whose connections are taken and never answered.
pub(super) struct SilentNode {
    listener: TcpListener,
    address: String,
}

impl SilentNode {
    /// Before the handles of the test, whose connectors take the typed nodes when they start.
    pub(super) async fn listening() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = "12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}");
        support::type_node(&address);
        Self { listener, address }
    }

    /// The card of `account` that names this node alone.
    pub(super) fn card_of(&self, account: &AccountId) -> ContactCard {
        ContactCard::new(account, std::slice::from_ref(&self.address)).unwrap()
    }

    /// Waits until a dial connected, and keeps its connection open.
    pub(super) async fn dialled(&self) -> TcpStream {
        timeout(&TokioTimer, WAIT, self.listener.accept())
            .await
            .expect("the command dials the node")
            .unwrap()
            .0
    }
}

/// Closes `handle` while `command` runs, and says how long it took.
pub(super) async fn closes_in_time(handle: &Handle, command: &str) {
    let clock = SuspendCountingClock::process();
    let asked = clock.now();
    timeout(&TokioTimer, LOCK_BOUND, handle.close())
        .await
        .expect("the close is inside the lock bound")
        .unwrap();
    println!(
        "close during {command}: {:?}",
        clock.now().saturating_sub(asked)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_does_not_wait_for_a_silent_node_that_an_add_dials() {
    let silent = SilentNode::listening().await;
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    let card = silent.card_of(&bob.account.identity);

    let add = alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &card);
    let _open = silent.dialled().await;
    closes_in_time(&alice.handle, "add_contact").await;

    let answer = add.await;
    assert!(
        matches!(
            answer,
            Err(HandleError::Sdk(SdkError::Transport(
                TransportError::Connect(_)
            )))
        ),
        "{:?}",
        answer.err()
    );
    let stored = open(&alice.account.path).unwrap();
    assert!(
        stored.contact(&bob.account.identity).unwrap().is_none(),
        "nothing is stored of an add that did not end"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_does_not_wait_for_a_silent_node_that_a_resend_dials() {
    let silent = SilentNode::listening().await;
    let (node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = two_devices(&address).await;
    alice.send(&bob.card, b"first").await;
    drop(node);
    let kept = alice.send(&bob.card, b"kept while the node is gone").await;
    let id = kept.copies()[0].id;
    let card = silent.card_of(&bob.account.identity);

    let resend =
        alice
            .handle
            .resend_queued(alice.receiver, &bob.account.identity, &card, &network());
    let _open = silent.dialled().await;
    closes_in_time(&alice.handle, "resend_queued").await;

    assert!(resend.await.is_err());
    let again = alice.account.handle().await;
    assert_eq!(
        again.outbox_state(id).await.unwrap(),
        Some(pigeon_sdk::DeliveryState::Pending),
        "the text waits for the next open"
    );
    again.close().await.unwrap();
}

/// A change of the password is not cut: the close waits for its two key derivations, at the cost a
/// new profile gets on this machine. Under nextest the derivation at that cost is refused outside
/// its own test group, so this measurement runs with plain cargo:
///
/// ```text
/// cargo test --locked -p pigeon-libp2p-client --test it -- --ignored --exact handle::lock_bound::a_close_during_a_password_change_is_inside_the_lock_bound
/// ```
#[ignore = "a measurement: cargo test --locked -p pigeon-libp2p-client --test it -- --ignored --exact handle::lock_bound::a_close_during_a_password_change_is_inside_the_lock_bound"]
#[tokio::test(flavor = "multi_thread")]
async fn a_close_during_a_password_change_is_inside_the_lock_bound() {
    const STARTED: Duration = Duration::from_millis(20);
    const NEW: &str = "another password of the handle";
    let (confirmed, _) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    drop(
        confirmed
            .open_profile_in(&path, PASSWORD, &ProfileEnvironment::system())
            .unwrap(),
    );
    let opened = path.clone();
    let handle = Handle::spawn(
        HandleLimits::default(),
        Arc::new(SystemClock),
        crate::support::connector(),
        move || Profile::open_existing_in(&opened, PASSWORD, &ProfileEnvironment::system()),
    )
    .await
    .unwrap();

    let current = GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap();
    let change = handle.change_password(current, NewPassword::new(NEW).unwrap());
    TokioTimer.sleep(STARTED).await;
    closes_in_time(&handle, "change_password").await;

    assert!(change.await.is_ok(), "the change ran to its end");
    drop(Profile::open_existing_in(&path, NEW.as_bytes(), &ProfileEnvironment::system()).unwrap());
}
