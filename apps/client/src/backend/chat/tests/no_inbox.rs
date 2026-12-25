// SPDX-License-Identifier: AGPL-3.0-only
//! An accept and a message sent again of an account whose inbox did not open, through the port and
//! the served commands, on a real account handle over the in-memory network of the account library:
//! both say why it did not open, and neither calls the library.

use std::cell::RefCell;
use std::rc::Rc;

use pigeon_sdk::Handle;
use pigeon_sdk::test_support::OwnDeviceScene;
use tokio::sync::mpsc;
use tokio::task::{LocalSet, spawn_local};

use super::library;
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::calls::roles_of;
use crate::backend::chat::open::begin;
use crate::backend::chat::reopen::{Place, press};
use crate::backend::chat::session::{ChatSession, Shared, SharedState};
use crate::backend::chat::thread::{Served, serve_one, shut_down};
use crate::backend::chat::{QuitOnDrop, SdkChatBackend};
use crate::backend::connector::public_network;
use crate::backend::sdk_first_run::Joined;
use crate::port::chat::{
    AcceptFault, MessageText, RequestKey, RequestsPort, SendFault, StartFault, TalkPort,
};
use crate::port::doubles::chat::key;
use crate::port::pasted_seed::PastedCopy;

/// The node of the account. The in-memory network proves the id it names. It is not in the form of
/// a saved node (`dns4`, not `dns`), so an open asks no real node whether it answers.
const NODE: &str =
    "/dns4/localhost/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// Every fault of an open, with what a send and an accept say after it.
const ROWS: [(StartFault, SendFault, AcceptFault); 7] = [
    (
        StartFault::Unreachable,
        SendFault::Unreachable,
        AcceptFault::Unreachable,
    ),
    (
        StartFault::Refused,
        SendFault::Refused,
        AcceptFault::Refused,
    ),
    (
        StartFault::RegistrationClosed,
        SendFault::Refused,
        AcceptFault::Refused,
    ),
    (
        StartFault::DeviceRemoved,
        SendFault::DeviceRemoved,
        AcceptFault::DeviceRemoved,
    ),
    (
        StartFault::Unclassified,
        SendFault::Unclassified,
        AcceptFault::Unclassified,
    ),
    (StartFault::Closed, SendFault::Closed, AcceptFault::Closed),
    (StartFault::NotOpen, SendFault::Closed, AcceptFault::Closed),
];

/// The port over a runtime of this thread, and the state of that runtime.
struct Rig {
    port: SdkChatBackend,
    shared: SharedState,
}

impl Rig {
    /// Holds `handle`, on `node`: the account 1 is a contact, the account 2 has
    /// a message request.
    fn holding(handle: &Handle, node: Option<&str>) -> Self {
        let (events, events_in) = mpsc::unbounded_channel();
        let shared = Shared::new(events, library());
        let mut session = ChatSession::new(handle.clone(), node.map(str::to_owned), own(9));
        session.accounts.hold(key(1), account(1));
        session.requests.insert(key(2), account(2));
        shared.borrow_mut().session = Some(session);
        let (commands, mut queue) = mpsc::unbounded_channel();
        let served = Rc::clone(&shared);
        spawn_local(async move {
            while let Some(command) = queue.recv().await {
                if serve_one(&served, command).await == Served::Quit {
                    break;
                }
            }
        });
        let port = SdkChatBackend {
            commands: commands.clone(),
            events: Rc::new(RefCell::new(events_in)),
            quit: QuitOnDrop(commands),
            thread: Joined(None),
            pasted_copy: PastedCopy::Left,
        };
        Self { port, shared }
    }

    /// What a send to the contact and an accept of the request say.
    async fn say(&self) -> (Option<SendFault>, Option<AcceptFault>) {
        let sent = self
            .port
            .send_again(key(1), MessageText::new("hi".to_owned()));
        let accepted = self.port.accept_request(RequestKey {
            account: key(2),
            first_seen_ms: 0,
        });
        (sent.await.err(), accepted.await.err())
    }

    /// A start of the person that ends in `fault`.
    async fn start_that_ends_in(&self, handle: &Handle, fault: StartFault) {
        let start = std::future::ready(Err::<(), _>(fault));
        let answer = press(&self.shared, handle, place(), |_| {}, start).await;
        assert_eq!(answer, Err(fault));
    }
}

fn place() -> Place {
    Place {
        network: public_network().expect("the public network id is valid"),
        roles: roles_of(NODE).expect("one node gives roles"),
        node: NODE.to_owned(),
    }
}

/// Runs `test` on two handles, one open and one closed. A call of the library
/// answers "closed" on the second and never on the first, so what is said the
/// same on both was said without one.
fn on_both(test: &impl AsyncFn(&Handle, bool)) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    for closed in [false, true] {
        let folder = tempfile::tempdir().expect("a folder for the profile");
        let scene = OwnDeviceScene::create(folder.path());
        LocalSet::new().block_on(&runtime, async {
            let handle = scene.open().await.expect("the handle opens");
            test(&handle, closed).await;
            handle.close().await.expect("the handle closes");
        });
    }
}

/// Closes `handle` when `closed`.
async fn close_when(handle: &Handle, closed: bool) {
    if closed {
        handle.close().await.expect("the handle closes");
    }
}

#[test]
fn with_no_inbox_an_accept_and_a_send_say_why_it_did_not_open_and_call_no_library() {
    on_both(&async |handle, closed| {
        close_when(handle, closed).await;
        for (fault, sent, accepted) in ROWS {
            let rig = Rig::holding(handle, Some(NODE));
            rig.start_that_ends_in(handle, fault).await;
            let said = rig.say().await;
            assert_eq!(said, (Some(sent), Some(accepted)), "{fault:?} {closed}");
            // The tries by themselves end with their task.
            for task in std::mem::take(&mut rig.shared.borrow_mut().tasks) {
                task.abort();
            }
        }
    });
}

#[test]
fn while_the_account_is_still_being_opened_the_node_did_not_answer_yet() {
    on_both(&async |handle, closed| {
        close_when(handle, closed).await;
        let rig = Rig::holding(handle, Some(NODE));
        let away = (Some(SendFault::Unreachable), Some(AcceptFault::Unreachable));
        assert_eq!(rig.say().await, away, "{closed}");
        // A press after a refusal: what the refusal was is over.
        rig.start_that_ends_in(handle, StartFault::Refused).await;
        let (shared, account) = (Rc::clone(&rig.shared), handle.clone());
        let pressed = spawn_local(async move {
            let start = std::future::pending::<Result<(), StartFault>>();
            press(&shared, &account, place(), |_| {}, start).await
        });
        tokio::task::yield_now().await;
        assert_eq!(rig.say().await, away, "{closed}");
        pressed.abort();
    });
}

#[test]
fn the_account_of_a_removed_device_says_so_for_both() {
    on_both(&async |handle, closed| {
        close_when(handle, closed).await;
        let said = Rig::holding(handle, None).say().await;
        let removed = (
            Some(SendFault::DeviceRemoved),
            Some(AcceptFault::DeviceRemoved),
        );
        assert_eq!(said, removed, "{closed}");
    });
}

#[test]
fn with_an_inbox_both_ask_the_library() {
    // The control of the tests above: a call of the library shows.
    on_both(&async |handle, closed| {
        let rig = Rig::holding(handle, Some(NODE));
        begin(&rig.shared, handle, &place())
            .await
            .expect("the open works");
        close_when(handle, closed).await;
        let (sent, accepted) = rig.say().await;
        assert_eq!(sent == Some(SendFault::Closed), closed, "{sent:?}");
        assert_eq!(
            accepted == Some(AcceptFault::Closed),
            closed,
            "{accepted:?}"
        );
        shut_down(&rig.shared).await;
    });
}
