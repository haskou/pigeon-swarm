// SPDX-License-Identifier: AGPL-3.0-only
//! What the four reads of the profile (the contacts, the chats, the message requests and the page
//! of a chat) say when no account is open. A real account handle over the in-memory network of the
//! account library answers them, so an account that is open is told apart from one that is not.

use std::future::ready;
use std::pin::pin;

use pigeon_sdk::test_support::OwnDeviceScene;
use tokio::sync::mpsc;
use tokio::task::LocalSet;

use super::{NODE, library};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::session::{ChatSession, Shared, SharedState};
use crate::backend::chat::{chats, list, requests, talk};
use crate::port::chat::{ContactsPort, HistoryFault, ListFault, RequestsPort, TalkPort};
use crate::port::doubles::block_on;
use crate::port::doubles::chat::key;

/// The fault of each of the four reads, or `None` for one that worked.
type Said = (
    Option<ListFault>,
    Option<ListFault>,
    Option<ListFault>,
    Option<HistoryFault>,
);

/// Each of the four reads finds no open account.
const CLOSED: Said = (
    Some(ListFault::Closed),
    Some(ListFault::Closed),
    Some(ListFault::Closed),
    Some(HistoryFault::Closed),
);

/// Runs `test` on a runtime that holds a real account, on `node`. The account 1
/// is a contact of the session.
fn holding(node: Option<&str>, test: impl AsyncFnOnce(&SharedState)) {
    let folder = tempfile::tempdir().expect("a folder for the profile");
    let scene = OwnDeviceScene::create(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the test runtime starts");
    LocalSet::new().block_on(&runtime, async {
        let handle = scene.open().await.expect("the handle opens");
        let (events, _events_in) = mpsc::unbounded_channel();
        let shared = Shared::new(events, library());
        let mut session = ChatSession::new(handle.clone(), node.map(str::to_owned), own(9));
        session.accounts.hold(key(1), account(1));
        shared.borrow_mut().session = Some(session);
        test(&shared).await;
        handle.close().await.expect("the handle closes");
    });
}

/// What `read` says when the account goes while it waits for the library. A read
/// that ends before it waited is tried again: the account was there all the time.
async fn gone_during<T, F>(
    shared: &SharedState,
    read: impl AsyncFn() -> Result<T, F>,
) -> Option<F> {
    loop {
        let mut reading = pin!(read());
        tokio::select! {
            biased;
            _ = &mut reading => {}
            () = ready(()) => {
                let held = shared.borrow_mut().session.take();
                let said = reading.await;
                shared.borrow_mut().session = held;
                return said.err();
            }
        }
    }
}

#[test]
fn with_no_account_handed_over_each_read_of_the_profile_says_closed() {
    let (backend, _inbox) =
        crate::backend::chat::start(library(), None).expect("the runtime starts");
    let said = (
        block_on(backend.contacts(None, 0)).err(),
        block_on(backend.chats(None, 0)).err(),
        block_on(backend.requests()).err(),
        block_on(backend.page(key(1), None)).err(),
    );
    assert_eq!(said, CLOSED);
    backend.shut_down();
}

#[test]
fn an_account_that_goes_during_a_read_of_the_profile_is_said_to_be_closed() {
    holding(Some(NODE), async |shared| {
        let said = (
            gone_during(shared, async || list::contacts(shared, None, 0).await).await,
            gone_during(shared, async || chats::chats(shared, None, 0).await).await,
            gone_during(shared, async || requests::requests(shared).await).await,
            gone_during(shared, async || talk::page(shared, key(1), None).await).await,
        );
        assert_eq!(said, CLOSED);
    });
}

#[test]
fn an_account_that_is_read_only_is_open_and_a_contact_it_does_not_hold_closes_nothing() {
    for node in [None, Some(NODE)] {
        holding(node, async |shared| {
            assert_eq!(list::contacts(shared, None, 0).await.err(), None);
            assert_eq!(chats::chats(shared, None, 0).await.err(), None);
            assert_eq!(requests::requests(shared).await.err(), None);
            let of_a_contact = talk::page(shared, key(1), None).await.err();
            assert_ne!(of_a_contact, Some(HistoryFault::Closed), "{node:?}");
            let of_no_contact = talk::page(shared, key(5), None).await.err();
            assert_eq!(of_no_contact, Some(HistoryFault::Unclassified), "{node:?}");
        });
    }
}
