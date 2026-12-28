// SPDX-License-Identifier: AGPL-3.0-only
//! The chat backend with no account handed over: what it answers, and that
//! its drop waits for its thread. Its open on a real node is tested from
//! outside the crate, in `tests/chat_backend.rs`.

use std::fmt::{Debug, Display};
use std::time::Duration;

use super::{SdkChatBackend, drop_queued};
use crate::backend::chat::calls::roles_of;
use crate::backend::chat::reopen::Place;
use crate::backend::connector::public_network;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{ChatEvent, ContactsPort, ListFault, MessageText, SessionPort, StartFault};
use crate::port::doubles::block_on;
use crate::test_probes::implements;

mod closed;
mod kept;
mod no_inbox;
mod removal_while_open;
mod unstored;

/// The node of the account in the tests that open one. The in-memory network of the library proves
/// the id it names. It is not in the form of a saved node (`dns4`, not `dns`), so an open asks no
/// real node whether it answers.
const NODE: &str =
    "/dns4/localhost/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// Where the account opens.
pub(in crate::backend::chat) fn place() -> Place {
    Place {
        network: public_network().expect("the public network id is valid"),
        roles: roles_of(NODE).expect("one node gives roles"),
        node: NODE.to_owned(),
    }
}

/// The values of a profile with no settings file.
fn library() -> LibrarySettings {
    LibrarySettings::defaults().expect("the defaults are taken")
}

#[test]
fn the_backend_cannot_be_printed_or_copied() {
    assert!(implements!(String: Clone));
    assert!(!implements!(SdkChatBackend: Debug));
    assert!(!implements!(SdkChatBackend: Display));
    assert!(!implements!(SdkChatBackend: Clone));
}

#[test]
fn a_start_with_no_account_handed_over_is_not_open() {
    let (backend, _inbox) = super::start(library(), None).expect("the runtime starts");
    assert_eq!(block_on(backend.start()), Err(StartFault::NotOpen));
    assert_eq!(block_on(backend.contacts(None, 0)), Err(ListFault::Closed));
    backend.shut_down();
}

#[test]
fn the_events_end_when_the_runtime_has_ended() {
    let (backend, inbox) = super::start(library(), None).expect("the runtime starts");
    let events = std::rc::Rc::clone(&backend.events);
    backend.shut_down();
    drop(inbox);
    let next = block_on(std::future::poll_fn(move |context| {
        events.borrow_mut().poll_recv(context)
    }));
    assert_eq!(next, None);
}

#[test]
fn dropping_the_backend_returns_while_the_inbox_door_is_still_held() {
    // The first-run worker holds the door to the runtime when the window closes: the quit has
    // to be sent by the drop itself, or the join of the thread waits for ever. The backend is
    // not `Send`, so the thread makes and drops it, and the door outlives the drop.
    let (done, finished) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let (backend, inbox) = super::start(library(), None).expect("the runtime starts");
        drop(backend);
        let _ = done.send(());
        drop(inbox);
    });
    assert!(
        finished.recv_timeout(Duration::from_secs(10)).is_ok(),
        "the drop of the backend did not return"
    );
    worker.join().expect("the worker ends");
}

#[test]
fn a_lock_with_no_account_answers_and_the_runtime_keeps_serving() {
    let (backend, _inbox) = super::start(library(), None).expect("the runtime starts");
    block_on(backend.lock());
    block_on(backend.lock());
    assert_eq!(block_on(backend.start()), Err(StartFault::NotOpen));
    backend.shut_down();
}

#[test]
fn the_events_nobody_read_are_dropped_and_the_next_one_still_arrives() {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let events = std::cell::RefCell::new(receiver);
    let unnamed = |text: &str| ChatEvent::Unnamed {
        text: MessageText::new(text.to_owned()),
    };
    assert!(sender.send(unnamed("written before the lock")).is_ok());
    assert!(sender.send(unnamed("also before the lock")).is_ok());
    drop_queued(&events);
    assert!(events.borrow_mut().try_recv().is_err());
    assert!(sender.send(unnamed("after the unlock")).is_ok());
    assert_eq!(
        events.borrow_mut().try_recv().ok(),
        Some(unnamed("after the unlock"))
    );
}
