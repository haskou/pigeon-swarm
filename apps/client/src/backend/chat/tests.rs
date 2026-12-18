// SPDX-License-Identifier: AGPL-3.0-only
//! The chat backend with no account handed over: what it answers, and that
//! its drop waits for its thread. Its open on a real node is tested from
//! outside the crate, in `tests/chat_backend.rs`.

use std::fmt::{Debug, Display};
use std::time::Duration;

use super::SdkChatBackend;
use crate::backend::settings::LibrarySettings;
use crate::port::chat::{ChatBackend, ListFault, StartFault};
use crate::port::doubles::block_on;
use crate::test_probes::implements;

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
    let (backend, _inbox) = super::start(library()).expect("the runtime starts");
    assert_eq!(block_on(backend.start()), Err(StartFault::NotOpen));
    assert_eq!(
        block_on(backend.contacts(None, 0)),
        Err(ListFault::Unclassified)
    );
    backend.shut_down();
}

#[test]
fn the_events_end_when_the_runtime_has_ended() {
    let (backend, inbox) = super::start(library()).expect("the runtime starts");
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
        let (backend, inbox) = super::start(library()).expect("the runtime starts");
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
