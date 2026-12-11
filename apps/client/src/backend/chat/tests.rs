// SPDX-License-Identifier: AGPL-3.0-only
//! The chat backend with no account handed over: what it answers, and that
//! its drop waits for its thread. Its open on a real node is tested from
//! outside the crate, in `tests/chat_backend.rs`.

use std::fmt::{Debug, Display};

use super::SdkChatBackend;
use crate::port::chat::{ChatBackend, ListFault, StartFault};
use crate::port::doubles::block_on;
use crate::test_probes::implements;

#[test]
fn the_backend_cannot_be_printed_or_copied() {
    assert!(implements!(String: Clone));
    assert!(!implements!(SdkChatBackend: Debug));
    assert!(!implements!(SdkChatBackend: Display));
    assert!(!implements!(SdkChatBackend: Clone));
}

#[test]
fn a_start_with_no_account_handed_over_is_not_open() {
    let (backend, _inbox) = super::start().expect("the runtime starts");
    assert_eq!(block_on(backend.start()), Err(StartFault::NotOpen));
    assert_eq!(
        block_on(backend.contacts(None, 0)),
        Err(ListFault::Unclassified)
    );
    backend.shut_down();
}

#[test]
fn the_events_end_when_the_runtime_has_ended() {
    let (backend, inbox) = super::start().expect("the runtime starts");
    let events = std::rc::Rc::clone(&backend.events);
    backend.shut_down();
    drop(inbox);
    let next = block_on(std::future::poll_fn(move |context| {
        events.borrow_mut().poll_recv(context)
    }));
    assert_eq!(next, None);
}

#[test]
fn the_quit_is_sent_before_the_thread_is_joined() {
    // Fields drop in the order they are declared: the quit first, so the runtime stops, then
    // the handle of the thread, whose drop waits for it. The other order would wait forever,
    // because the first-run worker holds a sender of its own.
    let text = include_str!("../chat.rs");
    let start = text
        .find("pub struct SdkChatBackend {")
        .expect("the struct");
    let body = &text[start..start + text[start..].find("\n}\n").expect("its end")];
    let quit = body.find("    quit: QuitOnDrop,").expect("the quit");
    let thread = body.find("    thread: Joined,").expect("the joined thread");
    assert!(quit < thread, "{body}");
    assert!(!text.contains("impl Drop for SdkChatBackend"));
}
