// SPDX-License-Identifier: AGPL-3.0-only
//! What the real backend implements, and the text of its start errors. Its
//! behaviour on a profile folder is tested from outside the crate, in
//! `tests/sdk_backend.rs`; what an unlock says of the changes of the own
//! devices is tested in `own_changes`.

use std::error::Error;
use std::fmt::{Debug, Display};

use super::{BackendStartError, PROFILE_DATABASE_FILE, SdkFirstRunBackend};
use crate::test_probes::implements;

mod own_changes;

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    assert!(implements!(BackendStartError: Debug));
    assert!(implements!(BackendStartError: Display));
    assert!(implements!(String: Clone));
}

#[test]
fn the_backend_cannot_be_printed_or_copied() {
    // It holds the seed that waits for its check.
    assert!(!implements!(SdkFirstRunBackend: Debug));
    assert!(!implements!(SdkFirstRunBackend: Display));
    assert!(!implements!(SdkFirstRunBackend: Clone));
}

#[test]
fn a_start_error_names_its_step_and_keeps_the_cause_as_its_source() {
    let runtime = BackendStartError::Runtime(std::io::Error::other("cause one"));
    assert_eq!(
        runtime.to_string(),
        "cannot build the runtime of the account worker"
    );
    assert_eq!(
        runtime.source().map(ToString::to_string).as_deref(),
        Some("cause one")
    );
    let thread = BackendStartError::Thread(std::io::Error::other("cause two"));
    assert_eq!(thread.to_string(), "cannot start the account worker thread");
    assert_eq!(
        thread.source().map(ToString::to_string).as_deref(),
        Some("cause two")
    );
}

#[test]
fn the_database_file_has_a_fixed_name() {
    assert_eq!(PROFILE_DATABASE_FILE, "profile.db");
}

#[test]
fn dropping_the_worker_handle_waits_until_the_thread_has_ended() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let ended = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&ended);
    let thread = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        flag.store(true, Ordering::SeqCst);
    });
    drop(super::Joined(Some(thread)));
    assert!(
        ended.load(Ordering::SeqCst),
        "the drop returned before the thread ended"
    );
}

#[test]
fn the_worker_is_joined_after_its_channel_is_closed() {
    // Fields drop in the order they are declared: the two signals first, so no
    // call to a node goes on, then the channel, so the worker loop ends, then the
    // handle, whose drop waits for it. The other order would wait for a node, or
    // forever.
    let text = include_str!("../sdk_first_run.rs");
    let start = text
        .find("pub struct SdkFirstRunBackend {")
        .expect("the struct");
    let body = &text[start..start + text[start..].find("\n}\n").expect("its end")];
    let gone = body
        .find("    gone: Signal,")
        .expect("the signal of the end");
    let checks = body
        .find("    checks: RefCell<Signal>,")
        .expect("the signal of the checks");
    let commands = body
        .find("    commands: Sender<Command>,")
        .expect("the channel");
    let worker = body.find("    worker: Joined,").expect("the joined worker");
    assert!(gone < commands && checks < commands, "{body}");
    assert!(commands < worker, "{body}");
    assert!(!text.contains("impl Drop for SdkFirstRunBackend"));
}
