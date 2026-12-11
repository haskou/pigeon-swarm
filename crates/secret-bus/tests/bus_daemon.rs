// SPDX-License-Identifier: AGPL-3.0-only
//! The bus layer against the real test daemons (`dbus-daemon` and
//! `gnome-keyring-daemon`) of the Secret Service stage, `DEV_WASM=1 ./dev just
//! secret-service`: a connection made by `run_on_bus` hands its answer back, a
//! first call that gets an answer that is not the race answer is sent once, and
//! the listener of another uid that the derived image runs is no bus (ADR 0008
//! section 2.7, The bus). Each test is ignored outside that
//! stage, and panics there without the session instead of skipping.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use pigeon_secret_bus::{
    Bus, BusEnvironment, BusError, FirstCall, open_checked_stream, run_on_bus,
};

/// Set by `tools/dev/secret-service/session.sh`; its absence means a run outside the session.
const SESSION_MARKER: &str = "PIGEON_SECRET_SERVICE_SESSION";

/// The listener of another uid in the derived image of the stage.
const FOREIGN_SOCKET_PATH: &str = "/tmp/pigeon-foreign-uid/bus";

/// The sends of this test process, counted by the call seam.
static SENDS: AtomicUsize = AtomicUsize::new(0);
/// The repeats of a first call of this test process, counted by the call seam.
static REPEATS: AtomicUsize = AtomicUsize::new(0);

fn count_a_send(_method: &str) {
    SENDS.fetch_add(1, Ordering::SeqCst);
}

fn count_a_repeat(_method: &str) {
    REPEATS.fetch_add(1, Ordering::SeqCst);
}

/// Panics outside the session of the stage (never a skip).
fn require_the_session() {
    assert!(
        std::env::var_os(SESSION_MARKER).is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
}

#[test]
#[ignore = "needs the test daemons of the Secret Service stage"]
fn an_operation_on_the_session_bus_hands_back_its_answer() {
    require_the_session();
    let checked = open_checked_stream(&BusEnvironment::of_process()).expect("the session bus");

    let answer = run_on_bus(checked, |_bus| async { Ok::<_, BusError>(7_u8) });

    assert_eq!(answer, Ok(7));
}

#[test]
#[ignore = "needs the test daemons of the Secret Service stage"]
fn a_first_call_with_an_answer_that_is_not_the_race_answer_is_sent_once() {
    require_the_session();
    pigeon_secret_bus::call_seam::install_for_a_test(count_a_send, count_a_repeat);
    let searched = HashMap::from([("pigeon-test", "first-call")]);
    let attributes = &searched;
    let search = move |bus: Bus| async move {
        bus.call_first(FirstCall::ServiceSearch(attributes))
            .await
            .map(drop)
    };
    // The first search activates the keyring; an early answer of an activation can
    // still be the race answer, so this one is not counted.
    let warm = open_checked_stream(&BusEnvironment::of_process()).expect("the session bus");
    let _warmed = run_on_bus(warm, search);
    SENDS.store(0, Ordering::SeqCst);
    REPEATS.store(0, Ordering::SeqCst);
    let checked = open_checked_stream(&BusEnvironment::of_process()).expect("the session bus");

    let answer = run_on_bus(checked, search);

    // A running keyring answers the search with two lists, which is no race answer:
    // it is sent once and never repeated.
    assert_eq!(answer, Ok(()));
    assert_eq!(REPEATS.load(Ordering::SeqCst), 0);
    assert_eq!(SENDS.load(Ordering::SeqCst), 1);
}

#[test]
#[ignore = "needs the test daemons of the Secret Service stage"]
fn the_listener_of_another_uid_is_no_bus() {
    require_the_session();
    let environment = BusEnvironment::at(
        Some(format!("unix:path={FOREIGN_SOCKET_PATH}").into()),
        None,
    );

    let opened = open_checked_stream(&environment);

    assert_eq!(opened.err(), Some(BusError::NoBus));
}
