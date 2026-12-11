// SPDX-License-Identifier: AGPL-3.0-only
//! The checked bus through its public surface (ADR 0008 section 2.7, "Bounds"
//! and "The bus"), without a bus daemon: an address that names anything but
//! local unix sockets opens no socket, a missing socket is no bus, the peer
//! check sends no byte, and a peer that never answers the handshake is stopped
//! at the operation deadline before the operation runs. The calls of a real
//! Secret Service are the daemon tests of `pigeon-platform`.

#![cfg(target_os = "linux")]
#![expect(
    clippy::expect_used,
    reason = "the fixture helpers run outside a test function and stop the test on a broken fixture"
)]

use std::ffi::OsString;
use std::io::{ErrorKind, Read};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pigeon_secret_bus::{
    BusEnvironment, BusError, CALL_BOUND, OPERATION_DEADLINE, open_checked_stream, run_on_bus,
};
use tempfile::TempDir;

/// A listener of this user in a temporary directory, which accepts nothing by
/// itself, and the address that names it.
fn a_listener() -> (TempDir, UnixListener, OsString) {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("bus");
    let listener = UnixListener::bind(&path).expect("a listener");
    listener
        .set_nonblocking(true)
        .expect("a nonblocking listener");
    let address = OsString::from(format!("unix:path={}", path.display()));
    (directory, listener, address)
}

fn assert_nothing_connected(listener: &UnixListener) {
    assert_eq!(
        listener.accept().map(|_| ()).map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock),
        "a socket was opened"
    );
}

/// The failure type of a caller, so the test sees which bus error reached it.
#[derive(Debug, PartialEq, Eq)]
struct Failure(BusError);

impl From<BusError> for Failure {
    fn from(error: BusError) -> Self {
        Self(error)
    }
}

#[test]
fn the_bounds_are_the_values_of_the_adr() {
    assert_eq!(CALL_BOUND, Duration::from_secs(2));
    assert_eq!(OPERATION_DEADLINE, Duration::from_secs(10));
}

#[test]
fn an_address_with_any_entry_that_is_not_a_local_socket_opens_no_socket() {
    let (_directory, listener, unix) = a_listener();
    let mut mixed = unix.clone();
    mixed.push(";tcp:host=127.0.0.1,port=9");
    for address in [
        OsString::from("tcp:host=127.0.0.1,port=9"),
        OsString::from("launchd:env=DBUS_LAUNCHD_SESSION_BUS_SOCKET"),
        mixed,
    ] {
        let environment = BusEnvironment::at(Some(address.clone()), None);
        assert_eq!(
            open_checked_stream(&environment).err(),
            Some(BusError::NoBus),
            "{address:?}"
        );
        assert_nothing_connected(&listener);
    }
}

#[test]
fn a_socket_that_does_not_exist_is_no_bus() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let address = OsString::from(format!(
        "unix:path={}",
        directory.path().join("no-bus").display()
    ));
    let environment = BusEnvironment::at(Some(address), None);
    assert_eq!(
        open_checked_stream(&environment).err(),
        Some(BusError::NoBus)
    );
}

#[test]
fn a_peer_of_this_user_is_checked_before_any_byte_is_sent() {
    let (_directory, listener, address) = a_listener();
    let environment = BusEnvironment::at(Some(address), None);

    let stream = open_checked_stream(&environment).expect("a peer of this user is accepted");

    let (mut accepted, _) = listener.accept().expect("the checked connection");
    accepted
        .set_nonblocking(true)
        .expect("a nonblocking connection");
    let mut byte = [0_u8; 1];
    assert_eq!(
        accepted.read(&mut byte).map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock),
        "a byte was sent before the bus was opened"
    );
    drop(stream);
}

#[test]
fn a_peer_that_never_answers_the_handshake_is_stopped_at_the_deadline() {
    let (_directory, _listener, address) = a_listener();
    let environment = BusEnvironment::at(Some(address), None);
    let stream = open_checked_stream(&environment).expect("a peer of this user is accepted");
    let ran = AtomicBool::new(false);

    let started = Instant::now();
    let answer = run_on_bus(stream, |_bus| async {
        ran.store(true, Ordering::SeqCst);
        Ok::<(), Failure>(())
    });
    let elapsed = started.elapsed();

    assert_eq!(answer, Err(Failure(BusError::Stalled)));
    assert!(
        !ran.load(Ordering::SeqCst),
        "the operation ran without a handshake"
    );
    assert!(
        elapsed >= OPERATION_DEADLINE,
        "{elapsed:?}: stopped before the deadline, so the handshake was not what stalled"
    );
    assert!(
        elapsed < OPERATION_DEADLINE + CALL_BOUND,
        "{elapsed:?}: the worker was not stopped and joined at the deadline"
    );
}
