// SPDX-License-Identifier: AGPL-3.0-only
//! The checked bus through its public surface (ADR 0008 section 2.7, "Bounds"
//! and "The bus"), without a bus daemon: an address that names anything but
//! local unix sockets opens no socket, a missing socket is no bus, the peer
//! check sends no byte, a peer that never answers the handshake is stopped at the
//! operation deadline before the operation runs, and a message with an unknown
//! header field ends no connection. The calls of a real Secret Service are the
//! daemon tests of `pigeon-platform`.

#![cfg(target_os = "linux")]
#![expect(
    clippy::expect_used,
    reason = "the fixture helpers run outside a test function and stop the test on a broken fixture"
)]

use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

use pigeon_secret_bus::{
    BusEnvironment, BusError, CALL_BOUND, OPERATION_DEADLINE, SERVICE_INTERFACE, SERVICE_PATH,
    open_checked_stream, run_on_bus,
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

// A bus that writes its own frames. `dbus-daemon`, the bus of the daemon tests, drops a
// header field with an unknown code, but `dbus-broker` passes it on from any peer, and the
// D-Bus specification ("Header Fields") has it ignored (RUSTSEC-2026-0724).

const METHOD_RETURN: u8 = 2;
const SIGNAL: u8 = 4;

const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const REPLY_SERIAL: u8 = 5;
const SENDER: u8 = 7;
const SIGNATURE: u8 = 8;
/// A code the D-Bus specification gives no meaning to.
const UNKNOWN: u8 = 200;

/// The unique name of the scripted Secret Service.
const SERVICE_OWNER: &str = ":1.7";

/// A string as D-Bus writes it: its length, its bytes and a zero byte.
fn string(text: &str) -> Vec<u8> {
    let length = u32::try_from(text.len()).expect("a short text");
    [&length.to_le_bytes(), text.as_bytes(), &[0]].concat()
}

/// A little-endian frame of `message_type` with these header fields (code, type of
/// the value, value) and `body`.
fn a_frame(message_type: u8, fields: &[(u8, u8, Vec<u8>)], body: &[u8]) -> Vec<u8> {
    let mut array = Vec::new();
    for (code, value_type, value) in fields {
        array.resize(array.len().next_multiple_of(8), 0);
        array.extend([*code, 1, *value_type, 0]);
        array.extend(value);
    }
    let word = |length: usize| u32::try_from(length).expect("a short frame").to_le_bytes();
    let serial = 1_u32.to_le_bytes();
    let mut frame = vec![b'l', message_type, 0, 1];
    frame.extend([word(body.len()), serial, word(array.len())].concat());
    frame.extend(array);
    frame.resize(frame.len().next_multiple_of(8), 0);
    frame.extend(body);
    frame
}

/// The reply to the call `serial` with the text `body`, and `more` header fields.
fn a_reply(serial: u32, body: &str, more: &[(u8, u8, Vec<u8>)]) -> Vec<u8> {
    let mut fields = vec![
        (REPLY_SERIAL, b'u', serial.to_le_bytes().to_vec()),
        (SENDER, b's', string(SERVICE_OWNER)),
        (SIGNATURE, b'g', vec![1, b's', 0]),
    ];
    fields.extend_from_slice(more);
    a_frame(METHOD_RETURN, &fields, &string(body))
}

/// Reads one little-endian call off `client` and returns its serial.
fn next_serial(client: &mut impl Read) -> io::Result<u32> {
    let mut header = [0_u8; 16];
    client.read_exact(&mut header)?;
    assert_eq!(header[0], b'l', "a little-endian client");
    let word = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let rest = u64::from(word(12)).next_multiple_of(8) + u64::from(word(4));
    io::copy(&mut client.take(rest), &mut io::sink())?;
    Ok(word(8))
}

/// Accepts one client and answers its handshake, its `Hello` and two calls. A signal
/// with an unknown header field goes out before the first answer, and the second
/// answer holds such a field itself.
fn serve(listener: &UnixListener) -> io::Result<()> {
    let (mut client, _): (UnixStream, _) = listener.accept()?;
    client.set_read_timeout(Some(CALL_BOUND))?;
    let mut calls = BufReader::new(client.try_clone()?);
    let mut line = Vec::new();
    while !line.ends_with(b"BEGIN\r\n") {
        line.clear();
        if calls.read_until(b'\n', &mut line)? == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
    }
    client.write_all(b"OK 0123456789abcdef0123456789abcdef\r\nAGREE_UNIX_FD\r\n")?;
    client.write_all(&a_reply(next_serial(&mut calls)?, ":1.1", &[]))?;

    let first = next_serial(&mut calls)?;
    let signal = [
        (PATH, b'o', string(SERVICE_PATH)),
        (INTERFACE, b's', string(SERVICE_INTERFACE)),
        (MEMBER, b's', string("Probe")),
        (SENDER, b's', string(SERVICE_OWNER)),
        (UNKNOWN, b's', string("ignored")),
    ];
    client.write_all(&a_frame(SIGNAL, &signal, &[]))?;
    client.write_all(&a_reply(first, "first answer", &[]))?;

    let second = next_serial(&mut calls)?;
    let unknown = (UNKNOWN, b'u', 7_u32.to_le_bytes().to_vec());
    client.write_all(&a_reply(second, "second answer", &[unknown]))
}

#[test]
fn calls_are_answered_after_and_by_a_message_with_an_unknown_header_field() {
    let (_directory, listener, address) = a_listener();
    let checked = open_checked_stream(&BusEnvironment::at(Some(address), None))
        .expect("a peer of this user is accepted");

    let (answers, served) = thread::scope(|scope| {
        let script = scope.spawn(|| serve(&listener));
        let answers = run_on_bus(checked, |bus| async move {
            let mut answers = Vec::new();
            for _ in 0..2 {
                let reply = bus
                    .call(SERVICE_PATH, SERVICE_INTERFACE, "Probe", &())
                    .await?;
                answers.push(reply.body().deserialize::<String>().expect("a text"));
            }
            Ok::<_, BusError>(answers)
        });
        (answers, script.join().expect("the script ends"))
    });

    assert_eq!(
        answers,
        Ok(vec!["first answer".to_owned(), "second answer".to_owned()])
    );
    served.expect("the script ran to its end");
}
