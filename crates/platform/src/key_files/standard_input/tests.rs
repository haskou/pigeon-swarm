// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded fill of the buffer behind the read of the standard input.

use std::io::{self, Cursor, Read, Write as _};
use std::process::Stdio;

use pigeon_test_support::files;

use super::{StandardInputError, read_bounded_from, read_standard_input_bounded};

/// The variable that makes [`the_child_reads_its_standard_input`] do its work:
/// the test binary runs itself with the standard input given, because the
/// standard input of a test process is a descriptor that the test cannot fill.
const CHILD_CASE: &str = "PIGEON_STANDARD_INPUT_TEST_CASE";
const CHILD_TEST: &str = "key_files::standard_input::tests::the_child_reads_its_standard_input";
const CAP: usize = 8;

/// A reader that gives one byte per call and fails once with `Interrupted`.
struct OneByteAtATime {
    bytes: Vec<u8>,
    position: usize,
    interrupted: bool,
}

impl Read for OneByteAtATime {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let Some(byte) = self.bytes.get(self.position) else {
            return Ok(0);
        };
        buffer[0] = *byte;
        self.position += 1;
        Ok(1)
    }
}

/// A reader whose first read fails; a second call is a loop on the error.
struct Failing {
    calls: usize,
}

impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        assert_eq!(self.calls, 1, "the read went on after an error");
        Err(io::Error::other("pipe closed"))
    }
}

#[test]
fn an_input_of_exactly_the_cap_is_read_whole() {
    let bytes = read_bounded_from(Cursor::new(vec![9_u8; 16]), 16).unwrap();

    assert_eq!(bytes.as_slice(), &[9_u8; 16]);
}

#[test]
fn one_byte_over_the_cap_is_refused() {
    let error = read_bounded_from(Cursor::new(vec![9_u8; 17]), 16).unwrap_err();

    assert!(
        matches!(error, StandardInputError::TooLarge { cap: 16 }),
        "{error:?}"
    );
}

/// A reader that never ends and counts the bytes it hands out. It refuses a
/// read with no room and a read that goes on past a budget, so a loop that
/// does not stop at the cap fails the test instead of hanging it.
struct Endless<'counter>(&'counter mut usize);

impl Read for Endless<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(!buffer.is_empty(), "a read was asked for no bytes");
        assert!(*self.0 < 1_000, "the read went on far past the cap");
        buffer.fill(1);
        *self.0 += buffer.len();
        Ok(buffer.len())
    }
}

#[test]
fn an_endless_input_stops_one_byte_past_the_cap() {
    let mut consumed = 0_usize;

    let error = read_bounded_from(Endless(&mut consumed), 16).unwrap_err();

    assert!(matches!(error, StandardInputError::TooLarge { cap: 16 }));
    assert_eq!(consumed, 17, "no byte past the cap and one was asked for");
}

#[test]
fn an_empty_input_reads_as_no_bytes() {
    assert!(read_bounded_from(io::empty(), 16).unwrap().is_empty());
}

#[test]
fn short_reads_and_an_interrupt_are_followed_to_the_end() {
    let reader = OneByteAtATime {
        bytes: b"PIGEON".to_vec(),
        position: 0,
        interrupted: false,
    };

    assert_eq!(read_bounded_from(reader, 16).unwrap().as_slice(), b"PIGEON");
}

#[test]
fn a_failed_read_is_a_read_error_with_its_cause() {
    use std::error::Error as _;

    let error = read_bounded_from(Failing { calls: 0 }, 16).unwrap_err();

    assert!(matches!(error, StandardInputError::Read(_)), "{error:?}");
    assert_eq!(error.to_string(), "cannot read the standard input");
    assert_eq!(error.source().unwrap().to_string(), "pipe closed");
}

/// Runs the child test with `input` on its standard input and `case` set; the
/// child passes when the read gave what the case says.
fn run_child(case: &str, input: &[u8]) -> std::process::Output {
    let executable = std::env::current_exe().unwrap();
    let mut child = files::command(executable)
        .args(["--exact", CHILD_TEST, "--test-threads=1"])
        .env(CHILD_CASE, case)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

/// The work of the child process; without the variable it is a test that passes.
#[test]
fn the_child_reads_its_standard_input() {
    if std::env::var_os(CHILD_CASE).is_none() {
        return;
    }
    let read = read_standard_input_bounded(CAP).unwrap();
    assert_eq!(read.as_slice(), b"PIGEON");
}

#[test]
fn the_standard_input_of_the_process_is_read_to_its_end() {
    let output = run_child("within", b"PIGEON");

    let report = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{report}");
    assert!(
        report.contains("1 passed"),
        "the child test did not run: {report}"
    );
}
