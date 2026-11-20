// SPDX-License-Identifier: AGPL-3.0-only
//! T4 of the holder note: only the exact word `yes` confirms, the line is
//! bounded, and nothing after it is read (HOLDER PS-1266 item 1g).

use std::io::{self, Cursor, Read};

use crate::{
    commands::{
        CommandError,
        revoke_device::answer::{MAX_ANSWER_BYTES, confirmed},
    },
    scripted::Scripted,
};

/// Standard input that never ends and counts the bytes it served.
struct Endless {
    served: usize,
}

impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        buffer.fill(b'a');
        self.served += buffer.len();
        Ok(buffer.len())
    }
}

/// Standard input whose first read fails with `failure` and that then serves
/// `data` and ends.
struct FailsFirst {
    failure: Option<io::ErrorKind>,
    data: Cursor<Vec<u8>>,
}

impl Read for FailsFirst {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.failure.take() {
            Some(kind) => Err(kind.into()),
            None => self.data.read(buffer),
        }
    }
}

/// `yes`, with an LF or a CRLF line end, confirms and consumes that line only.
/// Kills: a CR that is not stripped, a line that is read past its end.
#[test]
fn yes_with_a_line_feed_or_a_carriage_return_and_line_feed_confirms_one_line() {
    for line in ["yes\n", "yes\r\n"] {
        let mut input = Scripted::piped(format!("{line}next line\n").as_bytes());

        confirmed(&mut input).unwrap();

        assert_eq!(input.rest(), b"next line\n", "{line:?}");
    }
}

/// Every answer that is not exactly `yes` is the one refusal, and nothing after
/// the answer line is read: the password line stays unread. Kills: `starts_with`,
/// a case fold or a trim, an always-true comparison, a read after a refusal.
#[test]
fn every_answer_but_the_exact_word_is_refused_and_reads_no_further_line() {
    let too_long = format!("yes{}", " ".repeat(62));
    for answer in [
        "y",
        "Yes",
        "YES",
        " yes",
        "yes ",
        "yes\r\r",
        "yes please",
        "no",
        "",
        too_long.as_str(),
    ] {
        let mut input = Scripted::piped(format!("{answer}\npassword\n").as_bytes());

        let outcome = confirmed(&mut input);

        assert!(
            matches!(outcome, Err(CommandError::NotConfirmed)),
            "{answer:?}: {outcome:?}"
        );
        assert!(
            input.rest().ends_with(b"password\n"),
            "{answer:?}: the password line was not read"
        );
    }
}

/// The end of input is no answer, and a line over the bound is refused at the
/// bound, without a line end. Kills: a missing length bound (an unbounded read
/// consumes all of it), the end of input read as `yes`.
#[test]
fn the_end_of_input_and_an_endless_line_are_refused_at_the_bound() {
    let mut ended = Scripted::piped(b"yes");
    assert!(matches!(
        confirmed(&mut ended),
        Err(CommandError::NotConfirmed)
    ));

    let endless = format!("yes{}", " ".repeat(500));
    let mut input = Scripted::piped(endless.as_bytes());

    assert!(matches!(
        confirmed(&mut input),
        Err(CommandError::NotConfirmed)
    ));
    assert!(
        input.rest().len() > 400,
        "stopped at the bound, read {} of 503 bytes",
        503 - input.rest().len()
    );
}

/// The bound is the answer bytes plus one for the carriage return: an endless
/// line is refused when the byte after them arrives, and a line of the full
/// bound with a CRLF end is read to its end. Kills: a bound that is one or two
/// bytes short (`+` turned into `-` or `*`).
#[test]
fn the_bound_is_the_answer_bytes_and_one_carriage_return() {
    let mut endless = Endless { served: 0 };

    assert!(matches!(
        confirmed(&mut endless),
        Err(CommandError::NotConfirmed)
    ));
    assert_eq!(
        endless.served,
        MAX_ANSWER_BYTES + 2,
        "the answer bytes, the carriage return, and the one byte that is over"
    );

    let full = format!("{}\r\nnext\n", "a".repeat(MAX_ANSWER_BYTES));
    let mut input = Scripted::piped(full.as_bytes());
    assert!(matches!(
        confirmed(&mut input),
        Err(CommandError::NotConfirmed)
    ));
    assert_eq!(input.rest(), b"next\n", "the whole line was read, no more");
}

/// An interrupted read is read again; any other failure is the terminal error
/// and is not read past. Kills: an interrupted read that fails the command, a
/// failure that is retried, a guard that tests the wrong kind.
#[test]
fn an_interrupted_read_is_retried_and_any_other_failure_is_the_terminal_error() {
    let mut interrupted = FailsFirst {
        failure: Some(io::ErrorKind::Interrupted),
        data: Cursor::new(b"yes\n".to_vec()),
    };
    confirmed(&mut interrupted).unwrap();

    let mut broken = FailsFirst {
        failure: Some(io::ErrorKind::BrokenPipe),
        data: Cursor::new(b"yes\n".to_vec()),
    };
    let outcome = confirmed(&mut broken);
    assert!(
        matches!(&outcome, Err(CommandError::Terminal(error)) if error.kind() == io::ErrorKind::BrokenPipe),
        "{outcome:?}"
    );
}
