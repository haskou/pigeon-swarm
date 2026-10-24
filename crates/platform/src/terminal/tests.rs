// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the line reader on byte slices, and of the terminal switch on a
//! real pseudo-terminal (unix).

use super::*;

fn plain(input: &mut &[u8], max_len: usize) -> (Result<LineEnd, TerminalError>, Vec<u8>) {
    let mut line = Vec::with_capacity(max_len);
    let end = read_line_from(input, &mut line, max_len, Mode::Plain);
    (end, line)
}

fn typed(input: &[u8], max_len: usize) -> (Result<LineEnd, TerminalError>, Vec<u8>) {
    let mut line = Vec::with_capacity(max_len);
    let end = read_line_from(&mut &input[..], &mut line, max_len, Mode::Typed);
    (end, line)
}

#[test]
fn a_line_ends_at_the_newline_and_leaves_the_rest_for_the_next_read() {
    let mut input = &b"the password\nabcd\n"[..];

    let (end, line) = plain(&mut input, 64);

    assert_eq!(end.unwrap(), LineEnd::Newline);
    assert_eq!(line, b"the password");
    assert_eq!(input, b"abcd\n");
}

#[test]
fn a_carriage_return_stays_in_a_plain_line() {
    let (end, line) = plain(&mut &b"word\r\n"[..], 64);
    assert_eq!(end.unwrap(), LineEnd::Newline);
    assert_eq!(line, b"word\r");
}

#[test]
fn input_that_ends_before_a_newline_is_reported_with_what_came_before() {
    let (end, line) = plain(&mut &b"no newline"[..], 64);
    assert_eq!(end.unwrap(), LineEnd::EndOfInput);
    assert_eq!(line, b"no newline");
    let (end, line) = plain(&mut &b""[..], 64);
    assert_eq!(end.unwrap(), LineEnd::EndOfInput);
    assert_eq!(line, b"");
}

#[test]
fn a_line_over_the_limit_is_cleared_and_read_to_its_end() {
    let mut input = &b"0123456789\nnext\n"[..];

    let (end, line) = plain(&mut input, 4);

    assert_eq!(end.unwrap(), LineEnd::TooLong);
    assert!(line.is_empty(), "nothing of a refused line is kept");
    assert_eq!(
        input, b"next\n",
        "the rest of the long line is not left behind"
    );
}

#[test]
fn a_line_of_exactly_the_limit_is_kept_and_its_buffer_never_moves() {
    let mut line = Vec::with_capacity(4);
    let address = line.as_ptr();

    let end = read_line_from(&mut &b"abcd\n"[..], &mut line, 4, Mode::Plain);

    assert_eq!(end.unwrap(), LineEnd::Newline);
    assert_eq!(line, b"abcd");
    assert_eq!(line.capacity(), 4);
    assert_eq!(
        line.as_ptr(),
        address,
        "no reallocation, so no unwiped copy"
    );
}

#[test]
fn an_empty_buffer_is_reserved_up_front() {
    let mut line = Vec::new();
    read_line_from(&mut &b"abc\n"[..], &mut line, 64, Mode::Plain).unwrap();
    assert!(line.capacity() >= 64);
}

#[test]
fn a_typed_line_ends_at_a_carriage_return_too() {
    let (end, line) = typed(b"abc\rdef", 64);
    assert_eq!(end.unwrap(), LineEnd::Newline);
    assert_eq!(line, b"abc");
}

#[test]
fn backspace_and_delete_erase_one_character_and_all_the_bytes_of_a_wide_one() {
    let (_, line) = typed("abc\u{7f}\u{8}d\n".as_bytes(), 64);
    assert_eq!(line, b"ad");
    // "e" with an acute accent is two bytes; one Delete takes both.
    let (_, line) = typed("a\u{e9}\u{7f}b\n".as_bytes(), 64);
    assert_eq!(line, b"ab");
}

#[test]
fn backspace_on_an_empty_line_does_nothing() {
    let (_, line) = typed(b"\x7f\x7fok\n", 64);
    assert_eq!(line, b"ok");
}

#[test]
fn ctrl_u_erases_the_whole_line() {
    let (_, line) = typed(b"wrong\x15right\n", 64);
    assert_eq!(line, b"right");
}

#[test]
fn ctrl_c_cancels_and_clears_what_was_typed() {
    let mut line = Vec::with_capacity(64);

    let outcome = read_line_from(&mut &b"secret\x03more\n"[..], &mut line, 64, Mode::Typed);

    assert!(matches!(outcome, Err(TerminalError::Cancelled)));
    assert_eq!(line, b"");
}

#[test]
fn ctrl_d_ends_an_empty_line_and_is_ignored_in_a_filled_one() {
    let (end, line) = typed(b"\x04", 64);
    assert_eq!(end.unwrap(), LineEnd::EndOfInput);
    assert_eq!(line, b"");
    let (end, line) = typed(b"ab\x04c\n", 64);
    assert_eq!(end.unwrap(), LineEnd::Newline);
    assert_eq!(line, b"abc");
}

#[test]
fn a_typed_line_over_the_limit_is_refused() {
    let (end, line) = typed(b"abcdef\n", 4);
    assert_eq!(end.unwrap(), LineEnd::TooLong);
    assert_eq!(line, b"");
}

#[test]
fn a_read_that_a_signal_interrupted_is_retried() {
    struct Flaky(u8);
    impl Read for Flaky {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                2 => {
                    buffer[0] = b'x';
                    Ok(1)
                }
                _ => {
                    buffer[0] = b'\n';
                    Ok(1)
                }
            }
        }
    }
    let mut line = Vec::new();
    let end = read_line_from(&mut Flaky(0), &mut line, 8, Mode::Plain).unwrap();
    assert_eq!(end, LineEnd::Newline);
    assert_eq!(line, b"x");
}

#[test]
fn a_failing_read_is_an_io_error() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }
    let outcome = read_line_from(&mut Broken, &mut Vec::new(), 8, Mode::Plain);
    assert!(matches!(outcome, Err(TerminalError::Io(_))));
}

#[test]
fn a_file_is_not_a_terminal_and_a_hidden_read_of_it_is_a_plain_read() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("input");
    std::fs::write(&path, b"first\nsecond\n").unwrap();
    let mut stdin = UnbufferedStdin::from_file(File::open(&path).unwrap());
    assert!(!stdin.is_terminal());

    let mut line = Vec::with_capacity(16);
    let end = stdin.read_line(&mut line, 16, Echo::Hidden).unwrap();
    assert_eq!((end, line.as_slice()), (LineEnd::Newline, &b"first"[..]));

    let mut second = Vec::with_capacity(16);
    stdin.read_line(&mut second, 16, Echo::Shown).unwrap();
    assert_eq!(second, b"second", "only the first line was consumed");
}

#[cfg(unix)]
mod pseudo_terminal {
    use std::{
        io::Write as _,
        os::fd::AsFd as _,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };

    use rustix::{
        fs::{OFlags, fcntl_getfl, fcntl_setfl},
        pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt},
        termios::{LocalModes, tcgetattr},
    };

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    /// A master side (the "keyboard and screen") and the slave side that the
    /// code under test reads.
    struct Pair {
        master: File,
        slave: File,
    }

    fn pair() -> Pair {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = File::options()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        let flags = fcntl_getfl(&master).unwrap();
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
        Pair {
            master: File::from(master),
            slave,
        }
    }

    fn echo_is_on(slave: &File) -> bool {
        tcgetattr(slave.as_fd())
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    }

    /// Waits until `slave` has the echo in the wanted state; typing before the
    /// switch would be discarded as typed-ahead input.
    fn wait_for_echo(slave: &File, wanted: bool) {
        let start = Instant::now();
        while echo_is_on(slave) != wanted {
            assert!(start.elapsed() < WAIT, "the echo never became {wanted}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// What the terminal shows: everything the slave side wrote or echoed.
    fn shown(master: &mut File) -> Vec<u8> {
        let mut shown = Vec::new();
        let mut chunk = [0_u8; 256];
        while let Ok(count) = master.read(&mut chunk) {
            if count == 0 {
                break;
            }
            shown.extend_from_slice(&chunk[..count]);
        }
        shown
    }

    /// The outcome of one hidden read: how it ended and what the line holds.
    type Outcome = (Result<LineEnd, TerminalError>, Vec<u8>);

    /// Starts a hidden read on `slave` in a thread; the outcome arrives on the
    /// channel, so a read that never ends fails the test instead of hanging it.
    fn read_hidden_in_a_thread(slave: &File) -> mpsc::Receiver<Outcome> {
        let mut stdin = UnbufferedStdin::from_file(slave.try_clone().unwrap());
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let mut line = Vec::with_capacity(64);
            let end = stdin.read_line(&mut line, 64, Echo::Hidden);
            let _ = sender.send((end, line));
        });
        receiver
    }

    fn outcome(reader: &mpsc::Receiver<Outcome>) -> Outcome {
        reader
            .recv_timeout(WAIT)
            .expect("the hidden read never ended")
    }

    #[test]
    fn a_pseudo_terminal_is_a_terminal() {
        // The master stays open: a terminal whose other end hung up is gone.
        let Pair {
            master: _master,
            slave,
        } = pair();
        assert!(UnbufferedStdin::from_file(slave).is_terminal());
    }

    #[test]
    fn a_hidden_read_shows_nothing_and_puts_the_echo_back() {
        let Pair { mut master, slave } = pair();
        assert!(echo_is_on(&slave));
        let reader = read_hidden_in_a_thread(&slave);
        wait_for_echo(&slave, false);

        master.write_all(b"s3cret\n").unwrap();
        let (end, line) = outcome(&reader);

        assert_eq!(end.unwrap(), LineEnd::Newline);
        assert_eq!(line, b"s3cret");
        assert!(echo_is_on(&slave), "the terminal state was restored");
        let screen = shown(&mut master);
        assert!(
            !screen.windows(6).any(|window| window == b"s3cret"),
            "the secret was echoed: {screen:?}"
        );
    }

    #[test]
    fn a_hidden_read_edits_the_line_itself() {
        let Pair { mut master, slave } = pair();
        let reader = read_hidden_in_a_thread(&slave);
        wait_for_echo(&slave, false);

        master
            .write_all(b"wrongX\x7f\x7f\x7f\x7f\x7f\x7f\x7fright\r")
            .unwrap();
        let (end, line) = outcome(&reader);

        assert_eq!(end.unwrap(), LineEnd::Newline);
        assert_eq!(line, b"right");
    }

    #[test]
    fn ctrl_c_at_a_hidden_read_cancels_and_puts_the_echo_back() {
        let Pair { mut master, slave } = pair();
        let reader = read_hidden_in_a_thread(&slave);
        wait_for_echo(&slave, false);

        master.write_all(b"half\x03").unwrap();
        let (end, line) = outcome(&reader);

        assert!(matches!(end, Err(TerminalError::Cancelled)));
        assert!(line.is_empty(), "what was typed is wiped");
        assert!(echo_is_on(&slave), "the echo is back after a cancel");
    }

    #[test]
    fn a_shown_read_leaves_the_terminal_as_it_is_and_echoes() {
        let Pair { mut master, slave } = pair();
        master.write_all(b"visible\n").unwrap();
        let mut stdin = UnbufferedStdin::from_file(slave.try_clone().unwrap());

        let mut line = Vec::with_capacity(64);
        let end = stdin.read_line(&mut line, 64, Echo::Shown).unwrap();

        assert_eq!((end, line.as_slice()), (LineEnd::Newline, &b"visible"[..]));
        assert!(echo_is_on(&slave));
        let screen = shown(&mut master);
        assert!(screen.windows(7).any(|window| window == b"visible"));
    }
}
