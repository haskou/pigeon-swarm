// SPDX-License-Identifier: AGPL-3.0-only
//! Secrets come in through standard input (or, for the password, a file).
//!
//! Standard input is read straight from its descriptor, never through the
//! `BufReader` of `std` (PS-408, `pigeon_platform::terminal`), into a buffer
//! that is wiped when dropped. When the password is on standard input it is the
//! first line; then comes the recovery seed line; everything after it is the
//! message.
//!
//! What is wiped, and when (PS-417): the password line is overwritten in that
//! buffer as soon as the profile is open ([`Input::wipe_password`]), not when
//! the buffer is dropped at the end of the run, which for `receive` can be
//! hours later. The seed and the message stay until the buffer is dropped: the
//! command needs them. `create-identity` reads the password line by line from
//! the same unbuffered source ([`read_password_line`]); it stops at the end of
//! the line, so nothing of the answer that follows is consumed. What this
//! module cannot wipe: the kernel's pipe or terminal buffers, and the one-byte
//! slot and the registers that the read passes each byte through.
//!
//! A terminal is not a place for these secrets: `send` and `receive` read their
//! standard input to the end, so what is typed would be shown. A password on a
//! terminal is refused ([`InputError::PasswordOnTerminal`]); a seed on a
//! terminal is read with a warning. `create-identity` is the command with a
//! prompt, and it reads without echo.

use std::io::Read;

use pigeon_platform::terminal::{Echo, LineEnd, SecretLines, TerminalError};
use zeroize::{Zeroize, Zeroizing};

/// Most bytes read from standard input: the seed line plus the largest
/// plaintext (`MAX_PLAINTEXT_BYTES`, 252 KiB) with room to spare.
pub const MAX_INPUT_BYTES: usize = 300 * 1024;

/// Capacity reserved up front: the limit plus the one byte that shows the input
/// is too large. A buffer that never grows is never reallocated, and a
/// reallocation would free an unwiped copy of the seed and the message.
const INPUT_CAPACITY: usize = MAX_INPUT_BYTES + 1;

/// Reads at most [`INPUT_CAPACITY`] bytes of `reader` into `buffer` without
/// growing it.
fn fill(reader: impl Read, buffer: &mut Zeroizing<Vec<u8>>) -> std::io::Result<()> {
    reader
        .take(u64::try_from(INPUT_CAPACITY).unwrap_or(u64::MAX))
        .read_to_end(buffer)?;
    Ok(())
}

/// Reads the first line of `reader` (a password file), at most
/// [`MAX_INPUT_BYTES`] bytes, into a buffer that is wiped when dropped. The
/// line end is not part of the line; a carriage return is.
///
/// # Errors
/// [`InputError`] when the read fails or the file is larger than the limit.
pub fn read_first_line(reader: impl Read) -> Result<Zeroizing<Vec<u8>>, InputError> {
    let mut all = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
    fill(reader, &mut all)?;
    if all.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    let line_len = all
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(all.len());
    all.truncate(line_len);
    Ok(all)
}

/// Reads one line, the password, from `source` (standard input before the seed
/// question of `create-identity`), at most [`MAX_INPUT_BYTES`] bytes, into a
/// buffer that is wiped when dropped and never grows. The line end is not part
/// of the line. Only that line is consumed: what follows stays for the next
/// read. With [`Echo::Hidden`] a terminal does not show what is typed.
///
/// # Errors
/// [`InputError::NoPasswordLine`] when the input ends before a newline;
/// [`InputError::TooLarge`] when the line is over the limit;
/// [`InputError::Terminal`] when the read fails or is cancelled.
pub fn read_password_line(
    source: &mut impl SecretLines,
    echo: Echo,
) -> Result<Zeroizing<Vec<u8>>, InputError> {
    let mut line = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
    match source.read_line(&mut line, MAX_INPUT_BYTES, echo)? {
        LineEnd::Newline => Ok(line),
        LineEnd::TooLong => Err(InputError::TooLarge),
        LineEnd::EndOfInput => Err(InputError::NoPasswordLine),
    }
}

/// Why standard input could not be used.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// Reading failed.
    #[error("cannot read standard input: {0}")]
    Read(#[from] std::io::Error),
    /// The terminal could not be read, or the user cancelled.
    #[error(transparent)]
    Terminal(#[from] TerminalError),
    /// The password would have been typed on a terminal that shows it.
    #[error(
        "standard input is a terminal, so the password would be shown as it is typed; \
         pipe it in, or use --password-file"
    )]
    PasswordOnTerminal,
    /// More than [`MAX_INPUT_BYTES`] arrived.
    #[error("standard input is larger than {MAX_INPUT_BYTES} bytes")]
    TooLarge,
    /// There is no newline after the seed.
    #[error("standard input must start with the seed line")]
    NoSeedLine,
    /// The password is meant to be the first line of standard input, and there
    /// is no newline after it.
    #[error("standard input must start with the password line, then the seed line")]
    NoPasswordLine,
}

/// Standard input, split into an optional password line, the seed line and the
/// rest.
pub struct Input {
    all: Zeroizing<Vec<u8>>,
    /// Length of the password line, when standard input carries one.
    password_len: Option<usize>,
    /// Where the seed line starts in `all`.
    seed_start: usize,
    /// Length of the seed line.
    seed_len: usize,
}

impl Input {
    /// The password line without its newline, when the password came on
    /// standard input.
    #[must_use]
    pub fn password(&self) -> Option<&[u8]> {
        self.password_len.map(|len| &self.all[..len])
    }

    /// Overwrites the password line with zeros and forgets it, so
    /// [`Input::password`] answers `None` from now on. Call it as soon as the
    /// profile is open. Nothing else moves: the seed and the message stay
    /// where they are. A second call does nothing.
    pub fn wipe_password(&mut self) {
        if let Some(len) = self.password_len.take() {
            self.all[..len].zeroize();
        }
    }

    /// The seed line, without its newline.
    #[must_use]
    pub fn seed(&self) -> &[u8] {
        &self.all[self.seed_start..self.seed_start + self.seed_len]
    }

    /// Everything after the seed line's newline.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.all[self.seed_start + self.seed_len + 1..]
    }
}

/// Reads and splits the standard input `source`, after the checks of a
/// terminal: a password on a terminal is refused, a seed on a terminal is read
/// with a warning that it is shown. See [`read_input`] for the split.
///
/// # Errors
/// [`InputError::PasswordOnTerminal`] for a password on a terminal, otherwise
/// the errors of [`read_input`].
pub fn read_stdin(
    source: impl Read + SecretLines,
    password_first: bool,
) -> Result<Input, InputError> {
    if source.is_terminal() {
        if password_first {
            return Err(InputError::PasswordOnTerminal);
        }
        tracing::warn!("standard input is a terminal: the seed is shown as it is typed");
    }
    read_input(source, password_first)
}

/// Reads and splits `reader` (standard input in production). With
/// `password_first` the first line is the password and the second the seed;
/// without it the first line is the seed.
///
/// # Errors
/// [`InputError`] when the read fails, the input is too large or a line has no
/// newline after it.
pub fn read_input(reader: impl Read, password_first: bool) -> Result<Input, InputError> {
    let mut all = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
    fill(reader, &mut all)?;
    if all.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    let (password_len, seed_start) = if password_first {
        let len = line_len(&all, 0).ok_or(InputError::NoPasswordLine)?;
        (Some(len), len + 1)
    } else {
        (None, 0)
    };
    let seed_len = line_len(&all, seed_start).ok_or(InputError::NoSeedLine)?;
    Ok(Input {
        all,
        password_len,
        seed_start,
        seed_len,
    })
}

/// The length of the line that starts at `start`, without its newline; `None`
/// when the buffer has no newline after `start`.
fn line_len(buffer: &[u8], start: usize) -> Option<usize> {
    buffer.get(start..)?.iter().position(|byte| *byte == b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripted::Scripted;

    #[test]
    fn the_buffer_is_never_reallocated_while_reading() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
        let address = buffer.as_ptr();
        let input = vec![b'x'; INPUT_CAPACITY + 1000];

        fill(&input[..], &mut buffer).unwrap();

        assert_eq!(
            buffer.len(),
            INPUT_CAPACITY,
            "reading stops at the capacity"
        );
        assert_eq!(buffer.capacity(), INPUT_CAPACITY);
        assert_eq!(
            buffer.as_ptr(),
            address,
            "no reallocation, so no unwiped copy"
        );
    }

    #[test]
    fn a_password_line_leaves_the_rest_of_the_input_for_the_next_read() {
        let mut input = Scripted::piped(b"the password\nabcd\n");
        let password = read_password_line(&mut input, Echo::Hidden).unwrap();
        assert_eq!(password.as_slice(), b"the password");
        assert_eq!(input.rest(), b"abcd\n");
    }

    #[test]
    fn a_password_line_is_asked_for_with_the_echo_the_caller_chose() {
        let mut input = Scripted::piped(b"a\nb\n");
        read_password_line(&mut input, Echo::Hidden).unwrap();
        read_password_line(&mut input, Echo::Shown).unwrap();
        assert_eq!(input.echoes, [Echo::Hidden, Echo::Shown]);
    }

    #[test]
    fn a_password_line_read_alone_without_a_newline_is_refused() {
        let error = read_password_line(&mut Scripted::piped(b"no newline"), Echo::Hidden)
            .err()
            .unwrap();
        assert!(matches!(error, InputError::NoPasswordLine));
        let error = read_password_line(&mut Scripted::piped(b""), Echo::Hidden)
            .err()
            .unwrap();
        assert!(matches!(error, InputError::NoPasswordLine));
    }

    #[test]
    fn a_password_line_over_the_limit_is_refused() {
        let mut text = vec![b'x'; MAX_INPUT_BYTES + 10];
        text.push(b'\n');
        let error = read_password_line(&mut Scripted::piped(&text), Echo::Hidden)
            .err()
            .unwrap();
        assert!(matches!(error, InputError::TooLarge));
    }

    #[test]
    fn a_password_line_of_exactly_the_limit_is_kept_and_never_reallocates() {
        let mut text = vec![b'x'; MAX_INPUT_BYTES];
        text.push(b'\n');
        let line = read_password_line(&mut Scripted::piped(&text), Echo::Hidden).unwrap();
        assert_eq!(line.len(), MAX_INPUT_BYTES);
        assert_eq!(line.capacity(), INPUT_CAPACITY);
    }

    #[test]
    fn a_cancelled_password_prompt_is_a_terminal_error() {
        struct Cancelling;
        impl SecretLines for Cancelling {
            fn is_terminal(&self) -> bool {
                true
            }
            fn read_line(
                &mut self,
                _: &mut Vec<u8>,
                _: usize,
                _: Echo,
            ) -> Result<LineEnd, TerminalError> {
                Err(TerminalError::Cancelled)
            }
        }
        let error = read_password_line(&mut Cancelling, Echo::Hidden)
            .err()
            .unwrap();
        assert!(matches!(
            error,
            InputError::Terminal(TerminalError::Cancelled)
        ));
    }

    #[test]
    fn a_password_on_a_terminal_is_refused_before_anything_is_read() {
        let result = read_stdin(Scripted::terminal(b"the password\nseed\n"), true);
        assert!(matches!(result, Err(InputError::PasswordOnTerminal)));
        let shown = InputError::PasswordOnTerminal.to_string();
        assert!(shown.contains("--password-file"), "{shown}");
    }

    #[test]
    fn a_seed_on_a_terminal_is_read_when_the_password_comes_from_a_file() {
        let input = read_stdin(Scripted::terminal(b"seedline\nmessage"), false).unwrap();
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"message");
    }

    #[test]
    fn a_pipe_is_read_whole_with_the_password_first() {
        let input = read_stdin(Scripted::piped(b"the password\nseedline\nmessage"), true).unwrap();
        assert_eq!(input.password(), Some(&b"the password"[..]));
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"message");
    }

    #[test]
    fn the_first_line_is_the_seed_and_the_rest_is_the_message() {
        let input = read_input(&b"seedline\nline one\nline two"[..], false).unwrap();
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"line one\nline two");
    }

    #[test]
    fn with_a_password_line_the_password_comes_first_then_the_seed_then_the_message() {
        let input = read_input(&b"the password\nseedline\nthe message"[..], true).unwrap();
        assert_eq!(input.password(), Some(&b"the password"[..]));
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"the message");
    }

    #[test]
    fn without_a_password_line_there_is_no_password() {
        let input = read_input(&b"seedline\nmessage"[..], false).unwrap();
        assert_eq!(input.password(), None);
    }

    #[test]
    fn a_password_line_may_be_empty_so_the_profile_can_refuse_it_with_its_own_error() {
        let input = read_input(&b"\nseedline\n"[..], true).unwrap();
        assert_eq!(input.password(), Some(&b""[..]));
        assert_eq!(input.seed(), b"seedline");
    }

    #[test]
    fn a_password_line_without_a_newline_is_refused() {
        let result = read_input(&b"the password"[..], true);
        assert!(matches!(result, Err(InputError::NoPasswordLine)));
    }

    #[test]
    fn a_password_line_and_no_seed_line_is_refused() {
        let result = read_input(&b"the password\nseed without newline"[..], true);
        assert!(matches!(result, Err(InputError::NoSeedLine)));
    }

    #[test]
    fn the_first_line_of_a_password_file_is_the_password() {
        let line = read_first_line(&b"the password\nsecond line\n"[..]).unwrap();
        assert_eq!(line.as_slice(), b"the password");
    }

    #[test]
    fn a_password_file_without_a_newline_is_one_line() {
        let line = read_first_line(&b"the password"[..]).unwrap();
        assert_eq!(line.as_slice(), b"the password");
    }

    #[test]
    fn a_carriage_return_stays_part_of_the_password() {
        let line = read_first_line(&b"word\r\n"[..]).unwrap();
        assert_eq!(line.as_slice(), b"word\r");
    }

    #[test]
    fn a_password_file_past_the_limit_is_refused() {
        let bytes = vec![b'x'; MAX_INPUT_BYTES + 1];
        assert!(matches!(
            read_first_line(&bytes[..]),
            Err(InputError::TooLarge)
        ));
    }

    #[test]
    fn wiping_the_password_zeroes_its_bytes_and_leaves_the_seed_and_the_message() {
        let mut input = read_input(&b"the password\nseedline\nthe message"[..], true).unwrap();
        let address = input.all.as_ptr();

        input.wipe_password();

        assert_eq!(input.password(), None);
        assert_eq!(&input.all[..b"the password".len()], &[0; 12]);
        assert!(
            !input.all.windows(8).any(|window| window == b"password"),
            "a copy of the password is left in the buffer"
        );
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"the message");
        assert_eq!(input.all.as_ptr(), address, "the buffer was not moved");
    }

    #[test]
    fn wiping_twice_or_without_a_password_changes_nothing() {
        let mut input = read_input(&b"the password\nseedline\nm"[..], true).unwrap();
        input.wipe_password();
        input.wipe_password();
        assert_eq!(input.seed(), b"seedline");

        let mut without = read_input(&b"seedline\nm"[..], false).unwrap();
        without.wipe_password();
        assert_eq!(without.seed(), b"seedline");
        assert_eq!(without.message(), b"m");
    }

    #[test]
    fn a_message_may_be_empty() {
        let input = read_input(&b"seedline\n"[..], false).unwrap();
        assert_eq!(input.message(), b"");
    }

    #[test]
    fn input_without_a_newline_is_refused() {
        let result = read_input(&b"seedline"[..], false);
        assert!(matches!(result, Err(InputError::NoSeedLine)));
    }

    #[test]
    fn input_past_the_limit_is_refused() {
        let mut bytes = b"seed\n".to_vec();
        bytes.resize(MAX_INPUT_BYTES + 1, b'x');
        assert!(matches!(
            read_input(&bytes[..], false),
            Err(InputError::TooLarge)
        ));
    }

    #[test]
    fn input_exactly_at_the_limit_is_accepted() {
        let mut bytes = b"seed\n".to_vec();
        bytes.resize(MAX_INPUT_BYTES, b'x');
        assert!(read_input(&bytes[..], false).is_ok());
    }
}
