// SPDX-License-Identifier: AGPL-3.0-only
//! Secrets come in through standard input (or, for the password, a file). Standard input is read
//! straight from its descriptor, never through the `BufReader` of `std`
//! (`pigeon_platform::terminal`), into a buffer wiped when dropped. For `send` and `receive` the
//! password, when on standard input, is the first line and the rest is the message. No seed is read
//! here: a profile keeps the seed sealed in itself, so a line that looks like a seed is message
//! bytes, never parsed; only `recover` reads a seed, with [`read_seed_line`].
//!
//! The password line is overwritten as soon as the profile is open ([`Input::wipe_password`]), not
//! at the end of the run, which for `receive` can be hours later; the message stays until the drop.
//! `create-identity` and `recover` read their secret lines one by one ([`read_password_line`],
//! [`read_seed_line`]) and stop at the end of the line. Not wipeable here: the kernel's buffers and
//! the registers of the read. `send` and `receive` read to the end: a password on a terminal is
//! refused ([`InputError::PasswordOnTerminal`]); the prompting commands read without echo. `verify`
//! and `reconfirm` read the safety number from standard input only (spec section 3.2,
//! "Verification"), bounded by [`MAX_NUMBER_LINE_BYTES`], and never log it.

pub mod invitation;
pub mod linking;

use std::io::Read;

use pigeon_platform::terminal::{Echo, LineEnd, SecretLines, TerminalError};
use pigeon_sdk::MAX_INVITATION_TEXT_BYTES;
use zeroize::{Zeroize, Zeroizing};

/// Most bytes read from standard input: the password line plus the largest
/// plaintext (`MAX_PLAINTEXT_BYTES`, 252 KiB) with room to spare.
pub const MAX_INPUT_BYTES: usize = 300 * 1024;

/// Capacity reserved up front: the limit plus the one byte that shows the input
/// is too large. A buffer that never grows is never reallocated, and a
/// reallocation would free an unwiped copy of the secret line and the message.
const INPUT_CAPACITY: usize = MAX_INPUT_BYTES + 1;

/// Reads at most [`INPUT_CAPACITY`] bytes of `reader` into `buffer` without
/// growing it.
fn fill(reader: impl Read, buffer: &mut Zeroizing<Vec<u8>>) -> std::io::Result<()> {
    fill_up_to(reader, buffer, INPUT_CAPACITY)
}

/// Reads at most `limit` bytes of `reader` into `buffer`; the caller reserved
/// `limit` bytes in it, so it does not grow.
fn fill_up_to(
    reader: impl Read,
    buffer: &mut Zeroizing<Vec<u8>>,
    limit: usize,
) -> std::io::Result<()> {
    reader
        .take(u64::try_from(limit).unwrap_or(u64::MAX))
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
/// question of `create-identity`, or before the seed line of `recover`), at
/// most [`MAX_INPUT_BYTES`] bytes, into a buffer that is wiped when dropped and
/// never grows. The line end is not part of the line. Only that line is
/// consumed: what follows stays for the next read. With [`Echo::Hidden`] a
/// terminal does not show what is typed.
///
/// # Errors
/// [`InputError::NoPasswordLine`] when the input ends before a newline;
/// [`InputError::TooLarge`] when the line is over the limit;
/// [`InputError::Terminal`] when the read fails or is cancelled.
pub fn read_password_line(
    source: &mut impl SecretLines,
    echo: Echo,
) -> Result<Zeroizing<Vec<u8>>, InputError> {
    read_secret_line(source, echo, MAX_INPUT_BYTES, InputError::NoPasswordLine)
}

/// Most bytes of the seed line of `recover`: a seed is 64 characters, and a
/// pasted grid of 16 numbered groups is about 200, so 1 KiB leaves room for
/// spaces and line breaks without letting a stream fill the buffer.
pub const MAX_SEED_LINE_BYTES: usize = 1024;

/// Reads the recovery seed from `source`, one line, into a buffer that is
/// wiped when dropped. Only the `recover` command calls this: no other command
/// reads a seed. Without echo on a terminal.
///
/// # Errors
/// [`InputError::NoSeedLine`] when the input ends before a newline;
/// [`InputError::TooLarge`] when the line is over [`MAX_SEED_LINE_BYTES`];
/// [`InputError::Terminal`] when the read fails or is cancelled.
pub fn read_seed_line(source: &mut impl SecretLines) -> Result<Zeroizing<Vec<u8>>, InputError> {
    read_secret_line(
        source,
        Echo::Hidden,
        MAX_SEED_LINE_BYTES,
        InputError::NoSeedLine,
    )
}

/// Most bytes of the number line of `verify` and `reconfirm`, its line end
/// included. The longest form a user types is 60 digits with a space between
/// any two of them and a CRLF, 121 bytes; 256 leaves room for extra spaces of a
/// pasted number. Local input of this device, so the bound is a choice, not a
/// wire limit. An all-space line within it is walked once by
/// `SafetyNumber::matches_typed`.
pub const MAX_NUMBER_LINE_BYTES: usize = 256;

/// The safety number as the user typed it: text of at most
/// [`MAX_NUMBER_LINE_BYTES`] bytes with its one line end removed. It is checked
/// for nothing else here; the SDK compares it (`SafetyNumber::matches_typed`,
/// spec section 3.2), so a tab, a no-break space or a missing digit is a
/// mismatch there. No `Debug` and no `Display`: it cannot reach a log or an
/// output line through a format string.
pub struct TypedNumber(String);

impl TypedNumber {
    /// The typed text, for the SDK compare.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The number line of `verify` and `reconfirm`: `rest` is what standard input
/// holds after the password line (all of it when `--password-file` gives the
/// password). Exactly one line end, LF or CRLF, is removed when there is one,
/// and nothing else: no space, no tab, no second line end.
///
/// # Errors
/// [`InputError::NumberLineTooLong`] over [`MAX_NUMBER_LINE_BYTES`];
/// [`InputError::NumberLineNotOne`] for a second line end or any byte after
/// the first one; [`InputError::NumberNotText`] for bytes that are not UTF-8.
/// No error carries a byte of `rest`.
pub fn number_line(rest: &[u8]) -> Result<TypedNumber, InputError> {
    if rest.len() > MAX_NUMBER_LINE_BYTES {
        return Err(InputError::NumberLineTooLong);
    }
    let line = rest
        .strip_suffix(b"\r\n")
        .or_else(|| rest.strip_suffix(b"\n"))
        .unwrap_or(rest);
    if line.contains(&b'\n') {
        return Err(InputError::NumberLineNotOne);
    }
    let text = std::str::from_utf8(line).map_err(|_| InputError::NumberNotText)?;
    Ok(TypedNumber(text.to_owned()))
}

/// Reads the number line of `verify` and `reconfirm` from `source`, what is left
/// of standard input after the password line: at most one byte over
/// [`MAX_NUMBER_LINE_BYTES`], so a reader that never ends costs a bounded read,
/// then [`number_line`].
///
/// # Errors
/// [`InputError::Read`] when the read fails; the errors of [`number_line`].
pub fn read_number_line(source: impl Read) -> Result<TypedNumber, InputError> {
    let mut bytes = Vec::with_capacity(MAX_NUMBER_LINE_BYTES + 1);
    source
        .take(u64::try_from(MAX_NUMBER_LINE_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    number_line(&bytes)
}

/// Standard input of `verify` and `reconfirm` up to the number: the password
/// line when `password_first`, read alone, so the number line stays unread
/// until the command found the contact. A terminal is refused first: the
/// number would be shown as it is typed.
///
/// # Errors
/// [`InputError::NumberOnTerminal`] for a terminal; the errors of
/// [`read_password_line`].
pub fn read_password_input(
    source: &mut impl SecretLines,
    password_first: bool,
) -> Result<Input, InputError> {
    if source.is_terminal() {
        return Err(InputError::NumberOnTerminal);
    }
    password_line_input(source, password_first)
}

/// Standard input of `unlock`: the password line when `password_first`, read
/// alone, so the call returns as soon as that line is in and never waits for
/// the end of the input (it may never come). A terminal is refused first when
/// a password is to be read: it would be shown as it is typed.
///
/// # Errors
/// [`InputError::PasswordOnTerminal`] for a terminal that has to give the
/// password; the errors of [`read_password_line`].
pub fn read_password_only(
    source: &mut impl SecretLines,
    password_first: bool,
) -> Result<Input, InputError> {
    refuse_password_on_terminal(&*source, password_first)?;
    password_line_input(source, password_first)
}

/// The one rule that a password is not typed on a terminal that shows it: a
/// terminal that has to give the password (`password_first`) is refused.
///
/// # Errors
/// [`InputError::PasswordOnTerminal`].
fn refuse_password_on_terminal(
    source: &impl SecretLines,
    password_first: bool,
) -> Result<(), InputError> {
    if source.is_terminal() && password_first {
        Err(InputError::PasswordOnTerminal)
    } else {
        Ok(())
    }
}

/// The [`Input`] of the password line of `source` when `password_first`, and
/// of nothing otherwise; the message starts where the line ends.
fn password_line_input(
    source: &mut impl SecretLines,
    password_first: bool,
) -> Result<Input, InputError> {
    let all = if password_first {
        read_password_line(source, Echo::Hidden)?
    } else {
        Zeroizing::new(Vec::new())
    };
    let password_len = password_first.then_some(all.len());
    Ok(Input {
        message_start: all.len(),
        all,
        password_len,
    })
}

/// One line from `source`, at most `limit` bytes; `missing` is the error for an
/// input that ends before the newline.
fn read_secret_line(
    source: &mut impl SecretLines,
    echo: Echo,
    limit: usize,
    missing: InputError,
) -> Result<Zeroizing<Vec<u8>>, InputError> {
    let mut line = Zeroizing::new(Vec::with_capacity(limit + 1));
    match source.read_line(&mut line, limit, echo)? {
        LineEnd::Newline => Ok(line),
        LineEnd::TooLong => Err(InputError::TooLarge),
        LineEnd::EndOfInput => Err(missing),
    }
}

/// Why standard input could not be used.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// Reading failed.
    #[error("cannot read standard input")]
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
    /// More than the limit of a line, or of the whole input, arrived:
    /// [`MAX_INPUT_BYTES`] for the password line or the whole input,
    /// [`MAX_SEED_LINE_BYTES`] for the seed line.
    #[error(
        "standard input is larger than the limit of this field \
         ({MAX_INPUT_BYTES} bytes, or {MAX_SEED_LINE_BYTES} for the seed line)"
    )]
    TooLarge,
    /// `recover` found no newline after the seed.
    #[error("the recovery seed must be on a line of its own, after the password line")]
    NoSeedLine,
    /// The password is meant to be the first line of standard input, and there
    /// is no newline after it.
    #[error("standard input must start with the password line")]
    NoPasswordLine,
    /// Standard input of `verify` or `reconfirm` is a terminal, which would
    /// show the number and the password as they are typed.
    #[error(
        "standard input is a terminal, so the safety number would be shown as it is typed; \
         pipe the password line and the number line in, or the number line alone with \
         --password-file"
    )]
    NumberOnTerminal,
    /// The number line of `verify` or `reconfirm` is over
    /// [`MAX_NUMBER_LINE_BYTES`].
    #[error("the safety number line is longer than {MAX_NUMBER_LINE_BYTES} bytes")]
    NumberLineTooLong,
    /// Standard input holds more than one number line: a second line end, or
    /// bytes after the first one.
    #[error(
        "the safety number must be one line after the password line, with nothing after its \
         line end"
    )]
    NumberLineNotOne,
    /// The number line is not UTF-8 text.
    #[error("the safety number line is not text")]
    NumberNotText,
    /// The invitation was given as text on the command line, where it would show in the
    /// process list and the shell history. The text is never repeated.
    #[error(
        "an invitation is not given as an argument: save it to a file and give the path, or pipe \
         it in and give `-`"
    )]
    InvitationOnCommandLine,
    /// The file of the invitation could not be opened or read. Neither the path nor the
    /// operating-system error is repeated: a pasted invitation is not a path.
    #[error(
        "cannot read the invitation: give the path of a file that holds it, or `-` for standard input"
    )]
    InvitationUnreadable,
    /// The invitation is longer than [`MAX_INVITATION_TEXT_BYTES`].
    #[error("the invitation is longer than {MAX_INVITATION_TEXT_BYTES} bytes")]
    InvitationTooLarge,
}

/// Standard input of `send` and `receive`, split into an optional password
/// line and the message.
pub struct Input {
    all: Zeroizing<Vec<u8>>,
    /// Length of the password line, when standard input carries one. Forgotten
    /// by [`Input::wipe_password`].
    password_len: Option<usize>,
    /// Where the message starts in `all`: after the password line and its
    /// newline, or at the start when the password came from a file.
    message_start: usize,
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
    /// profile is open. Nothing else moves: the message stays where it is. A
    /// second call does nothing.
    pub fn wipe_password(&mut self) {
        if let Some(len) = self.password_len.take() {
            self.all[..len].zeroize();
        }
    }

    /// The message: everything after the password line's newline, or the whole
    /// input when the password came from a file. A line that looks like a seed
    /// is part of it, like any other.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.all[self.message_start..]
    }
}

/// Reads and splits the standard input `source`, after the check of a
/// terminal: a password on a terminal is refused. See [`read_input`] for the
/// split.
///
/// # Errors
/// [`InputError::PasswordOnTerminal`] for a password on a terminal, otherwise
/// the errors of [`read_input`].
pub fn read_stdin(
    source: impl Read + SecretLines,
    password_first: bool,
) -> Result<Input, InputError> {
    refuse_password_on_terminal(&source, password_first)?;
    read_input(source, password_first)
}

/// Reads and splits `reader` (standard input in production). With
/// `password_first` the first line is the password and the rest is the
/// message; without it everything is the message.
///
/// # Errors
/// [`InputError`] when the read fails, the input is too large or the password
/// line has no newline after it.
pub fn read_input(reader: impl Read, password_first: bool) -> Result<Input, InputError> {
    let mut all = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
    fill(reader, &mut all)?;
    if all.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    let password_len = if password_first {
        Some(line_len(&all, 0).ok_or(InputError::NoPasswordLine)?)
    } else {
        None
    };
    Ok(Input {
        all,
        password_len,
        message_start: password_len.map_or(0, |len| len + 1),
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
        let result = read_stdin(Scripted::terminal(b"the password\nmessage\n"), true);
        assert!(matches!(result, Err(InputError::PasswordOnTerminal)));
        let shown = InputError::PasswordOnTerminal.to_string();
        assert!(shown.contains("--password-file"), "{shown}");
    }

    #[test]
    fn a_message_on_a_terminal_is_read_when_the_password_comes_from_a_file() {
        let input = read_stdin(Scripted::terminal(b"message"), false).unwrap();
        assert_eq!(input.message(), b"message");
    }

    #[test]
    fn a_pipe_is_read_whole_with_the_password_first() {
        let input = read_stdin(Scripted::piped(b"the password\nmessage"), true).unwrap();
        assert_eq!(input.password(), Some(&b"the password"[..]));
        assert_eq!(input.message(), b"message");
    }

    #[test]
    fn without_a_password_line_the_whole_input_is_the_message() {
        let input = read_input(&b"line one\nline two"[..], false).unwrap();
        assert_eq!(input.password(), None);
        assert_eq!(input.message(), b"line one\nline two");
    }

    #[test]
    fn with_a_password_line_the_password_comes_first_then_the_message() {
        let input = read_input(&b"the password\nthe message"[..], true).unwrap();
        assert_eq!(input.password(), Some(&b"the password"[..]));
        assert_eq!(input.message(), b"the message");
    }

    #[test]
    fn a_line_shaped_like_a_seed_is_message_bytes_and_nothing_parses_it() {
        // 64 characters of [0-9a-z]: the shape of a recovery seed; no command
        // reads one from the input.
        let seed_shaped = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
        let text = format!("the password\n{seed_shaped}\nthe message");
        let input = read_input(text.as_bytes(), true).unwrap();
        assert_eq!(input.password(), Some(&b"the password"[..]));
        assert_eq!(
            input.message(),
            format!("{seed_shaped}\nthe message").as_bytes()
        );
    }

    #[test]
    fn a_password_line_may_be_empty_so_the_profile_can_refuse_it_with_its_own_error() {
        let input = read_input(&b"\nmessage\n"[..], true).unwrap();
        assert_eq!(input.password(), Some(&b""[..]));
        assert_eq!(input.message(), b"message\n");
    }

    #[test]
    fn a_password_line_without_a_newline_is_refused() {
        let result = read_input(&b"the password"[..], true);
        assert!(matches!(result, Err(InputError::NoPasswordLine)));
    }

    #[test]
    fn a_password_line_and_no_message_leaves_an_empty_message() {
        let input = read_input(&b"the password\n"[..], true).unwrap();
        assert_eq!(input.message(), b"");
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
    fn wiping_the_password_zeroes_its_bytes_and_leaves_the_message() {
        let mut input = read_input(&b"the password\nthe message"[..], true).unwrap();
        let address = input.all.as_ptr();

        input.wipe_password();

        assert_eq!(input.password(), None);
        assert_eq!(&input.all[..b"the password".len()], &[0; 12]);
        assert!(
            !input.all.windows(8).any(|window| window == b"password"),
            "a copy of the password is left in the buffer"
        );
        assert_eq!(
            input.message(),
            b"the message",
            "the message is read from where it was, also after the wipe"
        );
        assert_eq!(input.all.as_ptr(), address, "the buffer was not moved");
    }

    #[test]
    fn wiping_twice_or_without_a_password_changes_nothing() {
        let mut input = read_input(&b"the password\nm"[..], true).unwrap();
        input.wipe_password();
        input.wipe_password();
        assert_eq!(input.message(), b"m");

        let mut without = read_input(&b"m"[..], false).unwrap();
        without.wipe_password();
        assert_eq!(without.message(), b"m");
    }

    #[test]
    fn a_message_may_be_empty() {
        let input = read_input(&b""[..], false).unwrap();
        assert_eq!(input.message(), b"");
    }

    #[test]
    fn input_past_the_limit_is_refused() {
        let bytes = vec![b'x'; MAX_INPUT_BYTES + 1];
        assert!(matches!(
            read_input(&bytes[..], false),
            Err(InputError::TooLarge)
        ));
    }

    #[test]
    fn input_exactly_at_the_limit_is_accepted() {
        let bytes = vec![b'x'; MAX_INPUT_BYTES];
        assert!(read_input(&bytes[..], false).is_ok());
    }

    #[test]
    fn a_seed_line_leaves_the_rest_of_the_input_and_is_read_without_echo() {
        let mut input = Scripted::piped(b"seed words\nrest\n");
        let seed = read_seed_line(&mut input).unwrap();
        assert_eq!(seed.as_slice(), b"seed words");
        assert_eq!(input.rest(), b"rest\n");
        assert_eq!(input.echoes, [Echo::Hidden]);
    }

    #[test]
    fn a_seed_line_without_a_newline_is_refused_as_a_missing_seed() {
        let error = read_seed_line(&mut Scripted::piped(b"seed words"))
            .err()
            .unwrap();
        assert!(matches!(error, InputError::NoSeedLine));
    }

    #[test]
    fn a_seed_line_over_its_limit_is_refused_and_one_at_the_limit_is_kept() {
        let mut over = vec![b'x'; MAX_SEED_LINE_BYTES + 1];
        over.push(b'\n');
        let error = read_seed_line(&mut Scripted::piped(&over)).err().unwrap();
        assert!(matches!(error, InputError::TooLarge));

        let mut at = vec![b'x'; MAX_SEED_LINE_BYTES];
        at.push(b'\n');
        let line = read_seed_line(&mut Scripted::piped(&at)).unwrap();
        assert_eq!(line.len(), MAX_SEED_LINE_BYTES);
    }

    /// A reader of endless digits that counts the bytes it gave.
    struct Counted(usize);

    impl Read for Counted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            buffer.fill(b'1');
            self.0 += buffer.len();
            Ok(buffer.len())
        }
    }

    /// A number in the grouped form the CLI prints: 12 groups of 5 digits.
    const NUMBER: &str = "98765 43210 98765 43210 98765 43210 98765 43210 98765 43210 98765 43210";

    fn with_end(number: &str, end: &str) -> Vec<u8> {
        format!("{number}{end}").into_bytes()
    }

    #[test]
    fn a_number_line_keeps_one_lf_or_crlf_stripped() {
        for end in ["", "\n", "\r\n"] {
            let typed = number_line(&with_end(NUMBER, end)).unwrap();
            assert_eq!(typed.as_str(), NUMBER, "{end:?}");
        }
        // Nothing but that one line end is removed: a trailing space or a lone
        // carriage return stays, for the SDK compare to refuse or skip.
        let spaced = number_line(&with_end(NUMBER, " \n")).unwrap();
        assert_eq!(spaced.as_str(), format!("{NUMBER} "));
        let carriage = number_line(&with_end(NUMBER, "\r")).unwrap();
        assert_eq!(carriage.as_str(), format!("{NUMBER}\r"));
    }

    #[test]
    fn a_number_line_with_two_line_ends_is_refused() {
        for input in [
            with_end(NUMBER, "\n\n"),
            with_end(NUMBER, "\r\n\r\n"),
            with_end(NUMBER, "\n\r\n"),
            with_end(NUMBER, "\nmore"),
            with_end("\n", &format!("{NUMBER}\n")),
        ] {
            let refused = number_line(&input);
            assert!(
                matches!(refused, Err(InputError::NumberLineNotOne)),
                "{:?}",
                String::from_utf8_lossy(&input)
            );
        }
    }

    #[test]
    fn a_number_line_over_256_bytes_is_refused_and_an_endless_reader_returns() {
        let at_the_bound = with_end(&"1".repeat(MAX_NUMBER_LINE_BYTES - 2), "\r\n");
        assert_eq!(at_the_bound.len(), MAX_NUMBER_LINE_BYTES);
        assert!(number_line(&at_the_bound).is_ok());
        for over in [
            with_end(&"1".repeat(MAX_NUMBER_LINE_BYTES - 1), "\r\n"),
            "1".repeat(MAX_NUMBER_LINE_BYTES + 1).into_bytes(),
        ] {
            assert!(matches!(
                number_line(&over),
                Err(InputError::NumberLineTooLong)
            ));
        }
        // A reader that never ends stops one byte over the bound.
        assert!(matches!(
            read_number_line(std::io::repeat(b'1')),
            Err(InputError::NumberLineTooLong)
        ));
        let mut counted = Counted(0);
        let _ = read_number_line(&mut counted);
        assert_eq!(counted.0, MAX_NUMBER_LINE_BYTES + 1, "the read is bounded");
    }

    #[test]
    fn a_number_line_that_is_not_utf8_is_refused() {
        for input in [
            vec![0xFF, b'1', b'\n'],
            [NUMBER.as_bytes(), &[0xC3], b"\n"].concat(),
        ] {
            assert!(matches!(
                number_line(&input),
                Err(InputError::NumberNotText)
            ));
        }
    }

    #[test]
    fn the_password_line_is_read_alone_and_the_number_line_stays_for_later() {
        let mut input = Scripted::piped(b"the password\n12345\n");

        let read = read_password_input(&mut input, true).unwrap();

        assert_eq!(read.password(), Some(&b"the password"[..]));
        assert_eq!(read.message(), b"");
        assert_eq!(input.rest(), b"12345\n");
        let without = read_password_input(&mut Scripted::piped(b"12345\n"), false).unwrap();
        assert_eq!(without.password(), None);
    }

    #[test]
    fn a_terminal_is_refused_before_the_password_or_the_number_is_read() {
        for password_first in [true, false] {
            let mut terminal = Scripted::terminal(b"the password\n12345\n");

            let refused = read_password_input(&mut terminal, password_first);

            assert!(matches!(refused, Err(InputError::NumberOnTerminal)));
            assert_eq!(terminal.rest(), b"the password\n12345\n");
        }
    }

    #[test]
    fn a_refused_number_line_is_never_on_stdout_or_stderr() {
        // What a refusal prints is the line `pigeon-cli: <error>` on standard
        // error, and nothing on standard output; the typed number has no
        // `Display` and no `Debug`. No group of the input reaches the error.
        let long = format!("{NUMBER} {NUMBER} {NUMBER} {NUMBER}\n");
        for input in [
            long.into_bytes(),
            with_end(NUMBER, "\n\n"),
            [NUMBER.as_bytes(), &[0xFF], b"\n"].concat(),
        ] {
            let error = number_line(&input).err().unwrap();
            let printed = crate::commands::CommandError::Input(error);
            for shown in [printed.to_string(), format!("{printed:?}")] {
                assert!(!shown.contains("98765"), "{shown}");
                assert!(!shown.contains("43210"), "{shown}");
            }
        }
    }
}
