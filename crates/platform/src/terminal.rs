// SPDX-License-Identifier: AGPL-3.0-only
//! Reading secret lines from standard input: unbuffered, and without echo on a
//! terminal (PS-408).
//!
//! # Why not `std::io::stdin()`
//!
//! `Stdin` is a `BufReader`: every line read through it passes through, and
//! stays in, a buffer of the standard library that nothing can wipe. This
//! module reads a duplicate of the standard input descriptor straight with
//! `read(2)`, one byte at a time, into a buffer that the caller owns and wipes.
//! One byte at a time also means that nothing past the end of the line is
//! consumed, so the next read (the seed question after the password) sees it.
//! The program must not read standard input through `std::io::stdin()`
//! afterwards: it would not see bytes this module consumed, and the buffer of
//! `Stdin` is the copy this module exists to avoid.
//!
//! # Without echo
//!
//! [`Echo::Hidden`] on a terminal switches it, for the length of one line, to
//! non-canonical mode with echo, signals and line editing turned off. The
//! module edits the line itself (backspace, `Ctrl-U`), and `Ctrl-C` ends the
//! read with [`TerminalError::Cancelled`] instead of killing the process: that
//! is how the previous terminal state is put back on a cancel (an `ISIG`
//! signal would end the process with the echo still off). The state is also put
//! back when the read fails and when the code unwinds from a panic.
//!
//! What this does **not** cover: a signal that ends the process without
//! running code (`SIGKILL`, `SIGTERM`, `SIGHUP` from outside, an abort, a power
//! cut) while a hidden read is under way leaves the terminal with echo off;
//! the shell normally resets it for the next prompt, and `stty sane` does it by
//! hand. The kernel's own terminal buffer, and whatever the terminal emulator
//! keeps (scrollback, a screen recorder), are out of reach too.
//!
//! # Platforms
//!
//! Unix does all of it, through the safe termios wrapper of `rustix`. Windows
//! reads unbuffered, but turning the console echo off needs a Win32 call
//! (`SetConsoleMode`, `unsafe`) through a safe wrapper that this workspace does
//! not have, so [`Echo::Hidden`] on a Windows console fails with
//! [`TerminalError::HiddenInputUnsupported`] instead of showing the secret. That
//! code path is compiled by no check of this repository (the toolchain image
//! has no Windows target). Every other target, including `wasm32`, has no
//! standard input to read: [`UnbufferedStdin::new`] fails.

use std::{
    fs::File,
    io::{self, IsTerminal as _, Read},
};

use zeroize::{Zeroize as _, Zeroizing};

mod echo;
#[cfg(test)]
mod tests;

/// Ctrl-C: cancel a hidden read.
const CANCEL: u8 = 0x03;
/// Ctrl-D: end of input, when the line is empty.
const END_OF_TRANSMISSION: u8 = 0x04;
/// Backspace.
const BACKSPACE: u8 = 0x08;
/// Ctrl-U: erase the whole line.
const ERASE_LINE: u8 = 0x15;
/// Delete, which most terminals send for the Backspace key.
const DELETE: u8 = 0x7f;
/// The bits that mark a UTF-8 continuation byte (`10xxxxxx`).
const CONTINUATION_MASK: u8 = 0xC0;
/// The value of the masked bits of a UTF-8 continuation byte.
const CONTINUATION_BITS: u8 = 0x80;

/// Whether what the user types is shown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Echo {
    /// Leave the terminal as it is.
    Shown,
    /// Turn the echo of a terminal off for the read. When the input is not a
    /// terminal this is the same as [`Echo::Shown`]: nothing is echoed there.
    Hidden,
}

/// How a line ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LineEnd {
    /// A newline ended it. The newline is not in the line.
    Newline,
    /// The input ended before a newline. The line holds what came before.
    EndOfInput,
    /// The line was longer than the limit. It was read to its end, so the rest
    /// of it is not left for the next read, and the line was cleared.
    TooLong,
}

/// Why a line could not be read.
#[derive(Debug, thiserror::Error)]
pub enum TerminalError {
    /// The read or the terminal call failed.
    #[error("cannot read the input: {0}")]
    Io(#[from] io::Error),
    /// The user pressed Ctrl-C at a hidden prompt.
    #[error("the input was cancelled")]
    Cancelled,
    /// The input is a terminal whose echo this platform cannot turn off.
    #[error("this platform cannot turn the echo of the terminal off")]
    HiddenInputUnsupported,
}

/// The port that gives secret lines to the program: `read_line` reads one,
/// into a buffer the caller owns and wipes.
pub trait SecretLines {
    /// Whether the input is a terminal, where a person types and sees.
    fn is_terminal(&self) -> bool;

    /// Appends the next line to `line`, without its newline, at most `max_len`
    /// bytes. The caller reserves `max_len` bytes in `line` first, so the
    /// buffer never moves while it holds a secret. On a terminal with
    /// [`Echo::Hidden`] the typed text is not shown.
    ///
    /// # Errors
    /// [`TerminalError`] when the read fails, the user cancels, or the echo
    /// cannot be turned off.
    fn read_line(
        &mut self,
        line: &mut Vec<u8>,
        max_len: usize,
        echo: Echo,
    ) -> Result<LineEnd, TerminalError>;
}

/// Standard input read directly from its descriptor, with no buffer of ours or
/// of `std` in between. It is the production [`SecretLines`].
#[derive(Debug)]
pub struct UnbufferedStdin {
    file: File,
}

impl UnbufferedStdin {
    /// Duplicates the standard input descriptor. Closing this value does not
    /// close standard input.
    ///
    /// # Errors
    /// The descriptor cannot be duplicated, or the target has no standard
    /// input.
    pub fn new() -> io::Result<Self> {
        echo::duplicate_stdin().map(Self::from_file)
    }

    /// Reads from `file` instead of standard input (a pseudo-terminal in the
    /// tests, a file, a pipe).
    #[must_use]
    pub fn from_file(file: File) -> Self {
        Self { file }
    }
}

impl Read for UnbufferedStdin {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

impl SecretLines for UnbufferedStdin {
    fn is_terminal(&self) -> bool {
        self.file.is_terminal()
    }

    fn read_line(
        &mut self,
        line: &mut Vec<u8>,
        max_len: usize,
        echo: Echo,
    ) -> Result<LineEnd, TerminalError> {
        if echo == Echo::Hidden && self.is_terminal() {
            let guard = echo::EchoOff::enter(&self.file)?;
            let outcome = read_line_from(&mut &self.file, line, max_len, Mode::Typed);
            // The read's own failure comes first; the guard puts the terminal
            // back when it drops, even if this call fails too.
            let restored = guard.restore();
            let end = outcome?;
            restored?;
            return Ok(end);
        }
        read_line_from(&mut self.file, line, max_len, Mode::Plain)
    }
}

/// How the bytes of a line are read.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    /// Every byte is text; only a newline ends the line.
    Plain,
    /// The terminal does no line editing, so backspace, Ctrl-U, Ctrl-D, a
    /// carriage return and Ctrl-C are handled here.
    Typed,
}

/// Reads one byte; `None` at the end of input. A read that a signal
/// interrupted is retried.
fn next_byte(reader: &mut impl Read, slot: &mut [u8; 1]) -> io::Result<Option<u8>> {
    loop {
        match reader.read(slot) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(slot[0])),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Removes the last character: its continuation bytes and its lead byte.
fn erase_last_character(line: &mut Vec<u8>) {
    while let Some(last) = line.last_mut() {
        let continuation = *last & CONTINUATION_MASK == CONTINUATION_BITS;
        // Wipe the byte in place before `pop` forgets it.
        last.zeroize();
        line.pop();
        if !continuation {
            break;
        }
    }
}

/// Reads one line from `reader`, byte by byte (see the module documentation).
/// The bytes are appended to `line` only while it holds less than `max_len`;
/// the rest of the line is read and dropped.
fn read_line_from(
    reader: &mut impl Read,
    line: &mut Vec<u8>,
    max_len: usize,
    mode: Mode,
) -> Result<LineEnd, TerminalError> {
    if line.is_empty() {
        line.reserve_exact(max_len);
    }
    let mut slot = Zeroizing::new([0_u8; 1]);
    let mut too_long = false;
    let end = loop {
        let Some(byte) = next_byte(reader, &mut slot)? else {
            break LineEnd::EndOfInput;
        };
        match (mode, byte) {
            (_, b'\n') | (Mode::Typed, b'\r') => break LineEnd::Newline,
            (Mode::Typed, CANCEL) => {
                line.zeroize();
                return Err(TerminalError::Cancelled);
            }
            (Mode::Typed, END_OF_TRANSMISSION) if line.is_empty() && !too_long => {
                break LineEnd::EndOfInput;
            }
            (Mode::Typed, END_OF_TRANSMISSION) => {}
            (Mode::Typed, BACKSPACE | DELETE) => erase_last_character(line),
            (Mode::Typed, ERASE_LINE) => line.zeroize(),
            _ if line.len() < max_len => line.push(byte),
            _ => too_long = true,
        }
    };
    if too_long {
        line.zeroize();
        return Ok(LineEnd::TooLong);
    }
    Ok(end)
}
