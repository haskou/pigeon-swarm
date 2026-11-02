// SPDX-License-Identifier: AGPL-3.0-only
//! Reading a secret line from the Windows console: unbuffered, without echo, into a buffer
//! the caller owns and this crate wipes (spec §3.4.4; the secret-bearing call of the
//! crate).
//!
//! # Why not `std::io::stdin()`
//!
//! `Stdin` keeps a buffer of the standard library that nothing can wipe, and it reads
//! bytes in the console's code page. `ConsoleInput::read` calls `ReadConsoleW`, which
//! returns UTF-16 code units, straight into a [`ConsoleLine`]: a fixed-size buffer that
//! the caller creates, that never reallocates (a reallocation would leave a copy of the
//! secret behind) and that zeroizes its whole storage when it is cleared, when a read
//! fails and when it is dropped. Turning the units into UTF-8 and the NFKC normalisation of
//! the password are the caller's, in code that is not `unsafe`.
//!
//! # Without echo
//!
//! [`Echo::Hidden`] puts the console input into raw mode for the life of the
//! `ConsoleInput`: no echo, no line editing (the caller edits the line itself, backspace
//! and `Ctrl-U`), and no processing of `Ctrl-C`, which arrives as the unit `0x03` so the
//! caller ends the read and the previous mode is put back. Without that, `Ctrl-C` would
//! end the process with the echo still off. The mode is restored when the
//! `ConsoleInput` is dropped, on every path including an unwinding panic.
//!
//! What this does **not** cover: a process that ends without running code (`TerminateProcess`,
//! a fail-fast abort, a power cut) while a hidden read is under way leaves the console with
//! echo off; `cmd.exe` and PowerShell restore their own mode for the next prompt. The
//! console host keeps its own copy of what is typed (its input queue and screen buffer);
//! that and a screen recorder are out of reach of any call.

use std::fmt;

use zeroize::{Zeroize as _, Zeroizing};

/// Whether the typed characters are shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    /// Leave the console mode as it is: the characters are shown.
    Shown,
    /// Raw mode without echo, for a secret.
    Hidden,
}

/// Why a console read failed. Carries no typed data, only the system's error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleError {
    /// Standard input is not a console (a pipe or a file): the caller reads it another way.
    NotAConsole,
    /// The buffer has no room left, so nothing was read.
    BufferFull,
    /// The system call failed with this `GetLastError` value.
    Os(u32),
}

impl fmt::Display for ConsoleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAConsole => formatter.write_str("standard input is not a console"),
            Self::BufferFull => formatter.write_str("the console buffer is full"),
            Self::Os(code) => write!(formatter, "console call failed with system error {code}"),
        }
    }
}

impl std::error::Error for ConsoleError {}

/// A fixed-capacity buffer of UTF-16 code units for one secret line.
///
/// It has no `Debug`, `Display`, `Clone` or `Serialize`, and its storage is a
/// `Zeroizing` box, so the allocation is wiped when the line is dropped. Its size is fixed
/// at creation, so it never moves the secret to a new allocation.
pub struct ConsoleLine {
    units: Zeroizing<Box<[u16]>>,
    length: usize,
}

impl ConsoleLine {
    /// An empty line with room for `capacity` code units.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            units: Zeroizing::new(vec![0_u16; capacity].into_boxed_slice()),
            length: 0,
        }
    }

    /// How many code units the line can hold.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.units.len()
    }

    /// How many code units are in the line.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Whether the line holds no code unit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The code units read so far.
    #[must_use]
    pub fn units(&self) -> &[u16] {
        &self.units[..self.length]
    }

    /// Wipes the whole storage and empties the line.
    pub fn clear(&mut self) {
        self.units.zeroize();
        self.length = 0;
    }

    /// Removes the last character and wipes it: both units when it is a surrogate pair.
    /// Returns whether there was one to remove.
    pub fn erase_last_character(&mut self) -> bool {
        let Some(last) = self.length.checked_sub(1) else {
            return false;
        };
        let pair = last.checked_sub(1).is_some_and(|before| {
            is_high_surrogate(self.units[before]) && is_low_surrogate(self.units[last])
        });
        let removed = if pair { 2 } else { 1 };
        let new_length = self.length - removed;
        self.units[new_length..self.length].zeroize();
        self.length = new_length;
        true
    }

    /// The free part of the buffer, all zero, for a read to fill. A reader that fills it
    /// reports the count to [`Self::commit`].
    pub fn spare_mut(&mut self) -> &mut [u16] {
        &mut self.units[self.length..]
    }

    /// Counts `count` more units of the spare part as read (at most the spare room).
    pub fn commit(&mut self, count: usize) {
        self.length = self.length.saturating_add(count).min(self.units.len());
    }
}

fn is_high_surrogate(unit: u16) -> bool {
    (0xD800..0xDC00).contains(&unit)
}

fn is_low_surrogate(unit: u16) -> bool {
    (0xDC00..0xE000).contains(&unit)
}

#[cfg(windows)]
pub use crate::sys::console::ConsoleInput;

#[cfg(test)]
mod tests;
