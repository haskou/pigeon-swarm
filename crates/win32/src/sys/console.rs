// SPDX-License-Identifier: AGPL-3.0-only
//! `ConsoleInput` on Windows: `ReadConsoleW` into a [`ConsoleLine`], with the console mode
//! switched for the life of the value. What it does and does not cover is in
//! [`crate::console`].

use core::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INVALID_HANDLE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode, GetStdHandle,
    ReadConsoleW, STD_INPUT_HANDLE, SetConsoleMode,
};

use super::wide::last_error_code;
use crate::console::{ConsoleError, ConsoleLine, Echo};

/// The mode bits [`Echo::Hidden`] clears: echo, line editing and the processing of `Ctrl-C`.
const HIDDEN_CLEARED: u32 = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;

/// The standard input of the process, which is a console, with its mode set for one kind of
/// read. It has no `Debug` and no `Display`, and restores the previous mode when dropped.
pub struct ConsoleInput {
    handle: HANDLE,
    original_mode: u32,
    restore_on_drop: bool,
}

impl ConsoleInput {
    /// Takes the console behind standard input and, for [`Echo::Hidden`], puts it into raw
    /// mode without echo until the value is dropped.
    ///
    /// # Errors
    /// [`ConsoleError::NotAConsole`] when standard input is a pipe, a file or closed (the
    /// caller reads it another way); [`ConsoleError::Os`] when the mode cannot be read or set.
    pub fn open(echo: Echo) -> Result<Self, ConsoleError> {
        // SAFETY: `GetStdHandle` takes a constant and returns the handle of the process or a
        // sentinel; it dereferences nothing.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(ConsoleError::NotAConsole);
        }
        let mut original_mode = 0_u32;
        // SAFETY: `handle` is the process's standard input handle and `original_mode` is a
        // live `u32` that the call writes.
        let read = unsafe { GetConsoleMode(handle, &raw mut original_mode) };
        if read == 0 {
            return Err(match last_error_code() {
                ERROR_INVALID_HANDLE => ConsoleError::NotAConsole,
                code => ConsoleError::Os(code),
            });
        }
        let mut input = Self {
            handle,
            original_mode,
            restore_on_drop: false,
        };
        if echo == Echo::Hidden {
            input.set_mode(original_mode & !HIDDEN_CLEARED)?;
            input.restore_on_drop = true;
        }
        Ok(input)
    }

    /// Reads what is available into the free part of `line` (at least one code unit, up to
    /// its room) and returns how many units were added; `0` means the input ended.
    ///
    /// In [`Echo::Hidden`] mode the units arrive one keystroke at a time, `\r` for Enter and
    /// `0x03` for `Ctrl-C`; the caller edits the line and decides when it is complete.
    /// When the call fails the whole `line` is wiped before the error is returned.
    ///
    /// # Errors
    /// [`ConsoleError::BufferFull`] when `line` has no room (nothing is read or wiped);
    /// [`ConsoleError::Os`] when `ReadConsoleW` fails.
    pub fn read(&mut self, line: &mut ConsoleLine) -> Result<usize, ConsoleError> {
        let spare = line.spare_mut();
        let spare_len = spare.len();
        if spare_len == 0 {
            return Err(ConsoleError::BufferFull);
        }
        let room = u32::try_from(spare_len).unwrap_or(u32::MAX);
        let mut read = 0_u32;
        // SAFETY: `spare` is a live, writable `[u16]` of at least `room` units, `read` is a
        // live `u32`, and the null control pointer asks for no special handling.
        let succeeded = unsafe {
            ReadConsoleW(
                self.handle,
                spare.as_mut_ptr().cast::<c_void>(),
                room,
                &raw mut read,
                ptr::null(),
            )
        };
        if succeeded == 0 {
            let code = last_error_code();
            line.clear();
            return Err(ConsoleError::Os(code));
        }
        let count = usize::try_from(read).map_or(0, |count| count.min(spare_len));
        line.commit(count);
        Ok(count)
    }

    fn set_mode(&mut self, mode: u32) -> Result<(), ConsoleError> {
        // SAFETY: `self.handle` is the standard input handle that `GetConsoleMode` accepted
        // and `mode` is a plain bit set.
        let set = unsafe { SetConsoleMode(self.handle, mode) };
        if set == 0 {
            Err(ConsoleError::Os(last_error_code()))
        } else {
            Ok(())
        }
    }
}

impl Drop for ConsoleInput {
    /// Puts the console mode back. A failure cannot be reported from here and leaves the
    /// echo as it was set; `cmd.exe` and PowerShell reset their own mode at the next prompt.
    fn drop(&mut self) {
        if self.restore_on_drop {
            let _ = self.set_mode(self.original_mode);
        }
    }
}
