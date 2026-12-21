// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded read of the standard input for a command that takes a bearer
//! secret from a pipe (a public invitation with its admission token).
//!
//! The read goes through [`UnbufferedStdin`], the one reader of descriptor 0 that
//! the terminal module holds, so no buffer of the standard library keeps a copy
//! that is never wiped, and it fills one buffer that is wiped on drop and
//! allocated once at the cap plus one byte: the extra byte shows an input over
//! the cap without reading on.

use std::io;

use zeroize::Zeroizing;

use crate::terminal::UnbufferedStdin;

/// Why the standard input could not be read by [`read_standard_input_bounded`].
#[derive(Debug, thiserror::Error)]
pub enum StandardInputError {
    /// The input is longer than the cap; nothing past one byte over it was read.
    #[error("the standard input is longer than the {cap} bytes that are read from it")]
    TooLarge {
        /// The cap of the caller.
        cap: usize,
    },
    /// The standard input could not be read.
    #[error("cannot read the standard input")]
    Read(#[source] io::Error),
}

/// Reads the standard input to its end, at most `cap` bytes, into a buffer that
/// is wiped on drop.
///
/// # Errors
///
/// [`StandardInputError::TooLarge`] when the input holds more than `cap`
/// bytes, and [`StandardInputError::Read`] when it cannot be read or the target
/// has no standard input.
pub fn read_standard_input_bounded(cap: usize) -> Result<Zeroizing<Vec<u8>>, StandardInputError> {
    let stdin = UnbufferedStdin::new().map_err(StandardInputError::Read)?;
    read_bounded_from(stdin, cap)
}

/// Fills a wiped buffer from `reader` until its end or `cap` plus one bytes.
fn read_bounded_from(
    mut reader: impl io::Read,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, StandardInputError> {
    let mut buffer = Zeroizing::new(vec![0_u8; cap.saturating_add(1)]);
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(StandardInputError::Read(error)),
        }
    }
    if filled > cap {
        return Err(StandardInputError::TooLarge { cap });
    }
    buffer.truncate(filled);
    Ok(buffer)
}

#[cfg(test)]
mod tests;
