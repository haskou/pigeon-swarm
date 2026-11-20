// SPDX-License-Identifier: AGPL-3.0-only
//! The answer to the question of `revoke-device` (holder SL-PS1266-HOLD item
//! 1g): one line, at most [`MAX_ANSWER_BYTES`] bytes, one line feed or
//! carriage return and line feed stripped, exactly `yes`. Anything else, the
//! end of input and a line over the bound are one refusal, and the password is
//! never read after it.

use std::io::{self, Read};

use crate::commands::CommandError;

/// Most bytes of the answer line, its line end excluded. Local input of this
/// device, so the bound is a choice (holder item 1g), not a wire limit.
pub(in crate::commands) const MAX_ANSWER_BYTES: usize = 64;

/// Reads one line from `reader`, one byte at a time so that nothing after the
/// line is consumed, and checks it is exactly `yes`. The read stops at the
/// bound without waiting for a line end.
///
/// # Errors
/// [`CommandError::NotConfirmed`] for every answer that is not `yes`, for the
/// end of input and for a line over the bound; [`CommandError::Terminal`] when
/// the read fails.
pub(in crate::commands) fn confirmed(reader: &mut impl Read) -> Result<(), CommandError> {
    // One byte of room for the carriage return of a CRLF line end.
    let room = MAX_ANSWER_BYTES + 1;
    let mut line = Vec::with_capacity(room);
    let mut byte = [0_u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => return Err(CommandError::NotConfirmed),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(CommandError::Terminal(error)),
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() >= room {
            return Err(CommandError::NotConfirmed);
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line == b"yes" {
        Ok(())
    } else {
        Err(CommandError::NotConfirmed)
    }
}
