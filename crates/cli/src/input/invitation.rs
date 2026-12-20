// SPDX-License-Identifier: AGPL-3.0-only
//! The invitation of `accept-invitation`. Its text holds the admission token, so it never comes
//! from the command line: an element of the command line that holds the invitation prefix, in
//! any case, is refused before the line is parsed and before any file is looked at, and no error
//! repeats the value. It comes from a
//! file, or from standard input with `-`, and is read up to one byte over the cap of the text
//! ([`MAX_INVITATION_TEXT_BYTES`]) into a buffer that is wiped when dropped, so an input that never
//! ends costs a bounded read.

use std::{ffi::OsStr, fs::File, io::Read, path::Path};

use pigeon_sdk::MAX_INVITATION_TEXT_BYTES;
use zeroize::Zeroizing;

use super::{InputError, fill_up_to};

/// The start of every invitation, compared without regard to case.
const PREFIX: &[u8] = b"pigeon://invite/";

/// Capacity reserved up front: the cap plus the one byte that shows the input is too large.
const CAPACITY: usize = MAX_INVITATION_TEXT_BYTES + 1;

/// Where the invitation is read from.
#[derive(Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// Standard input, after the password line when the password is on it.
    Stdin,
    /// The file at this path.
    File(&'a Path),
}

/// The one rule that an invitation is never an argument: no element of the command line holds
/// the invitation prefix, in any case. It is asked for the whole command line before the line is
/// parsed, because a refusal of the parser repeats the value it refuses. The value is not looked
/// at as a path, and the error does not repeat it.
///
/// # Errors
/// [`InputError::InvitationOnCommandLine`].
pub fn refuse_text_in<A: AsRef<OsStr>>(
    arguments: impl IntoIterator<Item = A>,
) -> Result<(), InputError> {
    let holds_prefix = |argument: A| {
        argument
            .as_ref()
            .as_encoded_bytes()
            .windows(PREFIX.len())
            .any(|window| window.eq_ignore_ascii_case(PREFIX))
    };
    if arguments.into_iter().any(holds_prefix) {
        Err(InputError::InvitationOnCommandLine)
    } else {
        Ok(())
    }
}

/// The source the argument of the command line names: `-` for standard input, any other value
/// for a file path.
#[must_use]
pub fn source_of(argument: &Path) -> Source<'_> {
    if argument.as_os_str().as_encoded_bytes() == b"-" {
        Source::Stdin
    } else {
        Source::File(argument)
    }
}

/// The invitation text from `source`; `stdin` is read only for [`Source::Stdin`]. At most
/// [`MAX_INVITATION_TEXT_BYTES`] bytes are accepted, a line end included.
///
/// # Errors
/// [`InputError::InvitationUnreadable`] when the file cannot be opened or read;
/// [`InputError::Read`] when standard input cannot be read;
/// [`InputError::InvitationTooLarge`] over the cap. No error carries a byte of the input or the
/// path.
pub fn read(source: &Source<'_>, stdin: impl Read) -> Result<Zeroizing<Vec<u8>>, InputError> {
    let mut text = Zeroizing::new(Vec::with_capacity(CAPACITY));
    match source {
        Source::Stdin => fill_up_to(stdin, &mut text, CAPACITY)?,
        Source::File(path) => {
            let file = File::open(path).map_err(|_| InputError::InvitationUnreadable)?;
            fill_up_to(file, &mut text, CAPACITY).map_err(|_| InputError::InvitationUnreadable)?;
        }
    }
    if text.len() > MAX_INVITATION_TEXT_BYTES {
        return Err(InputError::InvitationTooLarge);
    }
    Ok(text)
}

#[cfg(test)]
mod tests;
