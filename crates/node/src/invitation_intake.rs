// SPDX-License-Identifier: AGPL-3.0-only
//! How the node takes a public invitation in: from an owner-only file or from the
//! standard input, read once at start, never from an argument, an environment variable or a
//! compose value.
//!
//! The text is read at most to the cap of the format, into a buffer that is
//! wiped on drop, and parsed whole by `pigeon_proto::invitation` (the canonical
//! form needs every field). The node keeps only the addresses of the entries;
//! the token, the expiry and the rest are dropped, and so wiped, before this
//! function returns. The node never stores, logs or uses the token, and no
//! error shows a byte of the text or of the path when the path is a
//! mistake.

use libp2p::Multiaddr;
use pigeon_crypto::clock::Clock;
use pigeon_platform::key_files::{
    OwnerOnlyReadError, StandardInputError, read_owner_only_bounded, read_standard_input_bounded,
};
use pigeon_proto::invitation::{Invitation, InvitationError, MAX_TEXT_BYTES};

use crate::{config::InvitationSource, millis::node_time_ms};

/// The scheme every invitation text starts with, matched in either case.
const SCHEME: &str = "pigeon://";

/// Why the invitation could not be taken in. No message holds a byte of the
/// invitation.
#[derive(Debug, thiserror::Error)]
pub enum IntakeError {
    /// The setting is not a path: it starts like an invitation, so the
    /// invitation itself was given where a path belongs. It is not shown.
    #[error(
        "--invitation-file takes the path of a file, or `-` for the standard input, never the \
         invitation itself"
    )]
    NotAPath,
    /// The file cannot be read, or is not owner-only.
    #[error("the invitation file cannot be read")]
    File(#[from] OwnerOnlyReadError),
    /// The standard input cannot be read.
    #[error("the invitation cannot be read from the standard input")]
    Standard(#[from] StandardInputError),
    /// What was read is not a valid invitation, or has expired.
    #[error("the invitation file does not hold a valid invitation")]
    Invalid(#[source] InvitationError),
}

/// The addresses of the invitation that `source` names, valid at the time of
/// `clock`. The token is dropped, and so wiped, before this returns.
///
/// # Errors
/// [`IntakeError`]: the setting is an invitation, the file is refused or too
/// large, the input cannot be read, or the text is not a valid, unexpired
/// invitation.
pub fn read_entries(
    source: &InvitationSource,
    clock: &dyn Clock,
) -> Result<Vec<Multiaddr>, IntakeError> {
    let text = match source {
        InvitationSource::File(path) => {
            if path.as_os_str().as_encoded_bytes().len() >= SCHEME.len()
                && path.as_os_str().as_encoded_bytes()[..SCHEME.len()]
                    .eq_ignore_ascii_case(SCHEME.as_bytes())
            {
                return Err(IntakeError::NotAPath);
            }
            read_owner_only_bounded(path, MAX_TEXT_BYTES)?
        }
        InvitationSource::Standard => read_standard_input_bounded(MAX_TEXT_BYTES)?,
    };
    let entries = entries_of(&text, node_time_ms(clock));
    // The text, which may hold the token, is wiped here and not at the end of
    // the caller's scope.
    drop(text);
    entries.map_err(IntakeError::Invalid)
}

/// The addresses of the invitation text `text`: it is parsed whole and every
/// other field is dropped at once.
fn entries_of(text: &[u8], now_ms: u64) -> Result<Vec<Multiaddr>, InvitationError> {
    let entries = Invitation::parse(text, now_ms)?.into_entries();
    entries
        .iter()
        .map(|entry| {
            Multiaddr::try_from(entry.as_ref().to_vec()).map_err(|_| InvitationError::Malformed)
        })
        .collect()
}

#[cfg(test)]
mod tests;
