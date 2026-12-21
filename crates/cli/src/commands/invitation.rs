// SPDX-License-Identifier: AGPL-3.0-only
//! `accept-invitation`: keeps the admission token of a public invitation in the profile.

use std::io::{Read, Write};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::Profile;

use super::{CommandError, network};
use crate::{
    args::AcceptInvitationArgs,
    input::invitation::{self, Source},
};

/// What the command says when the token is kept.
const ACCEPTED: &str = "invitation accepted";
/// What it adds for an invitation that came from a file: the file still holds the token.
const DELETE_THE_FILE: &str = "the file still holds the token: delete it";

/// `accept-invitation`: reads the invitation from `source` (`stdin` is read only for
/// [`Source::Stdin`]), up to the cap of its text, and keeps its admission token in `profile` for
/// the network of `args`. No node is contacted. `output` gets [`ACCEPTED`], and for a file the
/// line that tells the user to delete it. Nothing of the text, the token or the path is written
/// anywhere, not even by a failure.
///
/// # Errors
/// [`CommandError::InvalidNetwork`] for a network id that is not 1 to 255 bytes;
/// [`CommandError::Input`] when the invitation cannot be read or is over the cap;
/// [`CommandError::Sdk`] for an invitation the SDK refuses (not a valid invitation, without a
/// token) or a store that fails; [`CommandError::Output`] when the output cannot be written.
pub fn accept_invitation(
    args: &AcceptInvitationArgs,
    source: &Source<'_>,
    profile: &Profile,
    stdin: impl Read,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let network = network(&args.network.0)?;
    let text = invitation::read(source, stdin)?;
    profile.keep_admission_token(&network, &text, &SystemClock)?;
    tracing::info!("invitation accepted");
    writeln!(output, "{ACCEPTED}").map_err(CommandError::Output)?;
    if matches!(source, Source::File(_)) {
        writeln!(output, "{DELETE_THE_FILE}").map_err(CommandError::Output)?;
    }
    Ok(())
}
