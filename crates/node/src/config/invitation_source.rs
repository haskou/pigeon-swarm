// SPDX-License-Identifier: AGPL-3.0-only
//! `--invitation-file`: where a node reads the public invitation it starts
//! from. The setting is a path (or `-` for the standard input), never the
//! invitation: the invitation may hold an admission token, and a token must not
//! sit in the arguments or the environment of a process.

use std::path::PathBuf;

use clap::{Arg, ArgMatches, ValueHint};

use super::builder::{ExtractError, option, optional};

/// The identifier of the argument, which is the name of the field it fills.
const ID: &str = "invitation_file";

/// What `--invitation-file` names the invitation by.
const STANDARD_INPUT: &str = "-";

/// Where the node reads its invitation from, once, at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvitationSource {
    /// The file at this path, which must be owner-only.
    File(PathBuf),
    /// The standard input, read to its end.
    Standard,
}

/// The `--invitation-file` argument.
pub(super) fn argument() -> Arg {
    option(
        ID,
        "invitation-file",
        "INVITATION_FILE",
        "PIGEON_INVITATION_FILE",
        "File that holds a public invitation made by `pigeon-node invitation create`, or `-` for \
         the standard input, read once at start: the node keeps the addresses and drops the rest. \
         A path, never the invitation itself; the file must be owner-only (mode 0600)",
    )
    .value_parser(parse)
    .value_hint(ValueHint::AnyPath)
}

/// The setting, when it is given.
pub(super) fn from_matches(
    matches: &mut ArgMatches,
) -> Result<Option<InvitationSource>, ExtractError> {
    optional::<InvitationSource>(matches, ID)
}

/// Reads the value as a path. It accepts any text but an empty one, so that
/// the argument parser never echoes a value that was an invitation by mistake;
/// the intake refuses such a value without showing it.
fn parse(text: &str) -> Result<InvitationSource, &'static str> {
    if text.is_empty() {
        Err("the path is empty")
    } else if text == STANDARD_INPUT {
        Ok(InvitationSource::Standard)
    } else {
        Ok(InvitationSource::File(PathBuf::from(text)))
    }
}

#[cfg(test)]
mod tests;
