// SPDX-License-Identifier: AGPL-3.0-only
//! The refusal of an invitation given as an argument or as a `PIGEON_` value.
//!
//! An invitation may hold an admission token, so it is read from a file or the
//! standard input and never given in a command line or an environment: it would
//! sit in the process table and in the logs of the host. The argument parser
//! echoes a value it cannot read, so this check runs before it and refuses the
//! start with a text that repeats nothing of the value.

use std::ffi::{OsStr, OsString};

use pigeon_proto::invitation::holds_invitation_prefix;

/// The prefix of the names of the environment variables of the node.
const VARIABLE_PREFIX: &str = "PIGEON_";

/// The flag and the variable that name the file of an invitation. Their parser
/// accepts any text and never echoes it, and the intake refuses a value that
/// holds an invitation with its own message, so this check leaves them to it.
const FILE_FLAG: &str = "--invitation-file";
const FILE_VARIABLE: &str = "PIGEON_INVITATION_FILE";

/// An argument or a `PIGEON_` value holds an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "an argument or a PIGEON_ value holds an invitation; give the path of the file that holds it \
     to --invitation-file, never the invitation"
)]
pub struct InvitationInInput;

/// Refuses when any of `arguments`, or the value of any of `variables` whose
/// name starts with `PIGEON_`, holds the invitation prefix in any letter case.
/// The value of `--invitation-file` and of `PIGEON_INVITATION_FILE` is left to
/// the intake of the invitation.
///
/// # Errors
///
/// [`InvitationInInput`], which names neither the value nor its place.
pub fn refuse_invitation_in_input(
    arguments: impl IntoIterator<Item = OsString>,
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<(), InvitationInInput> {
    let mut after_file_flag = false;
    let mut in_arguments = false;
    for argument in arguments {
        let is_file_value = std::mem::replace(&mut after_file_flag, argument == FILE_FLAG);
        let is_file_flag_with_value = argument
            .as_encoded_bytes()
            .starts_with(format!("{FILE_FLAG}=").as_bytes());
        if !is_file_value && !is_file_flag_with_value && holds(&argument) {
            in_arguments = true;
        }
    }
    let in_variables = variables
        .into_iter()
        .filter(|(name, _)| {
            name.as_encoded_bytes()
                .starts_with(VARIABLE_PREFIX.as_bytes())
                && name != FILE_VARIABLE
        })
        .any(|(_, value)| holds(&value));
    if in_arguments || in_variables {
        Err(InvitationInInput)
    } else {
        Ok(())
    }
}

fn holds(value: &OsStr) -> bool {
    holds_invitation_prefix(value.as_encoded_bytes())
}

#[cfg(test)]
mod tests;
