// SPDX-License-Identifier: AGPL-3.0-only
//! The removed and the added devices of a contact that the user has not seen: the lines `receive`
//! prints about the account that sent the message, and `contact-devices`, which prints the lines of
//! one account and ends one when the user gives its kind and its printed number. Printing ends
//! nothing.
//!
//! `contact-devices` is local: no node is asked and nothing is sent.

use std::io::Write;

use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::{
    AccountId, ContactDeviceChange, ContactDeviceChangeKind, Profile, error::SdkError,
};

use super::CommandError;
use crate::args::{ContactDevicesArgs, GOT_IT_ADDED, GOT_IT_REMOVED, SeenChange};

/// The line `receive` writes when the changes of the sender could not be read: silence would say
/// that there is none.
const UNREADABLE_WARNING: &str = "warning: the changes of the devices of this account could not \
     be read, so whether one was added or removed is not known";

/// `contact-devices`: the lines about the contact `--account`, or, with `--got-it` and `--count`,
/// the end of the line of that kind. The account is looked up in the profile, never believed.
///
/// # Errors
/// [`CommandError::NoContactOfAccount`] when the profile holds no contact of the account;
/// [`CommandError::NoContactDeviceChange`] when there is no line of the kind and
/// [`CommandError::OtherContactDeviceCount`] when it counts another number (nothing changes in
/// both cases); the errors of the profile and of the output.
pub fn contact_devices(
    args: &ContactDevicesArgs,
    profile: &Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let account = profile
        .held_account_of_claim(&args.account.0)?
        .ok_or(CommandError::NoContactOfAccount)?;
    let changes = profile.contact_device_changes(account)?;
    let text = match args.got_it {
        Some(seen) => end_line(profile, changes, seen)?,
        None if changes.is_empty() => vec!["no device change to see".to_owned()],
        None => lines(&account, &changes),
    };
    for line in text {
        writeln!(output, "{line}").map_err(CommandError::Output)?;
    }
    Ok(())
}

/// Ends the line of `changes` that `seen` names, only when it counts the number the user gave,
/// and returns what the command prints.
fn end_line(
    profile: &Profile,
    changes: Vec<ContactDeviceChange>,
    seen: SeenChange,
) -> Result<Vec<String>, CommandError> {
    let change = changes
        .into_iter()
        .find(|change| change.kind() == seen.kind)
        .ok_or(CommandError::NoContactDeviceChange)?;
    let stored = change.count();
    if stored != seen.count {
        return Err(CommandError::OtherContactDeviceCount { stored });
    }
    profile.acknowledge_contact_device_change(change)?;
    tracing::info!("contact device change seen");
    Ok(word(seen.kind)
        .map(|word| format!("seen: {}", counted(word, stored)))
        .into_iter()
        .collect())
}

/// The lines about `account` that `receive` prints beside a message of it, or the one that says
/// they could not be read. A message is never refused for them.
pub(super) fn unseen_lines(profile: &Profile, account: &AccountId) -> Vec<String> {
    lines_or_warning(account, profile.contact_device_changes(*account))
}

/// The lines of `read`, or [`UNREADABLE_WARNING`] for a read that failed.
fn lines_or_warning(
    account: &AccountId,
    read: Result<Vec<ContactDeviceChange>, SdkError>,
) -> Vec<String> {
    match read {
        Ok(changes) => lines(account, &changes),
        Err(error) => {
            tracing::warn!(
                error = %chain_text(&error),
                "the device changes of a contact could not be read"
            );
            vec![UNREADABLE_WARNING.to_owned()]
        }
    }
}

/// One line for each change of `account`: what happened, how many devices, and the command that
/// ends the line.
fn lines(account: &AccountId, changes: &[ContactDeviceChange]) -> Vec<String> {
    let account = pigeon_sdk::lowercase_hex(account.as_bytes());
    changes
        .iter()
        .filter_map(|change| {
            let word = word(change.kind());
            if word.is_none() {
                tracing::warn!("the profile listed a device change this build cannot show");
            }
            Some(line(&account, word?, change.count()))
        })
        .collect()
}

/// What `--got-it` and the lines call `kind`, or none for a kind this build does not know.
const fn word(kind: ContactDeviceChangeKind) -> Option<&'static str> {
    match kind {
        ContactDeviceChangeKind::Removed => Some(GOT_IT_REMOVED),
        ContactDeviceChangeKind::Added => Some(GOT_IT_ADDED),
        _ => None,
    }
}

/// The line for `count` devices of the account written as `account`, of the kind `word`.
fn line(account: &str, word: &str, count: u32) -> String {
    format!(
        "contact-device notice: account {account}: {}. To mark it as seen: pigeon-cli \
         contact-devices --profile <PROFILE> --account {account} --got-it {word} --count {count}",
        counted(word, count)
    )
}

/// How many devices of the kind `word`.
fn counted(word: &str, count: u32) -> String {
    match count {
        1 => format!("1 device {word}"),
        count => format!("{count} devices {word}"),
    }
}

#[cfg(test)]
mod tests;
