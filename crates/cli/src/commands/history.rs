// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that bound the local chat history, `delete-history` and
//! `history-retention`, and the line that tells a user whose send was refused
//! for a full history which of them frees room (ADR 0028 section 2.10).
//!
//! Both are local: no node is asked and nothing is sent.

use std::{error::Error, io::Write};

use pigeon_sdk::{Profile, RetentionSetting, error::SdkError, profile::HistoryWriteError};

use super::{CommandError, read_card};
use crate::args::{DeleteHistoryArgs, HistoryRetentionArgs};

/// The line after a send refused for a full conversation: the command that makes room.
/// `<PROFILE>` and `<CARD>` stand for the path and the card the user gave, as in the other
/// lines that name a command.
const CONVERSATION_FULL_TEXT: &str = "to make room: pigeon-cli delete-history --profile \
    <PROFILE> --to <CARD> deletes the whole conversation, its queued copies included, and \
    frees all its room";

/// The line after a send refused for a full history: both ways to make room, and that the
/// second frees room only where a conversation holds more rows than its count.
const PROFILE_FULL_TEXT: &str = "to make room: pigeon-cli delete-history --profile <PROFILE> \
    --to <CARD> deletes the whole conversation with a contact and frees its room; pigeon-cli \
    history-retention --profile <PROFILE> --keep <ROWS> deletes the oldest rows of every \
    conversation, but frees room only in a conversation that holds more rows than that count";

/// `delete-history`: the conversation with the contact the profile holds for the account of
/// `--to` is deleted, with the queued copies that carry its texts, and `output` gets the line
/// `history deleted: account <hex>`. The contact, its trust state and the other conversations
/// stay. The contact is looked up in the profile; the card is a claim and no node is asked.
///
/// # Errors
/// [`CommandError::NotAContact`] when the profile holds no contact of the account of the card
/// (nothing is deleted); the errors of the card, of the profile and of the output.
pub fn delete_history(
    args: &DeleteHistoryArgs,
    profile: &Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    let card = read_card(&args.to)?;
    let account = profile
        .held_contact_account(&card)?
        .ok_or(CommandError::NotAContact)?;
    profile.delete_history(&account)?;
    tracing::info!("history deleted");
    writeln!(
        output,
        "history deleted: account {}",
        pigeon_sdk::lowercase_hex(account.as_bytes())
    )
    .map_err(CommandError::Output)
}

/// `history-retention`: stores the count of `--keep`, or retention off for `--off`, and writes
/// the line that says what is now kept to `output`. A setting that turns retention on or lowers
/// the count deletes the older rows before the command returns.
///
/// # Errors
/// [`CommandError::Sdk`] for a store that cannot write the setting (nothing changes then), and
/// [`CommandError::Output`] for an output that cannot be written.
pub fn history_retention(
    args: &HistoryRetentionArgs,
    profile: &Profile,
    output: &mut impl Write,
) -> Result<(), CommandError> {
    profile.set_history_retention(args.keep)?;
    tracing::info!("history retention set");
    writeln!(output, "{}", retention_line(args.keep)).map_err(CommandError::Output)
}

/// The line the user reads once the setting is stored.
fn retention_line(keep: Option<RetentionSetting>) -> String {
    match keep {
        Some(setting) => format!(
            "history retention: the newest {} rows of each conversation are kept",
            setting.rows()
        ),
        None => "history retention: off, every row is kept".to_owned(),
    }
}

/// What a failed send says after its error when the refusal is a full history: the command that
/// frees room. Chosen by the type of the error, never by its message; the text of the SDK error
/// is unchanged.
#[must_use]
pub fn history_full_text(error: &(dyn Error + 'static)) -> Option<&'static str> {
    match history_write_error_in(error)? {
        HistoryWriteError::ConversationFull => Some(CONVERSATION_FULL_TEXT),
        HistoryWriteError::ProfileFull => Some(PROFILE_FULL_TEXT),
        _ => None,
    }
}

/// The first history refusal in `error` or its sources, read by type: a [`CommandError`] and an
/// [`SdkError`] both forward `source()` past the refusal they hold, so the walk alone never
/// reaches it.
fn history_write_error_in<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a HistoryWriteError> {
    std::iter::successors(Some(error), |&error| error.source()).find_map(|error| {
        let sdk = match error.downcast_ref::<CommandError>() {
            Some(CommandError::Sdk(sdk)) => Some(sdk),
            _ => error.downcast_ref::<SdkError>(),
        };
        match sdk {
            Some(SdkError::HistoryWrite(refusal)) => Some(refusal),
            _ => error.downcast_ref::<HistoryWriteError>(),
        }
    })
}

#[cfg(test)]
mod tests;
