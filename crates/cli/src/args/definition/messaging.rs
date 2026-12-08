// SPDX-License-Identifier: AGPL-3.0-only
//! The builders of the messaging commands: `send`, `resend` and `receive`, and of the two that
//! bound what they keep, `delete-history` and `history-retention`.

use clap::{Arg, ArgAction, ArgGroup, Command, value_parser};
use pigeon_sdk::{MAX_RETENTION_ROWS, MIN_RETENTION_ROWS, RetentionSetting};

use super::{id, node_list, path_arg, single_network_id, with_held_contact_card, with_profile};

pub(super) fn send() -> Command {
    with_profile(Command::new("send"))
        .about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox",
        )
        .long_about(
            "Encrypt the message from standard input for the contact card and store it in the \
             contact's mailbox.\n\n\
             Also registers an inbox of its own on `--node`, so the contact can write back to \
             the card written by `--card-out`. The message goes to every active device of the \
             contact: into the mailbox it granted to this device (ADR 0021 section 2.5), or \
             else into its intro queue (section 2.7). The command fails when a device could not \
             be reached.",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of this device's own mailbox, as the hexadecimal of its id (1 to \
                     255 bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::TO, "to", "TO")
                .help("Contact card of the recipient (written by the recipient's `--card-out`)")
                .required(true),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write this device's own contact card (public data)"),
        )
}

pub(super) fn resend() -> Command {
    with_profile(Command::new("resend"))
        .about(
            "Send again the copies that no node took for the account of the contact card, and \
             say how many left",
        )
        .long_about(
            "Send again the copies that no node took for the account of the contact card, in the \
             order they were queued, and say how many left.\n\n\
             A message whose copies were queued because no node answered (see `send`) stays \
             queued in the profile; this command, and `send` to the same card, send it again. \
             Standard input is the password line (unless `--password-file` supplies it) and \
             nothing else. The command fails while a copy is still queued.",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network the copies were sent in, as the hexadecimal of its id (1 to 255 \
                     bytes)",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::TO, "to", "TO")
                .help(
                    "Contact card of the recipient: the account whose copies are sent again and \
                     the nodes to ask",
                )
                .required(true),
        )
}

pub(super) fn receive() -> Command {
    with_profile(Command::new("receive"))
        .about(
            "Register an inbox on `--node`, write the contact card, wait for one message and \
             print it (or check it with `--expect-stdin`)",
        )
        .arg(node_list())
        .arg(
            Arg::new(id::NETWORK)
                .long("network")
                .value_name("NETWORK")
                .help(
                    "The network of the mailbox, as the hexadecimal of its id (1 to 255 bytes). \
                     The device keeps one mailbox, with keys of its own, per network",
                )
                .required(true)
                .value_parser(single_network_id),
        )
        .arg(
            path_arg(id::CARD_OUT, "card-out", "CARD_OUT")
                .help("Where to write the contact card (public data) once the inbox is ready")
                .required(true),
        )
        .arg(
            Arg::new(id::TIMEOUT_SECS)
                .long("timeout-secs")
                .value_name("TIMEOUT_SECS")
                .help("Seconds to wait for a message")
                .value_parser(value_parser!(u64))
                .default_value("60"),
        )
        .arg(
            Arg::new(id::EXPECT_STDIN)
                .long("expect-stdin")
                .help(
                    "Treat the rest of standard input as the expected message: print `payload \
                     matches` and exit 0 on equality, fail otherwise, and never print the \
                     message itself",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(path_arg(id::EXPECT_SENDER, "expect-sender", "CARD").help(
            "Contact card of the account the message must come from: its device list is \
                 fetched from the card's node first, so this run confirms the sender; a \
                 message from another sender, or whose sender is not confirmed, fails with \
                 nothing on standard output",
        ))
}

/// `delete-history`: the whole local conversation with a held contact, by its card.
pub(super) fn delete_history() -> Command {
    with_held_contact_card(Command::new("delete-history"), id::TO, "to", "TO")
        .about(
            "Delete the whole local chat history with a contact: its messages and the queued \
             copies that carry their texts",
        )
        .long_about(
            "Delete the whole local chat history with a contact: its messages and the queued \
             copies that carry their texts.\n\n\
             The contact is the one the profile holds for the account of `--to`; no node is \
             asked and nothing is sent. The contact and its trust state stay. Standard input is \
             the password line (unless `--password-file` supplies it). It cannot be undone.",
        )
}

/// `history-retention`: keep the newest rows of every conversation, or keep them all.
pub(super) fn history_retention() -> Command {
    with_profile(Command::new("history-retention"))
        .about(
            "Keep only the newest rows of every conversation (`--keep`), or keep them all again \
             (`--off`)",
        )
        .long_about(
            "Keep only the newest rows of every conversation (`--keep`), or keep them all again \
             (`--off`).\n\n\
             The older rows are deleted when the setting is stored and again while `receive` \
             runs (after its first round, then once a day); a conversation with a queued copy is \
             left alone until the copy is settled. It frees room only in a conversation that \
             holds more rows than the count. No node is asked.",
        )
        .group(
            ArgGroup::new("RetentionArgs")
                .args([id::KEEP, id::OFF])
                .required(true)
                .multiple(false),
        )
        .arg(
            Arg::new(id::KEEP)
                .long("keep")
                .value_name("ROWS")
                .help(format!(
                    "Rows of each conversation to keep, from {MIN_RETENTION_ROWS} to \
                     {MAX_RETENTION_ROWS}"
                ))
                .value_parser(keep_rows),
        )
        .arg(
            Arg::new(id::OFF)
                .long("off")
                .help("Keep every row again; rows already deleted do not come back")
                .action(ArgAction::SetTrue),
        )
}

/// Why a `--keep` value is refused. Carries no value.
#[derive(Debug, thiserror::Error)]
#[error("must be a whole number from {MIN_RETENTION_ROWS} to {MAX_RETENTION_ROWS}")]
struct KeepRowsError;

/// Reads the count of `--keep`: a whole number in the range the SDK accepts, never clamped.
fn keep_rows(text: &str) -> Result<RetentionSetting, KeepRowsError> {
    let rows = text.parse::<u32>().map_err(|_| KeepRowsError)?;
    RetentionSetting::new(rows).map_err(|_| KeepRowsError)
}
