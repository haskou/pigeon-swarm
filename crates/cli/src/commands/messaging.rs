// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging commands, `send` and `receive`, with the helper that hands a
//! received message to the user, split from `commands` to keep that file under
//! the size limit.

use std::time::Duration;

use pigeon_sdk::{InboxOutcome, NodeRoles};

use super::{CommandError, POLL_INTERVAL, messenger, network, read_card, write_card};
use crate::{
    args::{ReceiveArgs, SendArgs},
    input::Input,
    notices::NoticeReporter,
    profile::OpenedProfile,
};

/// `send`: publish an inbox of our own, then write the message to the card's
/// mailbox.
///
/// Writing needs the write key of the contact's mailbox, and only a grant from
/// the contact gives it (ADR 0021 section 2.5). This build receives no grants
/// yet, so after the inbox is registered the command stops with
/// [`CommandError::NoWriteGrant`].
///
/// # Errors
/// [`CommandError`] for a bad card, a node that cannot be used, or a
/// contact whose write key this device does not hold, or a profile that cannot
/// be opened with the password.
pub async fn send(args: &SendArgs, profile: OpenedProfile) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let _card = read_card(&args.to)?;
    let roles = NodeRoles::choose(&args.node)?;
    let (_receiver, own_card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    tracing::info!("inbox registered");
    if let Some(path) = &args.card_out {
        write_card(path, &own_card)?;
    }
    Err(CommandError::NoWriteGrant)
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// # Errors
/// [`CommandError`] for a node that cannot be used, a timeout, or
/// (with `--expect-stdin`) a message that differs.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    profile: OpenedProfile,
    notices: &mut NoticeReporter,
) -> Result<(), CommandError> {
    let messenger = messenger(profile);
    let roles = NodeRoles::choose(&args.node)?;
    let (mut receiver, card) = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    write_card(&args.card_out, &card)?;
    tracing::info!("inbox registered, contact card written, waiting for a message");
    // This command links nothing, so the linking state of the profile has
    // nothing pending and asks nobody's blob to be the linking handler's; the
    // Receiver still asks it first (rule A1 of ADR 0025 section 2.8.4). The
    // state is the profile's own: the command cannot pass another (card PS-730).
    let outcome = receiver
        .receive(Duration::from_secs(args.timeout_secs), POLL_INTERVAL)
        .await?;
    let InboxOutcome::Message(plaintext) = outcome else {
        return Err(CommandError::UnexpectedLinkingBlob);
    };
    tracing::info!(bytes = plaintext.len(), "message received and decrypted");
    deliver(
        args,
        input.message(),
        &plaintext,
        notices,
        (&mut std::io::stderr().lock(), &mut std::io::stdout().lock()),
    )
}

/// Hands the received `plaintext` to the user: checks it against `expected`
/// with `--expect-stdin`, or writes it to `output`. A notice raised while the
/// command waited is printed to `notes` first, before any output (ADR 0027
/// section 2.5).
pub(super) fn deliver(
    args: &ReceiveArgs,
    expected: &[u8],
    plaintext: &[u8],
    notices: &mut NoticeReporter,
    (notes, output): (&mut impl std::io::Write, &mut impl std::io::Write),
) -> Result<(), CommandError> {
    notices.report_best_effort(notes);
    if args.expect_stdin {
        if plaintext != expected {
            return Err(CommandError::PayloadMismatch);
        }
        return writeln!(output, "payload matches").map_err(CommandError::Output);
    }
    output.write_all(plaintext).map_err(CommandError::Output)
}
