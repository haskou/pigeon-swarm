// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging commands, `send` and `receive`, with the helper that hands a
//! received message to the user, split from `commands` to keep that file under
//! the size limit.

use std::time::{Duration, Instant};

use pigeon_sdk::{InboxOutcome, NodeRoles, Profile, messenger::Delivery};

use super::{CommandError, POLL_INTERVAL, messenger, network, read_card, write_card};
use crate::{
    args::{ReceiveArgs, SendArgs},
    input::Input,
    notices::NoticeReporter,
};

/// `send`: publish an inbox of our own (so the recipient can answer), write the
/// card of this device, then send the message of standard input to every active
/// device of the card's account.
///
/// The node of the own mailbox is chosen outside the recipient's card, so this
/// device sends no request that names an account to its own mailbox node while
/// another node is reachable (spec section 4.5.12). A device whose grant this
/// device holds is written to with `Put`; any other gets the message through its
/// intro queue (ADR 0021 section 2.7).
///
/// # Errors
/// [`CommandError`] for a bad card, a node that cannot be used, a profile that
/// cannot be opened with the password, or [`CommandError::NotDelivered`] when
/// the message did not reach every device.
pub async fn send(args: &SendArgs, input: &Input, profile: Profile) -> Result<(), CommandError> {
    let messenger = messenger(&profile)?;
    let card = read_card(&args.to)?;
    let card_nodes: Vec<&str> = card.node_addresses().collect();
    let roles = NodeRoles::choose_for_card(&args.node, &card_nodes)?;
    let network = network(&args.network.0)?;
    let mut receiver = messenger.publish_inbox(&network, &roles).await?;
    tracing::info!("inbox registered");
    if let Some(path) = &args.card_out {
        write_card(path, &messenger.contact_card(&roles).await?)?;
    }
    let report = messenger
        .send(&mut receiver, &card, &network, input.message())
        .await?;
    for (device, delivery) in report.devices() {
        tracing::info!(
            device = device.get(),
            route = route_of(delivery),
            "message for a device"
        );
    }
    if !report.delivered_to_all() {
        return Err(CommandError::NotDelivered);
    }
    tracing::info!(devices = report.devices().len(), "message sent");
    Ok(())
}

/// The name of the way a message went to a device, for the log: no cause and no
/// byte of the message is in it.
const fn route_of(delivery: &Delivery) -> &'static str {
    match delivery {
        Delivery::Put => "put",
        Delivery::Intro => "intro",
        Delivery::Unreachable(_) => "unreachable",
        Delivery::Failed(_) => "failed",
    }
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// A control message (a grant-only message) is not a message to show: the
/// command keeps waiting until the timeout.
///
/// # Errors
/// [`CommandError`] for a node that cannot be used, a timeout, or
/// (with `--expect-stdin`) a message that differs.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    profile: Profile,
    notices: &mut NoticeReporter,
) -> Result<(), CommandError> {
    let messenger = messenger(&profile)?;
    let roles = NodeRoles::choose(&args.node)?;
    let mut receiver = messenger
        .publish_inbox(&network(&args.network.0)?, &roles)
        .await?;
    write_card(&args.card_out, &messenger.contact_card(&roles).await?)?;
    tracing::info!("inbox registered, contact card written, waiting for a message");
    // This command links nothing, so the linking state of the profile has
    // nothing pending and asks nobody's blob to be the linking handler's; the
    // Receiver still asks it first (rule A1 of ADR 0025 section 2.8.4). The
    // state is the profile's own: the command cannot pass another (card PS-730).
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let plaintext = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match receiver.receive(left, POLL_INTERVAL).await? {
            InboxOutcome::Message(plaintext) => break plaintext,
            // A grant-only message: stored by the profile, nothing to show.
            InboxOutcome::Control => {}
            InboxOutcome::Linking(_) => return Err(CommandError::UnexpectedLinkingBlob),
        }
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

#[cfg(test)]
mod tests {
    use pigeon_sdk::{
        error::SdkError,
        messenger::{Delivery, DeviceUnreachable},
    };

    use super::route_of;

    #[test]
    fn every_way_a_message_went_has_its_own_route_name() {
        let device = pigeon_sdk::DeviceId::new(1).unwrap();
        let routes = [
            route_of(&Delivery::Put),
            route_of(&Delivery::Intro),
            route_of(&Delivery::Unreachable(DeviceUnreachable { device })),
            route_of(&Delivery::Failed(SdkError::ClockUnusable)),
        ];
        assert_eq!(routes, ["put", "intro", "unreachable", "failed"]);
    }
}
