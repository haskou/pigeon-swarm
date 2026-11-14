// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging commands, `send` and `receive`, with the helper that hands a
//! received message to the user, split from `commands` to keep that file under
//! the size limit.

use std::time::{Duration, Instant};

use pigeon_sdk::{InboxOutcome, NodeRoles, Profile, messenger::Delivery};
use zeroize::Zeroizing;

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

/// The line `receive` writes to standard error for a message whose sender no
/// `DeviceList` fetched in this run confirmed (ADR 0002 section 2.10, R7
/// receive side): after a restore the device can be one the contact revoked,
/// so the message is shown with no sender. The payload goes to standard output
/// as for any message.
const UNCONFIRMED_SENDER: &str =
    "sender not confirmed: no device list of the sender was fetched in this run";

/// A received message and whether this run confirmed its sender.
enum Shown {
    /// `InboxOutcome::Message`: the sender was confirmed.
    Confirmed(Zeroizing<Vec<u8>>),
    /// `InboxOutcome::UnconfirmedMessage`: no sender is known.
    Unconfirmed(Zeroizing<Vec<u8>>),
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// A control message (a grant-only message) is not a message to show: the
/// command keeps waiting until the timeout. A message whose sender this run
/// did not confirm is handed out the same way, after the line
/// [`UNCONFIRMED_SENDER`] on standard error.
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
    let shown = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if let Some(shown) = shown_of(receiver.receive(left, POLL_INTERVAL).await?)? {
            break shown;
        }
    };
    show(
        args,
        input.message(),
        &shown,
        notices,
        (&mut std::io::stderr().lock(), &mut std::io::stdout().lock()),
    )
}

/// What one outcome of the receiver is for `receive`: a message to show, with
/// the standing of its sender, or `None` for a control message (a grant-only
/// message, stored by the profile, nothing to show).
///
/// # Errors
/// [`CommandError::UnexpectedLinkingBlob`]: this command links nothing.
fn shown_of(outcome: InboxOutcome) -> Result<Option<Shown>, CommandError> {
    match outcome {
        InboxOutcome::Message(plaintext) => Ok(Some(Shown::Confirmed(plaintext))),
        InboxOutcome::UnconfirmedMessage(plaintext) => Ok(Some(Shown::Unconfirmed(plaintext))),
        InboxOutcome::Control => Ok(None),
        InboxOutcome::Linking(_) => Err(CommandError::UnexpectedLinkingBlob),
    }
}

/// Hands `shown` to the user. A notice raised while the command waited is
/// printed to `notes` first, before any output (ADR 0027 section 2.5); then
/// [`hand_over_shown`].
fn show(
    args: &ReceiveArgs,
    expected: &[u8],
    shown: &Shown,
    notices: &mut NoticeReporter,
    (notes, output): (&mut impl std::io::Write, &mut impl std::io::Write),
) -> Result<(), CommandError> {
    notices.report_best_effort(notes);
    hand_over_shown(args, expected, shown, (notes, output))
}

/// [`show`] for a message whose sender was confirmed: the form the tests of
/// the notice order call.
#[cfg(test)]
pub(super) fn deliver(
    args: &ReceiveArgs,
    expected: &[u8],
    plaintext: &[u8],
    notices: &mut NoticeReporter,
    sinks: (&mut impl std::io::Write, &mut impl std::io::Write),
) -> Result<(), CommandError> {
    let shown = Shown::Confirmed(Zeroizing::new(plaintext.to_vec()));
    show(args, expected, &shown, notices, sinks)
}

/// The message part of [`show`]: for a sender this run did not confirm, the
/// line [`UNCONFIRMED_SENDER`] on `notes` first; then the payload on `output`
/// ([`hand_over`]).
fn hand_over_shown(
    args: &ReceiveArgs,
    expected: &[u8],
    shown: &Shown,
    (notes, output): (&mut impl std::io::Write, &mut impl std::io::Write),
) -> Result<(), CommandError> {
    let plaintext = match shown {
        Shown::Confirmed(plaintext) => {
            tracing::info!(bytes = plaintext.len(), "message received and decrypted");
            plaintext
        }
        Shown::Unconfirmed(plaintext) => {
            tracing::info!(
                bytes = plaintext.len(),
                "message received and decrypted, sender not confirmed"
            );
            writeln!(notes, "{UNCONFIRMED_SENDER}").map_err(CommandError::Output)?;
            plaintext
        }
    };
    hand_over(args, expected, plaintext, output)
}

/// The payload part of [`show`]: the `--expect-stdin` check, or the
/// plaintext written to `output`.
fn hand_over(
    args: &ReceiveArgs,
    expected: &[u8],
    plaintext: &[u8],
    output: &mut impl std::io::Write,
) -> Result<(), CommandError> {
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

    use pigeon_sdk::InboxOutcome;
    use zeroize::Zeroizing;

    use super::{Shown, UNCONFIRMED_SENDER, hand_over_shown, route_of, shown_of};
    use crate::args::{NetworkIdBytes, ProfileArgs, ReceiveArgs};

    fn receive_args(expect_stdin: bool) -> ReceiveArgs {
        ReceiveArgs {
            profile: ProfileArgs {
                profile: "/nonexistent/profile.db".into(),
                password_file: None,
            },
            node: vec![],
            network: NetworkIdBytes(b"public".to_vec()),
            card_out: "/nonexistent/card".into(),
            timeout_secs: 1,
            expect_stdin,
        }
    }

    /// What `shown` writes, as (standard error, standard output).
    fn handed_over(expect_stdin: bool, expected: &[u8], shown: &Shown) -> (String, Vec<u8>) {
        let (mut notes, mut output) = (Vec::new(), Vec::new());
        hand_over_shown(
            &receive_args(expect_stdin),
            expected,
            shown,
            (&mut notes, &mut output),
        )
        .unwrap();
        (String::from_utf8(notes).unwrap(), output)
    }

    #[test]
    fn an_unconfirmed_message_goes_to_stdout_and_its_unconfirmed_sender_to_stderr() {
        let shown = Shown::Unconfirmed(Zeroizing::new(b"the decrypted payload".to_vec()));

        let (notes, output) = handed_over(false, b"", &shown);

        assert_eq!(
            output, b"the decrypted payload",
            "stdout holds the payload only"
        );
        assert_eq!(notes, format!("{UNCONFIRMED_SENDER}\n"));
        // With `--expect-stdin` the mark is written too, and stdout says only
        // that the payload matches (the e2e skeleton reads stdout).
        let shown = Shown::Unconfirmed(Zeroizing::new(b"same".to_vec()));
        let (notes, output) = handed_over(true, b"same", &shown);
        assert_eq!(output, b"payload matches\n");
        assert_eq!(notes, format!("{UNCONFIRMED_SENDER}\n"));
    }

    #[test]
    fn a_confirmed_message_goes_to_stdout_with_no_sender_mark() {
        let shown = Shown::Confirmed(Zeroizing::new(b"the decrypted payload".to_vec()));

        let (notes, output) = handed_over(false, b"", &shown);

        assert_eq!(output, b"the decrypted payload");
        assert_eq!(notes, "", "a confirmed sender writes nothing to stderr");
    }

    #[test]
    fn each_message_outcome_keeps_the_standing_of_its_sender() {
        let text = || Zeroizing::new(b"text".to_vec());

        let unconfirmed = shown_of(InboxOutcome::UnconfirmedMessage(text())).unwrap();
        let confirmed = shown_of(InboxOutcome::Message(text())).unwrap();
        let control = shown_of(InboxOutcome::Control).unwrap();

        assert!(matches!(unconfirmed, Some(Shown::Unconfirmed(_))));
        assert!(matches!(confirmed, Some(Shown::Confirmed(_))));
        assert!(control.is_none(), "a control message is not shown");
    }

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
