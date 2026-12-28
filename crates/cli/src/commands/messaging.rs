// SPDX-License-Identifier: AGPL-3.0-only
//! The messaging commands, `send`, `resend` and `receive`, with the helper that hands a
//! received message to the user.

use std::{
    io::Write,
    time::{Duration, Instant},
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::error_chain::chain_text;
use pigeon_sdk::{
    AccountId, ContactCard, ContactTrust, DeviceId, InboxOutcome, MessageRequestText,
    MessageRequestTexts, MessageSender, Messenger, NetworkId, NodeRoles, OutgoingText, Profile,
    Receiver,
    error::SdkError,
    messenger::{Delivery, ResendReport, SendReport},
    port::NodeConnector,
};
use zeroize::Zeroizing;

use super::{
    CommandError, POLL_INTERVAL, connector,
    contact_devices::unseen_lines,
    messenger, network, read_card,
    recheck::while_unlocked,
    request_texts::note_deleted_texts,
    sinks::{OutputKind, Sinks},
    unreached::write_what_is_left,
    write_card,
};
use crate::{
    args::{ReceiveArgs, ResendArgs, SendArgs},
    input::Input,
    notices::NoticeReporter,
};

/// `send`: publish an inbox of our own (so the recipient can answer), send again
/// the queued copies of the card's account (a failure of that is only logged),
/// write the card of this device, then send the message of standard input to
/// every active device of the card's account.
///
/// The node of the own mailbox is chosen outside the recipient's card, so this
/// device sends no request that names an account to its own mailbox node while
/// another node is reachable (spec section 4.5.12). A device whose grant this
/// device holds is written to with `Put`; any other gets the message through its
/// intro queue (ADR 0021 section 2.7). A send to a contact whose identity is
/// marked changed and was never verified writes [`IDENTITY_CHANGED_WARNING`] to
/// standard error; a verified contact so marked gets nothing sent, and neither does
/// an account that was marked before the user accepted it, whose error says to
/// reconfirm it (ADR 0025 section 10, "Verification"). When the send accepted a
/// message request and deleted a text of it, a line on standard error says how many,
/// also when the send then failed.
///
/// A text that no message can carry is refused first, before any dial and before the send accepts a
/// message request.
///
/// # Errors
/// [`CommandError::TextNotSendable`] for such a text; [`CommandError`] for a bad card, a node that
/// cannot be used, a profile that cannot be opened with the password, a verified contact whose identity
/// changed, an account marked changed that was never accepted, a contact with no active
/// device (the error says so, and nothing was written), or
/// [`CommandError::NotDelivered`] when no node took the message for every device. A
/// text for an accepted contact, whose keys no node of the card could give, is kept
/// (ADR 0021 section 2.6.2, "Pending") and also ends in
/// [`CommandError::NotDelivered`]: a later `resend` or `send` to a card whose node
/// answers seals it.
pub async fn send(args: &SendArgs, input: &Input, profile: Profile) -> Result<(), CommandError> {
    drop(OutgoingText::new(input.message().to_vec()).map_err(CommandError::TextNotSendable)?);
    Box::pin(send_through(
        connector(&args.node, args.dial.third_party),
        args,
        input,
        profile,
        &mut std::io::stderr(),
    ))
    .await
}

/// [`send`] over `connector`, with the warning and the note written to `notes` (standard error in
/// `send`). The seam of the tests, whose party types every node it started, whether or not `--node`
/// names it.
pub(super) async fn send_through(
    connector: Libp2pConnector,
    args: &SendArgs,
    input: &Input,
    profile: Profile,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let messenger = messenger(&profile, connector)?;
    let card = read_card(&args.to)?;
    let report = match send_to_card(args, input, &messenger, &profile, &card).await {
        Ok(report) => report,
        Err(error) => {
            if let CommandError::Sdk(SdkError::RequestAcceptedNotSent(accepted)) = &error {
                note_deleted_texts(notes, accepted.request_texts_deleted());
            }
            warn_after_a_failed_send(&profile, &card, notes);
            return Err(error);
        }
    };
    note_deleted_texts(notes, report.request_texts_deleted());
    if report.identity_changed() {
        write_identity_changed_warning(notes)?;
    }
    for (device, delivery) in report.devices() {
        tracing::info!(
            device = device.get(),
            route = route_of(delivery),
            "message for a device"
        );
    }
    if !report.taken_for_every_device() {
        return Err(CommandError::NotDelivered);
    }
    tracing::info!(devices = report.devices().len(), "message sent");
    Ok(())
}

/// The network part of [`send`]: the inbox, the queued copies of the card's account sent
/// again (a failure is only logged), the own card, the message.
async fn send_to_card(
    args: &SendArgs,
    input: &Input,
    messenger: &Messenger<'_, Libp2pConnector>,
    profile: &Profile,
    card: &ContactCard,
) -> Result<SendReport, CommandError> {
    let card_nodes: Vec<&str> = card.node_addresses().collect();
    let roles = NodeRoles::choose_for_card(&args.node, &card_nodes)?;
    let network = network(&args.network.0)?;
    let mut receiver = open_inbox(messenger, &network, &roles).await?;
    tracing::info!("inbox registered");
    resend_before_a_send(messenger, &mut receiver, profile, card, &network).await;
    if let Some(path) = &args.card_out {
        write_card(path, &messenger.contact_card(&network, &roles).await?)?;
    }
    Ok(messenger
        .send(&mut receiver, card, &network, input.message())
        .await?)
}

/// The receiver that the inbox of this command's messenger gives.
type LiveReceiver<'profile> = Receiver<
    'profile,
    <Libp2pConnector as NodeConnector>::Own,
    <Libp2pConnector as NodeConnector>::Outbound,
>;

/// Opens the inbox of this device in `network`, with the registration of its mailbox.
///
/// # Errors
/// [`CommandError::NetworkUseEnded`] for a network whose use ended on this device; the other errors
/// of the SDK as they are.
async fn open_inbox<'profile>(
    messenger: &Messenger<'profile, Libp2pConnector>,
    network: &NetworkId,
    roles: &NodeRoles,
) -> Result<LiveReceiver<'profile>, CommandError> {
    let opened = messenger.publish_inbox(network, roles).await;
    opened.map_err(|error| match error {
        SdkError::NetworkNotInUse => CommandError::NetworkUseEnded {
            network: pigeon_sdk::lowercase_hex(network.as_bytes()),
        },
        other => other.into(),
    })
}

/// Sends again the queued copies of the card's account before a new message. A failure is
/// logged and goes no further: the send that follows asks the same nodes and reports its own.
async fn resend_before_a_send<'profile>(
    messenger: &Messenger<'profile, Libp2pConnector>,
    receiver: &mut LiveReceiver<'profile>,
    profile: &Profile,
    card: &ContactCard,
    network: &NetworkId,
) {
    if let Err(error) = resend_for_card(messenger, receiver, profile, card, network).await {
        tracing::warn!(error = %chain_text(&error), "queued copies were not sent again");
    }
}

/// The copies of the account of `card` that the outbox holds, sent again, and what that did in
/// counts (no account, device or message is named). A card of an account the profile holds no
/// contact of has none: the report is empty and no node is asked.
async fn resend_for_card<'profile>(
    messenger: &Messenger<'profile, Libp2pConnector>,
    receiver: &mut LiveReceiver<'profile>,
    profile: &Profile,
    card: &ContactCard,
    network: &NetworkId,
) -> Result<ResendReport, SdkError> {
    let report = match profile.held_contact_account(card)? {
        Some(account) => {
            messenger
                .resend_queued(receiver, &account, card, network)
                .await?
        }
        None => ResendReport::default(),
    };
    tracing::info!(
        sent = report.sent(),
        still_queued = report.still_queued(),
        failed = report.failed(),
        dropped = report.dropped(),
        to_send = report.to_send(),
        awaiting_ack = report.awaiting_ack(),
        waiting_for_inbox = report.waiting_for_inbox(),
        "queued copies sent again"
    );
    Ok(report)
}

/// `resend`: publish an inbox of our own, then send again the copies that no node took for the
/// account of the card, in the order they were queued (ADR 0021 section 2.6.1, "In flight"),
/// and seal the texts kept until the keys of the account could be fetched (section 2.6.2,
/// "Pending").
/// The counts are logged. The command decides on what is left in the stored rows after the run,
/// never on the counts of the run (they are zero while an address waits): while a copy or a kept
/// text is left to send it ends with [`CommandError::StillQueued`], and a copy that only waits
/// for its acknowledgement is no failure. When the acknowledgement of a copy may still wait in the
/// inbox, which this command does not read, it writes [`INBOX_FIRST_NOTE`] to standard error and
/// its outcome stays the same. A card of an account the profile holds no contact of
/// has no copy, so nothing is asked of any node.
///
/// # Errors
/// [`CommandError`] for a bad card, a node that cannot be used, a profile that cannot be
/// opened, or [`CommandError::StillQueued`] while a copy or a kept text is left to send.
pub async fn resend(args: &ResendArgs, profile: &Profile) -> Result<(), CommandError> {
    resend_through(
        connector(&args.node, args.dial.third_party),
        args,
        profile,
        &mut std::io::stderr(),
    )
    .await
}

/// [`resend`] over `connector`, with [`INBOX_FIRST_NOTE`] written to `notes` (standard error in
/// `resend`): the seam of the tests, as [`send_through`].
pub(super) async fn resend_through(
    connector: Libp2pConnector,
    args: &ResendArgs,
    profile: &Profile,
    notes: &mut impl Write,
) -> Result<(), CommandError> {
    let messenger = messenger(profile, connector)?;
    let card = read_card(&args.to)?;
    let card_nodes: Vec<&str> = card.node_addresses().collect();
    let roles = NodeRoles::choose_for_card(&args.node, &card_nodes)?;
    let network = network(&args.network.0)?;
    let mut receiver = open_inbox(&messenger, &network, &roles).await?;
    let report = resend_for_card(&messenger, &mut receiver, profile, &card, &network).await?;
    if report.waiting_for_inbox() > 0 {
        writeln!(notes, "{INBOX_FIRST_NOTE}").map_err(CommandError::Output)?;
    }
    left_to_send(report.to_send())
}

/// The line `resend` writes to standard error when a copy that a node took was neither ended nor
/// sealed again because its acknowledgement may wait in the inbox (ADR 0021 section 2.6.2, "The
/// inbox comes first"). It names no account, device or message.
pub(super) const INBOX_FIRST_NOTE: &str = "note: the acknowledgement of a sent message may wait \
     in the inbox; run `receive` until it finds no message, then `resend` again";

/// The outcome of a `resend` that left `to_send` copies and kept texts in the profile: the
/// command fails while any is left, so a script that retries stops only when nothing is.
const fn left_to_send(to_send: usize) -> Result<(), CommandError> {
    if to_send > 0 {
        Err(CommandError::StillQueued)
    } else {
        Ok(())
    }
}

/// The line `send` writes to standard error, never to standard output, when
/// the recipient's identity is marked changed (a record signed by its identity
/// key carries another post-quantum key) and the user never verified its
/// safety number (spec section 3.2, "Verification"). It names no key and no
/// account.
pub(super) const IDENTITY_CHANGED_WARNING: &str = "warning: the identity of this contact \
     changed and its safety number was never verified; compare the number with the contact \
     over a channel you trust, then run `reconfirm`";

/// The line `send` writes to standard error after a failed send when the
/// trust state of the recipient could not be read, so it is not known whether
/// [`IDENTITY_CHANGED_WARNING`] applies. It names no cause.
pub(super) const TRUST_UNREADABLE_WARNING: &str = "warning: the trust state of this contact \
     could not be read, so whether its identity changed is not known";

/// After a send that failed, a send that discovered the change of an
/// unverified contact included, writes the line its trust state calls for
/// ([`warning_after_a_failed_send`]; an error carries no report, so the state is
/// read from the profile). Only for an account the user accepted: the error of any
/// other account that is marked changed is a refusal that says itself what to do.
/// Best effort: the error of the send is what the command returns, whatever happens
/// here.
fn warn_after_a_failed_send(profile: &Profile, card: &ContactCard, notes: &mut impl Write) {
    let trust = profile
        .held_contact_account(card)
        .and_then(|held| match held {
            Some(peer) if profile.is_correspondent(&peer)? => {
                profile.contact_trust(&peer).map(Some)
            }
            _ => Ok(None),
        });
    if let Some(line) = warning_after_a_failed_send(&trust) {
        let _ = writeln!(notes, "{line}");
    }
}

/// The line a failed send writes to standard error for `trust`, the trust
/// state of the accepted contact of the card (`None`: no accepted contact):
/// [`IDENTITY_CHANGED_WARNING`] when the send gate of the contact warns
/// ([`ContactTrust::send_warns`]: marked changed and not verified),
/// [`TRUST_UNREADABLE_WARNING`] when the state could not be read, and nothing
/// otherwise (a mark exists only for a held contact; a verified one so marked
/// was refused with its own error).
fn warning_after_a_failed_send(
    trust: &Result<Option<ContactTrust>, SdkError>,
) -> Option<&'static str> {
    match trust {
        Ok(Some(trust)) if trust.send_warns() => Some(IDENTITY_CHANGED_WARNING),
        Ok(_) => None,
        Err(_) => Some(TRUST_UNREADABLE_WARNING),
    }
}

/// Writes [`IDENTITY_CHANGED_WARNING`] to `notes`.
fn write_identity_changed_warning(notes: &mut impl Write) -> Result<(), CommandError> {
    writeln!(notes, "{IDENTITY_CHANGED_WARNING}").map_err(CommandError::Output)
}

/// The name of the way a message went to a device, for the log: no cause and no
/// byte of the message is in it.
const fn route_of(delivery: &Delivery) -> &'static str {
    match delivery {
        Delivery::Put => "put",
        Delivery::Intro => "intro",
        Delivery::Unreachable(_) => "unreachable",
        Delivery::Queued => "queued",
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

/// The line `receive` writes to standard error, after [`UNCONFIRMED_SENDER`], for the texts of a
/// message request, before the account of the request in lowercase hexadecimal.
const REQUEST_ACCOUNT: &str = "message request: account";

/// The line `receive` writes to standard error when the message request it shows was full and
/// did not keep a text.
const REQUEST_TEXT_NOT_KEPT: &str =
    "note: this message request is full, and at least one of its messages was not kept";

/// The sender of a message this run confirmed, as `receive` reports it.
struct ShownSender {
    /// The account, as lowercase hexadecimal.
    account: String,
    /// The device of that account.
    device: DeviceId,
    /// What the user has not seen about the devices of that account, one line each.
    device_changes: Vec<String>,
}

impl ShownSender {
    /// The sender of an [`InboxOutcome::Message`], with the lines about its devices.
    fn of(sender: &MessageSender, device_changes: Vec<String>) -> Self {
        Self {
            account: pigeon_sdk::lowercase_hex(sender.account_id().as_bytes()),
            device: sender.device_id(),
            device_changes,
        }
    }

    /// Writes the line of the sender to `notes`, then the lines about its devices, and returns the
    /// first.
    fn write_to(&self, notes: &mut impl Write) -> Result<String, CommandError> {
        let line = format!(
            "sender: account {} device {}",
            self.account,
            self.device.get()
        );
        writeln!(notes, "{line}").map_err(CommandError::Output)?;
        for change in &self.device_changes {
            writeln!(notes, "{change}").map_err(CommandError::Output)?;
        }
        Ok(line)
    }
}

/// A received message and whether this run confirmed its sender.
enum Shown {
    /// `InboxOutcome::Message`: the sender was confirmed.
    Confirmed(Zeroizing<Vec<u8>>, ShownSender),
    /// `InboxOutcome::UnconfirmedMessage`: no sender is known.
    Unconfirmed(Zeroizing<Vec<u8>>),
    /// `InboxOutcome::MessageRequest`: every text that waits with the request.
    Request(ShownRequest),
}

/// The texts of a message request, as `receive` shows them.
struct ShownRequest {
    /// The account of the request, as lowercase hexadecimal.
    account: String,
    /// The texts, oldest first.
    texts: Vec<Zeroizing<Vec<u8>>>,
    /// Whether a text was not kept because the request was full.
    not_kept: bool,
}

impl ShownRequest {
    /// The texts `kept` with the request of `account`; `None` when there is nothing to tell the
    /// user (the first message of the request held no text).
    fn of(account: &AccountId, kept: MessageRequestTexts) -> Option<Self> {
        let not_kept = kept.text_not_kept();
        let texts: Vec<_> = kept
            .into_texts()
            .into_iter()
            .map(MessageRequestText::into_text)
            .collect();
        (not_kept || !texts.is_empty()).then(|| Self {
            account: pigeon_sdk::lowercase_hex(account.as_bytes()),
            texts,
            not_kept,
        })
    }

    /// The texts as one, oldest first, a line feed between two: the exact bytes of the text when
    /// there is one. The buffer has its final size from the start, so no copy of a text is left
    /// behind by a growth.
    fn joined(&self) -> Zeroizing<Vec<u8>> {
        let len = self.texts.iter().map(|text| text.len() + 1).sum();
        let mut joined = Zeroizing::new(Vec::with_capacity(len));
        for (index, text) in self.texts.iter().enumerate() {
            if index > 0 {
                joined.push(b'\n');
            }
            joined.extend_from_slice(text);
        }
        joined
    }

    /// The lines that say who the texts are from: not confirmed, and the account of the request.
    fn sender_lines(&self) -> String {
        format!("{UNCONFIRMED_SENDER}\n{REQUEST_ACCOUNT} {}", self.account)
    }
}

/// `receive`: publish an inbox, write its card, wait for one message.
///
/// A control message (a grant-only message) is not a message to show: the
/// command keeps waiting until the timeout. The sender of a message is
/// reported on standard error, never on standard output: one line
/// `sender: account <hex> device <id>` when this run confirmed it, else the
/// line [`UNCONFIRMED_SENDER`]. After the line of a confirmed sender comes what the user has not
/// seen about the devices of that account; printing it ends nothing (`contact-devices` does). A
/// message of an account the user did not accept is
/// kept with its message request, so the command shows every text that waits with
/// that request, oldest first, a line feed between two, and names the account
/// ([`REQUEST_ACCOUNT`]); showing them accepts nothing and sends nothing. With
/// `--expect-sender`, the device list of the card's account is fetched before the
/// wait (the confirmation of this run), and a message from another account, or
/// whose sender is not confirmed, writes nothing to standard output. The texts of
/// a request are never confirmed, so they stay with it then, also when it is of the
/// account of the card: add the contact first. `--expect-stdin` compares the newest
/// text of a request, and none of one that did not keep a text.
///
/// It drives the re-check of the own device list (ADR 0027 O1, residual R2)
/// and the rotation of the own mailbox after an own-device revocation (spec
/// section 4.5.7) for its whole run, on the nodes of `--node` and the clock of
/// the profile, for the network of `--network` only: a change published in
/// another network is noticed at the next command on that network. The re-check
/// also tells that network a revocation it does not know, and at its end the
/// command names on standard error the networks that still do not know it.
///
/// # Errors
/// [`CommandError`] for a node that cannot be used, a timeout, (with
/// `--expect-stdin`) a message that differs, or (with `--expect-sender`) a
/// card whose records do not verify and a sender that is not the expected one.
pub async fn receive(
    args: &ReceiveArgs,
    input: &Input,
    profile: &Profile,
    notices: &mut NoticeReporter,
) -> Result<(), CommandError> {
    receive_with_fallback_poll(args, input, profile, notices, POLL_INTERVAL).await
}

/// [`receive`] with the fallback poll of the SDK wait set to `fallback_poll`:
/// the SDK reads at a notice while a stream is up and at this interval while
/// none is. The command passes [`POLL_INTERVAL`]; a test passes a longer one
/// to show that a message is read at its notice.
pub(super) async fn receive_with_fallback_poll(
    args: &ReceiveArgs,
    input: &Input,
    profile: &Profile,
    notices: &mut NoticeReporter,
    fallback_poll: Duration,
) -> Result<(), CommandError> {
    let messenger = messenger(profile, connector(&args.node, args.dial.third_party))?;
    let received = while_unlocked(
        &messenger,
        args,
        Box::pin(receive_one(
            args,
            input,
            (&messenger, profile),
            notices,
            fallback_poll,
        )),
    )
    .await;
    // Also after a wait that ended without a message: the re-check ran beside it.
    let named = write_what_is_left(profile, &mut std::io::stderr());
    received.and(named)
}

/// The wait of [`receive`]: the inbox, the card, one message.
async fn receive_one(
    args: &ReceiveArgs,
    input: &Input,
    (messenger, profile): (&Messenger<'_, Libp2pConnector>, &Profile),
    notices: &mut NoticeReporter,
    fallback_poll: Duration,
) -> Result<(), CommandError> {
    let expected_card = args.expect_sender.as_deref().map(read_card).transpose()?;
    let roles = NodeRoles::choose(&args.node)?;
    let network = network(&args.network.0)?;
    let mut receiver = open_inbox(messenger, &network, &roles).await?;
    let card = messenger.contact_card(&network, &roles).await?;
    write_card(&args.card_out, &card)?;
    let expected_sender = match &expected_card {
        Some(card) => Some(pigeon_sdk::lowercase_hex(
            messenger.confirm_senders(&network, card).await?.as_bytes(),
        )),
        None => None,
    };
    tracing::info!("inbox registered, contact card written, waiting for a message");
    // This command links nothing, so the linking state of the profile has
    // nothing pending and asks nobody's blob to be the linking handler's; the
    // Receiver still asks it first (rule A1 of ADR 0025 section 2.8.4). The
    // state is the profile's own: the command cannot pass another.
    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let shown = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let outcome = receiver.receive(left, fallback_poll).await?;
        let shown = shown_of(
            outcome,
            |account| profile.message_request_texts(account),
            |account| unseen_lines(profile, account),
        )?;
        if let Some(shown) = shown {
            break shown;
        }
    };
    let expected = Expected {
        payload: input.message(),
        sender: expected_sender.as_deref(),
    };
    {
        let mut output = std::io::stdout().lock();
        show(
            args,
            &expected,
            &shown,
            OutputKind::of_stdout(),
            notices,
            Sinks {
                notes: &mut std::io::stderr().lock(),
                output: &mut output,
            },
        )?;
        // The message is shown only once it has left this process: the node may
        // delete it after this, and not before (ADR 0021 section 2.8). The lock
        // is not held across the confirm.
        output.flush().map_err(CommandError::Output)?;
    }
    if let Err(error) = receiver.confirm_delivered().await {
        // The message is delivered; the confirm is sent again by the next run
        // that reads the blob, which opens as a replay and shows nothing.
        tracing::warn!(
            error = %chain_text(&error),
            "the node was not told that the message was received"
        );
    }
    Ok(())
}

/// What one outcome of the receiver is for `receive`: a message to show, with
/// the standing of its sender, or `None` for a control message (a grant-only
/// message, stored by the profile, nothing to show) and for a message request that
/// holds no text. `texts_of` reads the texts of a request from the profile, and `changes_of` what
/// the user has not seen about the devices of a confirmed sender: a message with no sender gets
/// none, because the line would name an account that only the message claims.
///
/// # Errors
/// [`CommandError::UnexpectedLinkingBlob`]: this command links nothing. The error of
/// `texts_of`.
fn shown_of(
    outcome: InboxOutcome,
    texts_of: impl FnOnce(&AccountId) -> Result<MessageRequestTexts, SdkError>,
    changes_of: impl FnOnce(&AccountId) -> Vec<String>,
) -> Result<Option<Shown>, CommandError> {
    match outcome {
        InboxOutcome::Message(plaintext, sender) => {
            let changes = changes_of(&sender.account_id());
            Ok(Some(Shown::Confirmed(
                plaintext,
                ShownSender::of(&sender, changes),
            )))
        }
        InboxOutcome::UnconfirmedMessage(plaintext) => Ok(Some(Shown::Unconfirmed(plaintext))),
        InboxOutcome::MessageRequest { account } => {
            Ok(ShownRequest::of(&account, texts_of(&account)?).map(Shown::Request))
        }
        InboxOutcome::Control => Ok(None),
        InboxOutcome::Linking(_) => Err(CommandError::UnexpectedLinkingBlob),
    }
}

/// What `receive` checks a message against: the payload of `--expect-stdin`
/// (read only with that flag) and the account of `--expect-sender`, as
/// lowercase hexadecimal, that the node of its card proved.
struct Expected<'a> {
    payload: &'a [u8],
    sender: Option<&'a str>,
}

/// Hands `shown` to the user. A notice raised while the command waited is
/// printed to `sinks.notes` first, before any output (ADR 0027 section 2.5);
/// then [`hand_over_shown`].
fn show(
    args: &ReceiveArgs,
    expected: &Expected<'_>,
    shown: &Shown,
    kind: OutputKind,
    notices: &mut NoticeReporter,
    sinks: Sinks<'_, impl std::io::Write, impl std::io::Write>,
) -> Result<(), CommandError> {
    notices.report_best_effort(&mut *sinks.notes);
    hand_over_shown(args, expected, shown, kind, sinks)
}

/// [`show`] for a message whose sender was confirmed, with no expected
/// sender: the form the tests of the notice order call.
#[cfg(test)]
pub(super) fn deliver(
    args: &ReceiveArgs,
    expected: &[u8],
    plaintext: &[u8],
    notices: &mut NoticeReporter,
    sinks: Sinks<'_, impl std::io::Write, impl std::io::Write>,
) -> Result<(), CommandError> {
    let sender = ShownSender {
        account: "00".repeat(32),
        device: DeviceId::new(1).expect("1 is a device id"),
        device_changes: Vec::new(),
    };
    let shown = Shown::Confirmed(Zeroizing::new(plaintext.to_vec()), sender);
    let expected = Expected {
        payload: expected,
        sender: None,
    };
    show(args, &expected, &shown, OutputKind::Pipe, notices, sinks)
}

/// The message part of [`show`]: the sender check of `--expect-sender`, which
/// refuses before anything is written; then the sender on `sinks.notes` (the
/// line `sender: ...` and what the user has not seen about the devices of that account, or
/// [`UNCONFIRMED_SENDER`], with the account when the texts
/// are of a message request), and the payload on
/// `sinks.output` as `kind` says (a terminal never receives a
/// control character of a received text); `kind` is what `sinks.output` is, and at a
/// terminal the sender is written again after the payload
/// ([`OutputKind::close_text`]).
///
/// The check fails closed: a run given `--expect-sender` that holds no account
/// proven for it shows nothing, whatever the message, so a run that lost the
/// proven account can never fall back to showing any sender's message.
///
/// # Errors
/// [`CommandError::SenderMismatch`] and [`CommandError::SenderNotConfirmed`]
/// with an expected sender, and [`CommandError::SenderNotConfirmed`] for
/// `--expect-sender` with no proven account; the errors of [`matches_expected`].
fn hand_over_shown(
    args: &ReceiveArgs,
    expected: &Expected<'_>,
    shown: &Shown,
    kind: OutputKind,
    sinks: Sinks<'_, impl std::io::Write, impl std::io::Write>,
) -> Result<(), CommandError> {
    let Sinks { notes, output } = sinks;
    check_expected_sender(args, expected, shown)?;
    let joined;
    let (plaintext, sender_line) = match shown {
        Shown::Confirmed(plaintext, sender) => {
            tracing::info!(bytes = plaintext.len(), "message received and decrypted");
            (plaintext, sender.write_to(notes)?)
        }
        Shown::Unconfirmed(plaintext) => {
            tracing::info!(
                bytes = plaintext.len(),
                "message received and decrypted, sender not confirmed"
            );
            writeln!(notes, "{UNCONFIRMED_SENDER}").map_err(CommandError::Output)?;
            (plaintext, UNCONFIRMED_SENDER.to_owned())
        }
        Shown::Request(request) => {
            joined = request.joined();
            tracing::info!(
                bytes = joined.len(),
                texts = request.texts.len(),
                "message received and decrypted, message request"
            );
            let lines = request.sender_lines();
            writeln!(notes, "{lines}").map_err(CommandError::Output)?;
            if request.not_kept {
                writeln!(notes, "{REQUEST_TEXT_NOT_KEPT}").map_err(CommandError::Output)?;
            }
            (&joined, lines)
        }
    };
    let compared = match shown {
        // The text that arrived may be the one that was not kept: no kept text stands for it.
        Shown::Request(request) if args.expect_stdin && request.not_kept => {
            return Err(CommandError::PayloadMismatch);
        }
        Shown::Request(request) => request.texts.last().unwrap_or(plaintext),
        Shown::Confirmed(..) | Shown::Unconfirmed(_) => plaintext,
    };
    if args.expect_stdin {
        return matches_expected(expected.payload, compared, output);
    }
    kind.write_text(output, plaintext)
        .map_err(CommandError::Output)?;
    // The text may have scrolled the sender line away or printed one of its
    // own: the true line is the last the user reads.
    kind.close_text(output, notes, plaintext, &sender_line)
        .map_err(CommandError::Output)
}

/// The `--expect-sender` check of [`hand_over_shown`]: whether `shown` is a message of the account
/// that the node of the card proved, from a device a list of this run confirmed.
///
/// # Errors
/// [`CommandError::SenderMismatch`] and [`CommandError::SenderNotConfirmed`].
fn check_expected_sender(
    args: &ReceiveArgs,
    expected: &Expected<'_>,
    shown: &Shown,
) -> Result<(), CommandError> {
    let Some(account) = expected.sender else {
        return if args.expect_sender.is_some() {
            Err(CommandError::SenderNotConfirmed)
        } else {
            Ok(())
        };
    };
    match shown {
        Shown::Confirmed(_, sender) if sender.account == account => Ok(()),
        // The device of a text that waits with a request may be revoked since it wrote, and only
        // an acceptance checks each text against the list.
        Shown::Request(request) if request.account == account => {
            Err(CommandError::SenderNotConfirmed)
        }
        Shown::Unconfirmed(_) => Err(CommandError::SenderNotConfirmed),
        Shown::Confirmed(..) | Shown::Request(_) => Err(CommandError::SenderMismatch),
    }
}

/// The `--expect-stdin` check of [`show`]: whether `plaintext` is the `expected` message, said on
/// `output` with no byte of it.
///
/// # Errors
/// [`CommandError::PayloadMismatch`] for another message, [`CommandError::Output`] for the output.
fn matches_expected(
    expected: &[u8],
    plaintext: &[u8],
    output: &mut impl std::io::Write,
) -> Result<(), CommandError> {
    if plaintext != expected {
        return Err(CommandError::PayloadMismatch);
    }
    writeln!(output, "payload matches").map_err(CommandError::Output)
}

#[cfg(test)]
mod tests {
    use pigeon_sdk::{
        AccountId, ContactTrust, DeviceId,
        error::SdkError,
        messenger::{Delivery, DeviceUnreachable},
    };

    use pigeon_sdk::InboxOutcome;
    use zeroize::Zeroizing;

    use super::{
        Expected, OutputKind, REQUEST_TEXT_NOT_KEPT, Shown, ShownRequest, ShownSender, Sinks,
        TRUST_UNREADABLE_WARNING, UNCONFIRMED_SENDER, deliver, hand_over_shown, left_to_send,
        receive, route_of, shown_of, warning_after_a_failed_send,
    };
    use crate::{
        args::ReceiveArgs,
        commands::{CommandError, tests::receive_args},
        input::read_input,
        notices::NoticeReporter,
    };

    #[test]
    fn a_resend_that_leaves_a_copy_or_a_kept_text_to_send_fails_and_one_that_leaves_none_succeeds()
    {
        assert!(left_to_send(0).is_ok());
        assert!(matches!(left_to_send(1), Err(CommandError::StillQueued)));
        assert!(matches!(left_to_send(7), Err(CommandError::StillQueued)));
    }

    /// The account of the sender in these tests, as `receive` prints it.
    const ALICE: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    /// Another account.
    const MALLORY: &str = "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";

    fn confirmed(text: &[u8], account: &str, device: u8) -> Shown {
        confirmed_with(text, account, device, &[])
    }

    /// [`confirmed`] with lines about the devices of the account.
    fn confirmed_with(text: &[u8], account: &str, device: u8, changes: &[&str]) -> Shown {
        Shown::Confirmed(
            Zeroizing::new(text.to_vec()),
            ShownSender {
                account: account.to_owned(),
                device: DeviceId::new(device).unwrap(),
                device_changes: changes.iter().map(ToString::to_string).collect(),
            },
        )
    }

    /// What `shown` writes, as (standard error, standard output), or the error.
    fn handed_over_with(
        expect_stdin: bool,
        expected: &Expected<'_>,
        shown: &Shown,
    ) -> (Result<(), CommandError>, String, Vec<u8>) {
        handed_over_as(OutputKind::Pipe, expect_stdin, expected, shown)
    }

    /// [`handed_over_with`] for an output of the given `kind`.
    fn handed_over_as(
        kind: OutputKind,
        expect_stdin: bool,
        expected: &Expected<'_>,
        shown: &Shown,
    ) -> (Result<(), CommandError>, String, Vec<u8>) {
        let (mut notes, mut output) = (Vec::new(), Vec::new());
        let result = hand_over_shown(
            &receive_args(expect_stdin),
            expected,
            shown,
            kind,
            Sinks {
                notes: &mut notes,
                output: &mut output,
            },
        );
        (result, String::from_utf8(notes).unwrap(), output)
    }

    /// What `shown` writes with no expected sender, as (standard error,
    /// standard output).
    fn handed_over(expect_stdin: bool, payload: &[u8], shown: &Shown) -> (String, Vec<u8>) {
        let expected = Expected {
            payload,
            sender: None,
        };
        let (result, notes, output) = handed_over_with(expect_stdin, &expected, shown);
        result.unwrap();
        (notes, output)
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
        // that the payload matches (the e2e reads stdout).
        let shown = Shown::Unconfirmed(Zeroizing::new(b"same".to_vec()));
        let (notes, output) = handed_over(true, b"same", &shown);
        assert_eq!(output, b"payload matches\n");
        assert_eq!(notes, format!("{UNCONFIRMED_SENDER}\n"));
    }

    /// The sender line of a confirmed message, as `receive` prints it.
    fn sender_line(account: &str, device: u8) -> String {
        format!("sender: account {account} device {device}\n")
    }

    #[test]
    fn a_terminal_never_receives_the_escape_that_erases_the_sender_line() {
        let attack = b"\x1b[1A\x1b[2Ksender: account 0d0d device 1\nhello";
        let shown = Shown::Unconfirmed(Zeroizing::new(attack.to_vec()));
        let expected = Expected {
            payload: b"",
            sender: None,
        };

        let (result, notes, output) =
            handed_over_as(OutputKind::Terminal, false, &expected, &shown);

        result.unwrap();
        assert!(!output.contains(&0x1b), "no ESC byte at a terminal sink");
        assert_eq!(
            output,
            b"\\u{1b}[1A\\u{1b}[2Ksender: account 0d0d device 1\nhello"
        );
        // The true line again, after the text, on a line of its own.
        assert_eq!(
            notes,
            format!("{UNCONFIRMED_SENDER}\n\n{UNCONFIRMED_SENDER}\n")
        );
    }

    #[test]
    fn a_terminal_shows_plain_text_unchanged() {
        let text = "plain text,\ttabbed\nover two lines \u{e9}\u{1f600}";
        let shown = confirmed(text.as_bytes(), ALICE, 2);
        let expected = Expected {
            payload: b"",
            sender: None,
        };

        let (result, notes, output) =
            handed_over_as(OutputKind::Terminal, false, &expected, &shown);

        result.unwrap();
        assert_eq!(output, text.as_bytes());
        assert_eq!(notes, format!("{0}\n{0}", sender_line(ALICE, 2)));
    }

    #[test]
    fn a_pipe_receives_the_exact_bytes_of_the_text() {
        let attack = b"\x1b[1A\x1b[2Ksender: account 0d0d device 1\r\xff\x00";
        let shown = Shown::Unconfirmed(Zeroizing::new(attack.to_vec()));
        let expected = Expected {
            payload: b"",
            sender: None,
        };

        let (result, _notes, output) = handed_over_as(OutputKind::Pipe, false, &expected, &shown);

        result.unwrap();
        assert_eq!(output, attack);
    }

    #[test]
    fn expect_stdin_compares_the_exact_bytes_even_at_a_terminal() {
        let text = b"\x1b[2Jsame";
        let shown = Shown::Unconfirmed(Zeroizing::new(text.to_vec()));
        let expected = Expected {
            payload: text,
            sender: None,
        };

        let (result, _notes, output) =
            handed_over_as(OutputKind::Terminal, true, &expected, &shown);

        result.unwrap();
        assert_eq!(output, b"payload matches\n");
    }

    #[test]
    fn an_output_is_a_terminal_exactly_when_it_is_one() {
        assert_eq!(OutputKind::of_terminal(true), OutputKind::Terminal);
        assert_eq!(OutputKind::of_terminal(false), OutputKind::Pipe);
    }

    /// One buffer that both sinks append to, so a test sees which line a
    /// terminal shows last.
    #[derive(Clone, Default)]
    struct Tape(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl Tape {
        fn text(&self) -> String {
            String::from_utf8(self.0.borrow().clone()).unwrap()
        }
    }

    impl std::io::Write for Tape {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `shown` leaves on one terminal that holds both sinks.
    fn on_one_terminal(shown: &Shown) -> String {
        let tape = Tape::default();
        let expected = Expected {
            payload: b"",
            sender: None,
        };
        hand_over_shown(
            &receive_args(false),
            &expected,
            shown,
            OutputKind::Terminal,
            Sinks {
                notes: &mut tape.clone(),
                output: &mut tape.clone(),
            },
        )
        .unwrap();
        tape.text()
    }

    #[test]
    fn a_line_feed_flood_and_a_false_sender_line_never_leave_the_last_line_false() {
        let flood = "\n".repeat(200);
        let false_line = "sender: account 0d0d device 1";
        let unconfirmed = Shown::Unconfirmed(Zeroizing::new(
            format!("{flood}{false_line}\nhello").into_bytes(),
        ));
        let from_alice = confirmed(format!("{flood}{false_line}\nhello").as_bytes(), ALICE, 3);

        let after_unconfirmed = on_one_terminal(&unconfirmed);
        let after_confirmed = on_one_terminal(&from_alice);

        assert_eq!(
            after_unconfirmed.lines().last().unwrap(),
            UNCONFIRMED_SENDER
        );
        assert_eq!(
            after_confirmed.lines().last().unwrap(),
            sender_line(ALICE, 3).trim_end()
        );
        // The text sits between the two copies of the true line, and a text
        // that does not end in a line feed gets one before the second copy.
        assert!(after_confirmed.ends_with(&format!("hello\n{}", sender_line(ALICE, 3))));
    }

    #[test]
    fn a_text_ending_in_a_line_feed_gets_no_extra_blank_line_before_the_sender() {
        let shown = confirmed(b"hello\n", ALICE, 1);

        let seen = on_one_terminal(&shown);

        assert!(seen.ends_with(&format!("hello\n{}", sender_line(ALICE, 1))));
    }

    #[test]
    fn a_pipe_and_an_expect_stdin_run_get_no_second_sender_line() {
        let shown = confirmed(b"hello", ALICE, 1);
        let expected = Expected {
            payload: b"hello",
            sender: None,
        };

        let (_result, piped, _output) = handed_over_as(OutputKind::Pipe, false, &expected, &shown);
        let (_result, checked, _output) =
            handed_over_as(OutputKind::Terminal, true, &expected, &shown);

        assert_eq!(piped, sender_line(ALICE, 1));
        assert_eq!(checked, sender_line(ALICE, 1));
    }

    #[test]
    fn stdout_holds_the_payload_only_and_the_sender_goes_to_stderr() {
        let shown = confirmed(b"the decrypted payload", ALICE, 3);

        let (notes, output) = handed_over(false, b"", &shown);

        assert_eq!(output, b"the decrypted payload");
        assert_eq!(notes, format!("sender: account {ALICE} device 3\n"));
    }

    #[test]
    fn the_expected_sender_shows_the_message_and_reports_its_sender() {
        let shown = confirmed(b"same", ALICE, 1);
        let expected = Expected {
            payload: b"same",
            sender: Some(ALICE),
        };

        let (result, notes, output) = handed_over_with(true, &expected, &shown);

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(output, b"payload matches\n");
        assert_eq!(notes, format!("sender: account {ALICE} device 1\n"));
    }

    #[test]
    fn a_sender_mismatch_writes_nothing_to_stdout() {
        let expected = Expected {
            payload: b"",
            sender: Some(ALICE),
        };
        // Without `--expect-stdin` the payload itself would go to stdout, and
        // with it `payload matches`: neither may be written.
        for expect_stdin in [false, true] {
            let shown = confirmed(b"from mallory", MALLORY, 1);

            let (result, notes, output) = handed_over_with(expect_stdin, &expected, &shown);

            assert!(
                matches!(result, Err(CommandError::SenderMismatch)),
                "{result:?}"
            );
            assert!(output.is_empty(), "nothing on stdout");
            assert!(
                !notes.contains(MALLORY),
                "no sender reported for a refused message"
            );
        }
    }

    #[test]
    fn an_unconfirmed_sender_is_not_the_expected_one_and_writes_nothing_to_stdout() {
        let expected = Expected {
            payload: b"",
            sender: Some(ALICE),
        };
        let shown = Shown::Unconfirmed(Zeroizing::new(b"anyone".to_vec()));

        let (result, _notes, output) = handed_over_with(false, &expected, &shown);

        assert!(
            matches!(result, Err(CommandError::SenderNotConfirmed)),
            "{result:?}"
        );
        assert!(output.is_empty(), "nothing on stdout");
    }

    #[test]
    fn an_expect_sender_run_with_no_proven_account_writes_nothing_to_stdout() {
        let mut args = receive_args(false);
        args.expect_sender = Some("/nonexistent/alice.card".into());
        let expected = Expected {
            payload: b"",
            sender: None,
        };
        let shown = [
            confirmed(b"from alice", ALICE, 1),
            Shown::Unconfirmed(Zeroizing::new(b"anyone".to_vec())),
        ];

        for shown in &shown {
            let (mut notes, mut output) = (Vec::new(), Vec::new());
            let result = hand_over_shown(
                &args,
                &expected,
                shown,
                OutputKind::Pipe,
                Sinks {
                    notes: &mut notes,
                    output: &mut output,
                },
            );

            assert!(
                matches!(result, Err(CommandError::SenderNotConfirmed)),
                "{result:?}"
            );
            assert!(output.is_empty(), "nothing on stdout");
            assert!(notes.is_empty(), "no sender reported");
        }
    }

    #[test]
    fn each_message_outcome_keeps_the_standing_of_its_sender() {
        // A confirmed `InboxOutcome::Message` is made only by the profile (its
        // sender comes from the confirmation of the open), so this test cannot
        // build one; the SDK tests and the e2e flow cover it.
        let text = || Zeroizing::new(b"text".to_vec());

        let unread = |_: &AccountId| panic!("no request is read for these outcomes");

        let unnamed = |_: &AccountId| panic!("no sender is named for these outcomes");
        let unconfirmed = InboxOutcome::UnconfirmedMessage(text());
        let unconfirmed = shown_of(unconfirmed, unread, unnamed).unwrap();
        let control = shown_of(InboxOutcome::Control, unread, unnamed).unwrap();

        assert!(matches!(unconfirmed, Some(Shown::Unconfirmed(_))));
        assert!(control.is_none(), "a control message is not shown");
    }

    /// A run that expects the message of `sender`, or of anybody.
    fn from(sender: Option<&str>) -> Expected<'_> {
        Expected {
            payload: b"",
            sender,
        }
    }

    #[test]
    fn the_lines_about_the_devices_of_the_sender_follow_its_line_and_never_reach_the_output() {
        let shown = confirmed_with(b"hello", ALICE, 2, &["1 device removed", "another line"]);

        let (result, notes, output) = handed_over_with(false, &from(None), &shown);

        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            notes,
            format!("sender: account {ALICE} device 2\n1 device removed\nanother line\n")
        );
        assert_eq!(output, b"hello");
    }

    #[test]
    fn a_message_refused_for_its_sender_prints_no_line_about_the_devices() {
        let shown = confirmed_with(b"hello", MALLORY, 2, &["1 device removed"]);

        let (result, notes, output) = handed_over_with(false, &from(Some(ALICE)), &shown);

        assert!(matches!(result, Err(CommandError::SenderMismatch)));
        assert_eq!((notes.as_str(), output.as_slice()), ("", &b""[..]));
    }

    /// The request of `account` that holds `texts`, oldest first.
    fn request(account: &str, texts: &[&[u8]], not_kept: bool) -> Shown {
        Shown::Request(ShownRequest {
            account: account.to_owned(),
            texts: texts
                .iter()
                .map(|text| Zeroizing::new(text.to_vec()))
                .collect(),
            not_kept,
        })
    }

    /// What `receive` writes to standard error for the texts of the request of `account`.
    fn request_lines(account: &str) -> String {
        format!("{UNCONFIRMED_SENDER}\nmessage request: account {account}\n")
    }

    #[test]
    fn the_texts_of_a_request_go_to_stdout_oldest_first_and_its_account_to_stderr() {
        for (texts, shown) in [
            (&[&b"only one"[..]][..], &b"only one"[..]),
            (&[b"first", b"second", b"third"], b"first\nsecond\nthird"),
        ] {
            let (notes, output) = handed_over(false, b"", &request(MALLORY, texts, false));

            assert_eq!(output, shown);
            assert_eq!(notes, request_lines(MALLORY));
        }
    }

    #[test]
    fn the_joined_texts_of_a_request_never_outgrow_their_first_buffer() {
        // A growth moves the texts and leaves the old buffer behind without a wipe.
        let texts: [&[u8]; 4] = [b"first", b"", b"third", b"fourth"];
        let Shown::Request(request) = request(MALLORY, &texts, false) else {
            panic!("a request is shown as one");
        };

        let joined = request.joined();

        assert_eq!(joined.as_slice(), b"first\n\nthird\nfourth");
        assert_eq!(joined.capacity(), b"first\n\nthird\nfourth\n".len());
    }

    #[test]
    fn a_request_that_did_not_keep_a_text_says_so_on_stderr_even_with_no_text_left() {
        for texts in [&[&b"kept"[..]][..], &[]] {
            let (notes, output) = handed_over(false, b"", &request(ALICE, texts, true));

            assert_eq!(output, texts.concat());
            assert_eq!(
                notes,
                format!("{}{REQUEST_TEXT_NOT_KEPT}\n", request_lines(ALICE))
            );
        }
    }

    #[test]
    fn expect_stdin_compares_the_newest_text_of_a_request() {
        let shown = request(ALICE, &[b"older", b"newest"], false);
        let expected = |payload| Expected {
            payload,
            sender: None,
        };

        let (matched, _notes, output) = handed_over_with(true, &expected(b"newest"), &shown);
        assert!(matched.is_ok(), "{matched:?}");
        assert_eq!(output, b"payload matches\n");
        for other in [&b"older"[..], b"older\nnewest"] {
            let (refused, _notes, output) = handed_over_with(true, &expected(other), &shown);
            assert!(matches!(refused, Err(CommandError::PayloadMismatch)));
            assert!(output.is_empty(), "a refused text is not printed");
        }
    }

    #[test]
    fn a_request_is_never_the_confirmed_sender_and_writes_nothing_with_an_expected_one() {
        let expected = Expected {
            payload: b"hello",
            sender: Some(ALICE),
        };
        for expect_stdin in [false, true] {
            let of = |account| {
                let shown = request(account, &[b"hello"], false);
                handed_over_with(expect_stdin, &expected, &shown)
            };
            let ((of_the_card, notes, output), (of_another, more_notes, more_output)) =
                (of(ALICE), of(MALLORY));

            assert!(
                matches!(of_the_card, Err(CommandError::SenderNotConfirmed)),
                "{of_the_card:?}"
            );
            assert!(
                matches!(of_another, Err(CommandError::SenderMismatch)),
                "{of_another:?}"
            );
            assert!(output.is_empty() && more_output.is_empty(), "stdout");
            assert!(notes.is_empty() && more_notes.is_empty(), "no sender");
        }
    }

    /// The text that arrived may be the one that was not kept, so an older one never matches.
    #[test]
    fn expect_stdin_matches_no_text_of_a_request_that_did_not_keep_one() {
        let expected = Expected {
            payload: b"kept",
            sender: None,
        };
        for texts in [&[&b"kept"[..]][..], &[]] {
            let shown = request(ALICE, texts, true);

            let (refused, _notes, output) = handed_over_with(true, &expected, &shown);

            assert!(
                matches!(refused, Err(CommandError::PayloadMismatch)),
                "{refused:?}"
            );
            assert!(output.is_empty(), "nothing on stdout");
        }
    }

    #[test]
    fn the_last_lines_at_a_terminal_say_that_the_sender_of_a_request_is_not_confirmed() {
        let text = format!("sender: account {ALICE} device 1");

        let seen = on_one_terminal(&request(MALLORY, &[text.as_bytes()], false));

        assert!(seen.ends_with(&format!("{text}\n{}", request_lines(MALLORY))));
    }

    #[test]
    fn a_failed_send_warns_by_the_trust_state_of_the_held_contact() {
        // The states that warn come from a real profile (the tests of
        // `commands`) and the gate from the sdk; here the mapping of the
        // answers that need no profile.
        assert_eq!(warning_after_a_failed_send(&Ok(None)), None);
        assert_eq!(
            warning_after_a_failed_send(&Ok(Some(ContactTrust::default()))),
            None
        );
        assert_eq!(
            warning_after_a_failed_send(&Err(SdkError::ClockUnusable)),
            Some(TRUST_UNREADABLE_WARNING)
        );
    }

    #[test]
    fn every_way_a_message_went_has_its_own_route_name() {
        let device = pigeon_sdk::DeviceId::new(1).unwrap();
        let routes = [
            route_of(&Delivery::Put),
            route_of(&Delivery::Intro),
            route_of(&Delivery::Unreachable(DeviceUnreachable { device })),
            route_of(&Delivery::Queued),
            route_of(&Delivery::Failed(SdkError::ClockUnusable)),
        ];
        assert_eq!(routes, ["put", "intro", "unreachable", "queued", "failed"]);
    }

    /// `show` is the step between the notices and the user: the notices of the
    /// run first, then the sender on the notes and the payload on the output.
    /// The entry is run with a real profile for its notice stream; a body that
    /// did nothing and said `Ok` writes neither.
    #[test]
    fn show_hands_the_payload_to_the_output_and_the_sender_to_the_notes() {
        let (_directory, profile) = crate::notice_support::unpublished_profile();
        let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
        let (mut notes, mut output) = (Vec::new(), Vec::new());

        deliver(
            &receive_args(false),
            b"",
            b"the decrypted payload",
            &mut notices,
            Sinks {
                notes: &mut notes,
                output: &mut output,
            },
        )
        .unwrap();

        assert_eq!(output, b"the decrypted payload");
        let notes = String::from_utf8(notes).unwrap();
        assert!(notes.starts_with("sender: account "), "{notes}");
    }

    /// `receive` with `--expect-sender` at a path that holds no card stops with
    /// the file error before any node is asked and before the card of this
    /// device is written: the entry itself is run, with a real profile and no
    /// node behind it.
    #[test]
    fn receive_refuses_an_expected_sender_card_without_a_file_and_writes_nothing() {
        // A profile whose first records a node confirmed: a messenger is refused for any other.
        let account = crate::notice_support::account_with_one_device();
        let profile = crate::notice_support::reopen(
            &account.first_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        );
        let args = ReceiveArgs {
            card_out: account.directory.path().join("own.card"),
            expect_sender: Some(account.directory.path().join("no-such.card")),
            ..receive_args(false)
        };
        let input = read_input(&b""[..], false).unwrap();
        let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let result = runtime.block_on(receive(&args, &input, &profile, &mut notices));

        assert!(
            matches!(result, Err(CommandError::File { .. })),
            "{result:?}"
        );
        assert!(
            !args.card_out.exists(),
            "no card of this device is written for a refused run"
        );
    }
}
