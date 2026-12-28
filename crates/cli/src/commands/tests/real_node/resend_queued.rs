// SPDX-License-Identifier: AGPL-3.0-only
//! `resend`, and the resend that `send` makes before a new message, against real `pigeon-node`s:
//! a copy queued while the node of the recipient's mailbox did not answer is delivered once that
//! node answers again. Two real accounts on two nodes. The recipient accepted the sender first, so
//! the sender holds the grant of the recipient's mailbox and its copies go by `Put` to the node the
//! grant names (ADR 0021 section 2.16.1), whatever node a card lists; the test freezes that node
//! and lets it run again. The grant and the reads of the recipient go through
//! the `sdk`; the commands under test are `send` and `resend`.
//!
//! A card whose every node is dead leaves the text of a known contact kept (ADR 0021 section
//! 2.6.2, "Pending"): `send` reports it as not delivered, `resend` to the dead card fails, and
//! `resend` to a live card seals it and the recipient reads it once.

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_sdk::{
    ContactCard, DeliveryState, DeviceAccount, InboxOutcome, Messenger, NetworkId, NodeRoles,
    Profile, RegistrationId,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, MessageId},
};

use super::{
    super::{
        CommandError,
        messaging::{INBOX_FIRST_NOTE, resend_through},
        receive, resend,
    },
    *,
};
use crate::args::DialArgs;
use crate::{
    args::{NetworkIdBytes, ReceiveArgs, ResendArgs, SendArgs},
    input::read_input,
    notice_support::{OneDevice, PASSWORD, account_with_one_device, reopen},
    profile::notice_reporter,
};
use send_to_a_card::card_of;

/// The network of the fixture's nodes.
pub(super) const NETWORK: &[u8] = b"public";

/// How long a read of a mailbox waits for a message that was sent already.
const WAIT: Duration = Duration::from_secs(30);

/// A plaintext above `pigeon_crypto::session::MAX_PLAINTEXT_BYTES` (252 KiB; the `cli` has no
/// crypto dependency, so the number is a copy) that the input limit (300 KiB) still reads.
const TOO_LARGE_FOR_A_MESSAGE: usize = 280 * 1024;

/// A node address that nobody listens on.
pub(super) const DEAD_NODE: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn network() -> NetworkId {
    NetworkId::new(NETWORK.to_vec()).unwrap()
}

/// The card of `account` whose mailbox node is dead and whose intro node is its real node.
fn card_with_a_dead_mailbox(account: &OneDevice) -> ContactCard {
    let account_id =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
    ContactCard::new(
        &account_id,
        &[DEAD_NODE.to_owned(), account.address.clone()],
    )
    .unwrap()
}

/// The card of `account` whose only node is dead: no list or bundle can be fetched through it.
fn card_with_only_dead_nodes(account: &OneDevice) -> ContactCard {
    let account_id =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
    ContactCard::new(&account_id, &[DEAD_NODE.to_owned()]).unwrap()
}

pub(super) fn card_file(folder: &Path, name: &str, card: &ContactCard) -> std::path::PathBuf {
    let path = folder.join(name);
    pigeon_test_support::files::write(&path, card.encode()).unwrap();
    path
}

pub(super) fn profile_args(account: &OneDevice) -> crate::args::ProfileArgs {
    crate::args::ProfileArgs {
        profile: account.first_profile.clone(),
        password_file: None,
    }
}

/// `send` of `message` from `sender` to the card in `card`.
pub(super) fn send_message(
    sender: &OneDevice,
    card: &Path,
    message: &[u8],
) -> Result<(), CommandError> {
    let args = SendArgs {
        dial: DialArgs::default(),
        profile: profile_args(sender),
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(NETWORK.to_vec()),
        to: card.to_owned(),
        card_out: None,
    };
    let input = read_input(message, false).unwrap();
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    block_on(send_typing_every_started_node(&args, &input, profile))
}

/// The arguments of a `resend` from `sender` to the card in `card`.
fn resend_args(sender: &OneDevice, card: &Path) -> ResendArgs {
    ResendArgs {
        dial: DialArgs::default(),
        profile: profile_args(sender),
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(NETWORK.to_vec()),
        to: card.to_owned(),
    }
}

/// `resend` from `sender` to the card in `card`.
pub(super) fn resend_to(sender: &OneDevice, card: &Path) -> Result<(), CommandError> {
    let args = resend_args(sender, card);
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    block_on(resend_typing_every_started_node(&args, &profile))
}

#[test]
fn the_command_itself_reads_the_card_it_is_given_and_fails_on_one_that_is_missing() {
    let sender = account_with_one_device();
    let folder = tempfile::tempdir().unwrap();
    let args = ResendArgs {
        dial: DialArgs::default(),
        profile: profile_args(&sender),
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(NETWORK.to_vec()),
        to: folder.path().join("missing.card"),
    };
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());

    let outcome = block_on(resend(&args, &profile));

    assert!(
        matches!(outcome, Err(CommandError::File { .. })),
        "the command asks nothing of a card that cannot be read: {outcome:?}"
    );
}

/// The next message of `inbox`, past the control messages: the newest text of the request in
/// `profile` for a message of an account that is not accepted.
async fn next_message<N, I>(
    profile: &Profile,
    inbox: &mut pigeon_sdk::Receiver<'_, N, I>,
) -> Vec<u8>
where
    N: pigeon_sdk::port::OwnMailboxNode,
    I: pigeon_sdk::port::IntroNode,
{
    loop {
        match inbox
            .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text) => {
                return text.to_vec();
            }
            InboxOutcome::MessageRequest { account } => {
                let texts = profile
                    .message_request_texts(&account)
                    .unwrap()
                    .into_texts();
                if let Some(newest) = texts.last() {
                    return newest.text().to_vec();
                }
            }
            InboxOutcome::Control => {}
            InboxOutcome::Linking(_) => panic!("no linking was started"),
        }
    }
}

/// The recipient reads the first message of `sender` and accepts it, so `sender` holds the grant
/// of the recipient's mailbox: the recipient's side of the setup, through the `sdk`.
fn recipient_accepts(recipient: &OneDevice, sender: &OneDevice) {
    let roles = NodeRoles::choose(std::slice::from_ref(&recipient.address)).unwrap();
    let profile = reopen(&recipient.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let messenger = Messenger::new(
            crate::notice_support::connector(),
            &profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
        assert_eq!(next_message(&profile, &mut inbox).await, b"first");
        let accepted = messenger
            .accept(&mut inbox, &card_of(sender), &network())
            .await
            .unwrap()
            .into_reply()
            .unwrap();
        assert!(accepted.taken_for_every_device());
    });
}

/// The sender reads the grant the recipient sent, so its next copy goes by `Put`.
fn sender_takes_the_grant(sender: &OneDevice) {
    let roles = NodeRoles::choose(std::slice::from_ref(&sender.address)).unwrap();
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let messenger = Messenger::new(
            crate::notice_support::connector(),
            &profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
        let outcome = inbox
            .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap();
        assert!(
            matches!(outcome, InboxOutcome::Control),
            "only the grant was sent"
        );
    });
}

/// Two accounts where the sender holds the recipient's grant: the sender sent "first" through the
/// intro queue, the recipient read it and accepted.
fn a_sender_that_holds_the_grant() -> (OneDevice, OneDevice, tempfile::TempDir) {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    let folder = tempfile::tempdir().unwrap();
    let live = card_file(folder.path(), "recipient.card", &card_of(&recipient));
    send_message(&sender, &live, b"first").unwrap();
    recipient_accepts(&recipient, &sender);
    sender_takes_the_grant(&sender);
    (sender, recipient, folder)
}

/// The messages that the recipient finds in its mailbox, in order, `count` of them.
fn recipient_reads(recipient: &OneDevice, count: usize) -> Vec<Vec<u8>> {
    let roles = NodeRoles::choose(std::slice::from_ref(&recipient.address)).unwrap();
    let profile = reopen(&recipient.first_profile, PASSWORD.as_bytes());
    block_on(async {
        let messenger = Messenger::new(
            crate::notice_support::connector(),
            &profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
        let mut read = Vec::new();
        while read.len() < count {
            read.push(next_message(&profile, &mut inbox).await);
        }
        read
    })
}

#[test]
fn a_resend_delivers_the_copy_that_the_node_of_the_grant_left_queued_once_it_answers() {
    let (sender, recipient, folder) = a_sender_that_holds_the_grant();
    let live = card_file(folder.path(), "live.card", &card_of(&recipient));
    recipient.node.pause();
    let queued = send_message(&sender, &live, b"while the node was down");
    assert!(
        matches!(queued, Err(CommandError::NotDelivered)),
        "{queued:?}"
    );
    let still = resend_to(&sender, &live);
    assert!(
        matches!(still, Err(CommandError::Sdk(_))),
        "the card lists only the frozen node, so no list can be fetched: {still:?}"
    );
    recipient.node.resume();

    let outcome = resend_to(&sender, &live);

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        recipient_reads(&recipient, 1),
        [b"while the node was down".to_vec()]
    );
    assert!(
        resend_to(&sender, &live).is_ok(),
        "a copy that left is not sent again, and nothing queued is a success"
    );
}

#[test]
fn a_send_resends_the_queued_copies_of_its_card_before_the_new_message() {
    let (sender, recipient, folder) = a_sender_that_holds_the_grant();
    let live = card_file(folder.path(), "live.card", &card_of(&recipient));
    recipient.node.pause();
    let queued = send_message(&sender, &live, b"queued one");
    assert!(
        matches!(queued, Err(CommandError::NotDelivered)),
        "{queued:?}"
    );
    recipient.node.resume();

    let outcome = send_message(&sender, &live, b"the new one");

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        recipient_reads(&recipient, 2),
        [b"queued one".to_vec(), b"the new one".to_vec()],
        "the queued copy leaves first"
    );
}

#[test]
fn a_resend_for_a_card_of_an_account_with_nothing_queued_succeeds_and_asks_no_node() {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    let folder = tempfile::tempdir().unwrap();
    // The card names a mailbox node that is dead: with nothing queued no node is asked, so the
    // command cannot fail on it.
    let dead = card_file(
        folder.path(),
        "dead.card",
        &card_with_a_dead_mailbox(&recipient),
    );

    let outcome = resend_to(&sender, &dead);

    assert!(outcome.is_ok(), "{outcome:?}");
}

#[test]
fn a_send_that_fails_still_sends_the_queued_copies_of_its_card_first() {
    let (sender, recipient, folder) = a_sender_that_holds_the_grant();
    let live = card_file(folder.path(), "live.card", &card_of(&recipient));
    recipient.node.pause();
    let queued = send_message(&sender, &live, b"queued one");
    assert!(
        matches!(queued, Err(CommandError::NotDelivered)),
        "{queued:?}"
    );
    recipient.node.resume();
    // Above the largest plaintext of a message and under the input limit: no device is sealed for.
    let too_large = vec![b'x'; TOO_LARGE_FOR_A_MESSAGE];

    let outcome = send_message(&sender, &live, &too_large);

    // Nothing of the message was committed, so it is the error of its device and not the answer
    // of a send that holds a message: a script may run the send again with another text.
    assert!(
        matches!(outcome, Err(CommandError::Sdk(_))),
        "the message is too large to send: {outcome:?}"
    );
    assert_eq!(recipient_reads(&recipient, 1), [b"queued one".to_vec()]);
}

#[test]
fn a_text_kept_while_every_node_of_the_card_is_dead_is_sealed_by_a_resend_to_a_live_card() {
    let (sender, recipient, folder) = a_sender_that_holds_the_grant();
    let dead = card_file(
        folder.path(),
        "dead.card",
        &card_with_only_dead_nodes(&recipient),
    );
    let live = card_file(folder.path(), "live.card", &card_of(&recipient));
    let kept = send_message(&sender, &dead, b"kept until a node answers");
    assert!(matches!(kept, Err(CommandError::NotDelivered)), "{kept:?}");
    let waiting = resend_to(&sender, &dead);
    assert!(
        matches!(waiting, Err(CommandError::Sdk(_))),
        "the keys cannot be fetched through a dead node: {waiting:?}"
    );

    let outcome = resend_to(&sender, &live);

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        recipient_reads(&recipient, 1),
        [b"kept until a node answers".to_vec()]
    );
    assert!(
        resend_to(&sender, &live).is_ok(),
        "a text that was sealed is not sealed again"
    );
}

#[test]
fn a_send_seals_the_text_kept_for_its_card_before_the_new_message() {
    let (sender, recipient, folder) = a_sender_that_holds_the_grant();
    let dead = card_file(
        folder.path(),
        "dead.card",
        &card_with_only_dead_nodes(&recipient),
    );
    let live = card_file(folder.path(), "live.card", &card_of(&recipient));
    let kept = send_message(&sender, &dead, b"kept one");
    assert!(matches!(kept, Err(CommandError::NotDelivered)), "{kept:?}");

    let outcome = send_message(&sender, &live, b"the new one");

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        recipient_reads(&recipient, 2),
        [b"kept one".to_vec(), b"the new one".to_vec()],
        "the kept text leaves first"
    );
}

#[test]
fn a_send_to_a_dead_card_of_an_unknown_account_fails_and_keeps_nothing() {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    let folder = tempfile::tempdir().unwrap();
    let dead = card_file(
        folder.path(),
        "dead.card",
        &card_with_only_dead_nodes(&recipient),
    );

    let refused = send_message(&sender, &dead, b"to a stranger");

    assert!(
        matches!(refused, Err(CommandError::Sdk(_))),
        "no contact, so nothing is kept: {refused:?}"
    );
    assert!(
        resend_to(&sender, &dead).is_ok(),
        "nothing is queued for an account the profile holds no contact of"
    );
}

/// The profile of `account` opened past the wait before a re-seal (72 hours, the default of the
/// outbox settings).
fn reopen_past_the_wait(account: &OneDevice) -> Profile {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let clock = ManualClock::at_unix_secs((now + Duration::from_hours(73)).as_secs());
    let environment = crate::notice_fixture_environment().with_wall_clock(clock.wall_clock());
    Profile::open_existing_in(&account.first_profile, PASSWORD.as_bytes(), &environment).unwrap()
}

/// `sender` sends "first" to `recipient` through the `sdk`: the id of the copy.
fn send_first_with_its_id(sender: &OneDevice, recipient: &OneDevice) -> MessageId {
    let roles = NodeRoles::choose(std::slice::from_ref(&sender.address)).unwrap();
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    let card = card_of(recipient);
    block_on(async {
        let messenger = Messenger::new(
            crate::notice_support::connector(),
            &profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network(), &roles).await.unwrap();
        let sent = messenger
            .send(&mut inbox, &card, &network(), b"first")
            .await
            .unwrap();
        assert!(sent.taken_for_every_device());
        sent.copies()[0].id
    })
}

/// The state of the copy `id` in `profile`.
fn state_of(profile: &Profile, id: &MessageId) -> Option<DeliveryState> {
    Messenger::new(
        crate::notice_support::connector(),
        profile,
        Arc::new(SystemClock),
    )
    .unwrap()
    .outbox_state(id)
    .unwrap()
}

/// `resend` on `profile`: its outcome and what it wrote to standard error.
fn resend_noting(args: &ResendArgs, profile: &Profile) -> (Result<(), CommandError>, String) {
    let mut notes = Vec::new();
    let outcome = block_on(resend_through(
        crate::notice_support::connector(),
        args,
        profile,
        &mut notes,
    ));
    (outcome, String::from_utf8(notes).unwrap())
}

#[test]
fn a_resend_with_an_unread_inbox_ends_nothing_and_says_to_receive_first() {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    let folder = tempfile::tempdir().unwrap();
    let id = send_first_with_its_id(&sender, &recipient);
    recipient_accepts(&recipient, &sender);
    sender_takes_the_grant(&sender);
    // The second text carries the grant of the sender, so the recipient can acknowledge.
    let to_recipient = card_file(folder.path(), "recipient.card", &card_of(&recipient));
    send_message(&sender, &to_recipient, b"second").unwrap();
    assert_eq!(recipient_reads(&recipient, 1), [b"second".to_vec()]);
    // The recipient acknowledges both texts before it sends its answer, all into the mailbox of
    // the sender, which nothing reads until `receive` below.
    let back = card_file(folder.path(), "sender.card", &card_of(&sender));
    send_message(&recipient, &back, b"the answer").unwrap();
    let args = resend_args(&sender, &to_recipient);
    let profile = reopen_past_the_wait(&sender);

    let (outcome, notes) = resend_noting(&args, &profile);

    assert!(outcome.is_ok(), "a waiting copy is no failure: {outcome:?}");
    assert_eq!(notes, format!("{INBOX_FIRST_NOTE}\n"));
    assert_eq!(state_of(&profile, &id), Some(DeliveryState::Sent));

    let read = ReceiveArgs {
        dial: DialArgs::default(),
        profile: profile_args(&sender),
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(NETWORK.to_vec()),
        card_out: folder.path().join("own.card"),
        timeout_secs: WAIT.as_secs(),
        expect_stdin: true,
        expect_sender: None,
    };
    let input = read_input(&b"the answer"[..], false).unwrap();
    let mut notices = notice_reporter(&profile).unwrap();
    block_on(receive(&read, &input, &profile, &mut notices)).unwrap();
    // As the note says: again, until it finds no message.
    let last = ReceiveArgs {
        timeout_secs: 1,
        ..read
    };
    let ended = block_on(receive(&last, &input, &profile, &mut notices));
    assert!(
        matches!(ended, Err(CommandError::Sdk(SdkError::NothingReceived))),
        "{ended:?}"
    );
    assert_eq!(state_of(&profile, &id), Some(DeliveryState::Acknowledged));

    let (outcome, notes) = resend_noting(&args, &profile);

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(notes, "", "nothing waits any more");
}
