// SPDX-License-Identifier: AGPL-3.0-only
//! `receive` against real `pigeon-node`s reads a message at its notice, not at a poll (ADR 0036
//! section 2.4). The SDK wait subscribes one fallback poll after the start and, once the stream
//! is up, reads only at a notice. The fallback poll here is 30 s, the message is sent at 33 s and
//! the command waits 58 s: a receiver that polled would read the message at 60 s, after its
//! window, so only the notice can show it. The command adds no wait of its own. Two real
//! accounts on two nodes; the sender sends to the card that `receive` wrote.

use std::{path::Path, time::Duration};

use super::super::messaging::receive_with_fallback_poll;
use super::*;
use crate::args::DialArgs;
use crate::{
    args::{NetworkIdBytes, ReceiveArgs, SendArgs},
    input::read_input,
    notice_support::{PASSWORD, reopen},
    notices::NoticeReporter,
};

/// The fallback poll of the receiver, and so the time after which its stream comes up.
const FALLBACK_POLL: Duration = Duration::from_secs(30);

/// How long `receive` waits, in seconds: long enough for the send after [`STREAM_IS_UP`], and
/// shorter than two fallback polls, so that a poll could not read the message in time.
const RECEIVE_TIMEOUT_SECS: u64 = 58;

/// The longest the two commands may take before the test is called hung: well before the test
/// runner would kill it, so that its nodes still stop and remove their files.
const DEADLINE: Duration = Duration::from_secs(90);

/// The pause between the card of the receiver and the send: past the first fallback poll, where
/// the stream is up and nothing polls any more.
const STREAM_IS_UP: Duration = Duration::from_secs(33);

/// How often the sender looks for the card of the receiver.
const CARD_LOOK_EVERY: Duration = Duration::from_millis(100);

const MESSAGE: &[u8] = b"a message that arrives while receive waits for a notice";

/// Completes when `receive` has written the card at `path`.
async fn card_written(path: &Path) {
    while !path.exists() {
        tokio::time::sleep(CARD_LOOK_EVERY).await;
    }
}

/// `send` of [`MESSAGE`] from `sender` to the card `receive` writes at `card`, once it exists.
async fn send_when_the_card_exists(sender: &OneDevice, card: &Path) -> Result<(), CommandError> {
    card_written(card).await;
    tokio::time::sleep(STREAM_IS_UP).await;
    let args = SendArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile: sender.first_profile.clone(),
            password_file: None,
        },
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        to: card.to_owned(),
        card_out: None,
    };
    let input = read_input(MESSAGE, false).unwrap();
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    send_typing_every_started_node(&args, &input, profile).await
}

#[test]
fn receive_reads_a_message_sent_after_the_stream_is_up_at_its_notice_before_the_next_poll() {
    let inbox_owner = account_with_one_device();
    let sender = account_with_one_device();
    let folder = tempfile::tempdir().unwrap();
    let card = folder.path().join("receiver.card");
    let args = ReceiveArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile: inbox_owner.first_profile.clone(),
            password_file: None,
        },
        node: vec![inbox_owner.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        card_out: card.clone(),
        timeout_secs: RECEIVE_TIMEOUT_SECS,
        expect_stdin: true,
        expect_sender: None,
    };
    let expected = read_input(MESSAGE, false).unwrap();
    let profile = reopen(&inbox_owner.first_profile, PASSWORD.as_bytes());
    let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());

    let (received, sent) = block_on(async {
        tokio::time::timeout(DEADLINE, async {
            tokio::join!(
                Box::pin(receive_with_fallback_poll(
                    &args,
                    &expected,
                    &profile,
                    &mut notices,
                    FALLBACK_POLL,
                )),
                send_when_the_card_exists(&sender, &card),
            )
        })
        .await
        .expect("the test ends in time")
    });

    assert!(sent.is_ok(), "the message was sent: {sent:?}");
    assert!(
        received.is_ok(),
        "the message was read at its notice, before the next poll was due: {received:?}"
    );
}
