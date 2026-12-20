// SPDX-License-Identifier: AGPL-3.0-only
//! The wait of `approve-link` for the new device (up to 10 minutes) over real
//! `pigeon-node`s: an ordinary message that arrives during the wait is left at
//! the node, unconfirmed, and the next `receive` shows it. The linking is real
//! up to the send (offer, gate, `send_linking`); the new device never replies,
//! so the wait runs until the test raises Ctrl-C. The message is a first message
//! of another real account, which reaches the approving device's intro queue,
//! the other source the wait reads. A second test takes the node away during the
//! wait: the wait pauses between its tries and does not reconnect in a loop.

use std::{
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_platform::{clock::SystemClock, monotonic::SuspendCountingClock};
use pigeon_sdk::linking::NewDeviceLinking;

use super::{send_to_a_card::card_of, *};
use crate::{
    args::{ApproveLinkArgs, NetworkIdBytes, ReceiveArgs, SendArgs},
    commands::{
        CommandError,
        linking::{Interrupt, Lines, LinkingFailure, gate, offer, send_and_list},
        receive,
        sinks::Sinks,
    },
    input::read_input,
    notice_support::reopen,
    notices::NoticeReporter,
    scripted::Scripted,
};

/// The longest any part of the test may take before it is called hung.
const DEADLINE: Duration = Duration::from_secs(120);

/// Runs `future` on a runtime like the commands' own, under [`DEADLINE`].
fn run_bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    block_on(async {
        tokio::time::timeout(DEADLINE, future)
            .await
            .expect("the part of the test ended in time")
    })
}

/// What the sender writes while the approving device waits.
const MESSAGE: &[u8] = b"an ordinary message that arrives during the wait";

/// How long the wait runs after the message was sent, so that the approving
/// device reads its mailbox and intro queue several times (every 500 ms). Stays
/// a fixed time: those reads leave no event, log line or counter that the test
/// can see, and what they must not do (take the message) shows only afterwards.
const WAIT_AFTER_THE_SEND: Duration = Duration::from_secs(4);

/// The line of the approving device once the account left: the wait for the new
/// device starts with it.
const SENT_LINE: &str = "Account sent to the new device.";

/// How long the wait may take to start: a guard against a hang, not a pace.
const WAIT_STARTS_WITHIN: Duration = Duration::from_secs(30);

/// The notes of the command, shared so that the test reads them while the
/// command runs.
#[derive(Clone, Default)]
struct SharedNotes(Arc<Mutex<Vec<u8>>>);

impl Write for SharedNotes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedNotes {
    fn has(&self, text: &str) -> bool {
        String::from_utf8_lossy(&self.0.lock().unwrap()).contains(text)
    }

    /// Resolves once the notes hold `text`; panics after [`WAIT_STARTS_WITHIN`].
    async fn until_they_hold(&self, text: &str) {
        let started = tokio::time::Instant::now();
        while !self.has(text) {
            assert!(
                started.elapsed() < WAIT_STARTS_WITHIN,
                "the notes held no {text:?} within {WAIT_STARTS_WITHIN:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The `approve-link` arguments of `approver`, on its own node.
fn approve_args(approver: &OneDevice) -> ApproveLinkArgs {
    ApproveLinkArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile: approver.first_profile.clone(),
            password_file: None,
        },
        node: approver.address.clone(),
        network: NetworkIdBytes(b"public".to_vec()),
    }
}

#[test]
fn an_ordinary_message_that_arrives_while_approve_link_waits_is_shown_by_the_next_receive() {
    let approver = account_with_one_device();
    let sender = account_with_one_device();
    let folder = tempfile::tempdir().unwrap();
    let card_file = folder.path().join("approver.card");
    pigeon_test_support::files::write(&card_file, card_of(&approver).encode()).unwrap();
    let profile = reopen(&approver.first_profile, PASSWORD.as_bytes());
    let sending = SendArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile: sender.first_profile.clone(),
            password_file: None,
        },
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        to: card_file,
        card_out: None,
    };
    let approving = approve_args(&approver);

    let (waited, sent) = run_bounded(async {
        let invitation = NewDeviceLinking::publish(
            crate::notice_support::connector(),
            std::slice::from_ref(&approver.address),
            std::sync::Arc::new(SystemClock),
            SuspendCountingClock::process(),
        )
        .await
        .unwrap();
        let code = invitation.code().unwrap().to_text();
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await
        .unwrap();
        let mut lines = Lines::new(Scripted::piped(format!("{PASSWORD}\nyes\n").as_bytes()));
        let authorization = gate(
            &profile,
            &mut lines,
            false,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await
        .unwrap();
        let (mut interrupt, raise) = Interrupt::on_demand();
        let (mut out, mut notes) = (Vec::new(), SharedNotes::default());
        let watched = notes.clone();
        let wait = Box::pin(send_and_list(
            &approving,
            &profile,
            offered.confirm_displayed_match(),
            authorization,
            &mut lines,
            &mut interrupt,
            Sinks {
                notes: &mut notes,
                output: &mut out,
            },
        ));
        let send_meanwhile = async {
            watched.until_they_hold(SENT_LINE).await;
            let input = read_input(MESSAGE, false).unwrap();
            let sender_profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
            let sent = Box::pin(send_typing_every_started_node(
                &sending,
                &input,
                sender_profile,
            ))
            .await;
            tokio::time::sleep(WAIT_AFTER_THE_SEND).await;
            raise.send(true).unwrap();
            sent
        };
        tokio::join!(wait, send_meanwhile)
    });

    assert!(
        matches!(
            waited,
            Err(CommandError::Linking(LinkingFailure::CancelledAfterSend))
        ),
        "the wait ran until Ctrl-C: {waited:?}"
    );
    assert!(sent.is_ok(), "the message was sent: {sent:?}");

    assert_the_next_receive_shows_the_message(&approver, folder.path(), &profile);
}

/// The approver, who was away from the node while the message arrived, runs `receive` and gets it.
fn assert_the_next_receive_shows_the_message(
    approver: &OneDevice,
    folder: &std::path::Path,
    profile: &pigeon_sdk::Profile,
) {
    let receiving = ReceiveArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile: approver.first_profile.clone(),
            password_file: None,
        },
        node: vec![approver.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        card_out: folder.join("approver-receive.card"),
        timeout_secs: 20,
        expect_stdin: true,
        expect_sender: None,
    };
    let expected = read_input(MESSAGE, false).unwrap();
    let mut notices = NoticeReporter::new(profile.own_device_events().unwrap());

    let received = run_bounded(Box::pin(receive(
        &receiving,
        &expected,
        profile,
        &mut notices,
    )));

    assert!(
        received.is_ok(),
        "the message that arrived during the wait was left at the node and receive shows it: {received:?}"
    );
}

/// How long the wait runs against a node that is gone.
const WINDOW_WITHOUT_A_NODE: Duration = Duration::from_millis(2500);

/// The most failed reads the wait may log in [`WINDOW_WITHOUT_A_NODE`]: a try at the start and
/// one after each pause of a second, each reading the two sources. A wait that does not pause
/// reads again at once and logs thousands.
const MOST_FAILED_READS: usize = 12;

/// The target of the receiver, which logs every read of a source that failed.
const RECEIVER_TARGET: &str = "pigeon_sdk::messenger::receiver";

/// Counts the warnings of the receiver; the one subscriber of the test process.
struct FailedReads(Arc<AtomicUsize>);

impl tracing::Subscriber for FailedReads {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let metadata = event.metadata();
        if *metadata.level() == tracing::Level::WARN
            && metadata.target().starts_with(RECEIVER_TARGET)
        {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn the_wait_of_approve_link_pauses_between_its_tries_when_the_node_is_gone() {
    let approver = account_with_one_device();
    let profile = reopen(&approver.first_profile, PASSWORD.as_bytes());
    let approving = approve_args(&approver);
    let failed_reads = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::set_global_default(FailedReads(Arc::clone(&failed_reads))).unwrap();
    let address = approver.address.clone();
    let node = approver.node;

    let (waited, reads) = run_bounded(async {
        let invitation = NewDeviceLinking::publish(
            crate::notice_support::connector(),
            std::slice::from_ref(&address),
            std::sync::Arc::new(SystemClock),
            SuspendCountingClock::process(),
        )
        .await
        .unwrap();
        let code = invitation.code().unwrap().to_text();
        let offered = offer(
            &profile,
            &crate::notice_support::connector(),
            &code,
            &mut Interrupt::never(),
        )
        .await
        .unwrap();
        let mut lines = Lines::new(Scripted::piped(format!("{PASSWORD}\nyes\n").as_bytes()));
        let authorization = gate(
            &profile,
            &mut lines,
            false,
            &mut Interrupt::never(),
            &mut Vec::new(),
        )
        .await
        .unwrap();
        let (mut interrupt, raise) = Interrupt::on_demand();
        let (mut out, mut notes) = (Vec::new(), SharedNotes::default());
        let watched = notes.clone();
        let wait = Box::pin(send_and_list(
            &approving,
            &profile,
            offered.confirm_displayed_match(),
            authorization,
            &mut lines,
            &mut interrupt,
            Sinks {
                notes: &mut notes,
                output: &mut out,
            },
        ));
        let take_the_node_away = async {
            watched.until_they_hold(SENT_LINE).await;
            drop(node);
            let before = failed_reads.load(Ordering::Relaxed);
            tokio::time::sleep(WINDOW_WITHOUT_A_NODE).await;
            let reads = failed_reads.load(Ordering::Relaxed) - before;
            raise.send(true).unwrap();
            reads
        };
        tokio::join!(wait, take_the_node_away)
    });

    assert!(
        matches!(
            waited,
            Err(CommandError::Linking(LinkingFailure::CancelledAfterSend))
        ),
        "the wait ran until Ctrl-C: {waited:?}"
    );
    assert!(
        reads >= 1,
        "the wait tried the node again: {reads} failed reads"
    );
    assert!(
        reads <= MOST_FAILED_READS,
        "the wait paused between its tries: {reads} failed reads in {WINDOW_WITHOUT_A_NODE:?}"
    );
}
