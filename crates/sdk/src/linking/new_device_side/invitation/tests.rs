// SPDX-License-Identifier: AGPL-3.0-only
//! What one read hands the checks (ADR 0025 section 2.8.3, N6): the fresh
//! blobs, the names to confirm and whether the answer was full. The rule that
//! says full is in `read_answer/tests.rs`. It also tests when the check code is
//! shown and which bundle it is made from, and the polling floor.

use pigeon_crypto::identity_records::linking_bundle::{
    bundle::LinkingBundle, verified::VerifiedLinkingBundle,
};
use pigeon_platform::clock::ManualClock;

use super::*;
use crate::linking::test_support::{
    NewDevice, ScriptedConnector, manual_clock, millis_now, node_address,
};

fn answer_of(fresh: usize, full: bool) -> ReadAnswer {
    ReadAnswer {
        fresh: vec![vec![0_u8]; fresh],
        names: Vec::new(),
        full,
    }
}

#[test]
fn a_full_answer_with_nothing_fresh_is_still_full_and_reads_as_empty() {
    let round = round_of_read(answer_of(0, true));
    assert!(round.full);
    assert_eq!(round.outcome, PollOutcome::Empty);
}

#[test]
fn fresh_blobs_are_handed_out_and_an_empty_read_is_empty() {
    let fresh = round_of_read(answer_of(1, false));
    assert_eq!(fresh.outcome, PollOutcome::Blobs(vec![vec![0_u8]]));
    assert!(!fresh.full);
    assert_eq!(
        round_of_read(answer_of(0, false)).outcome,
        PollOutcome::Empty
    );
}

#[test]
fn the_names_of_an_answer_travel_with_the_round() {
    let name = IntroBlobName::new([5; 32]);
    let round = round_of_read(ReadAnswer {
        fresh: Vec::new(),
        names: vec![name],
        full: false,
    });
    assert_eq!(round.names, vec![name]);
}

#[test]
fn an_expired_or_restarted_round_is_never_full_and_confirms_nothing() {
    for round in [
        round_of(PollOutcome::Expired),
        round_of(PollOutcome::Restarted),
    ] {
        assert!(!round.full);
        assert_eq!(round.names, Vec::<IntroBlobName>::new());
    }
}

/// A published invitation over a scripted node, and a handle on that node's
/// counters.
async fn published_invitation() -> (Invitation<ScriptedConnector>, ScriptedConnector) {
    let (invitation, node, _clock) = published_invitation_on_a_clock().await;
    (invitation, node)
}

/// As [`published_invitation`], with the manual clock the invitation reads.
async fn published_invitation_on_a_clock() -> (
    Invitation<ScriptedConnector>,
    ScriptedConnector,
    Arc<ManualClock>,
) {
    let clock = manual_clock();
    let placeholder = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let (address, peer) = node_address();
    let connector = ScriptedConnector::serving(&peer, &placeholder.bundle);
    let node = connector.sibling();
    let invitation = Invitation::publish(connector, &[address], Arc::clone(&clock) as _)
        .await
        .expect("published");
    (invitation, node, clock)
}

#[tokio::test]
async fn after_a_corrected_time_the_check_code_is_the_one_of_the_accepted_bundle() {
    let clock = manual_clock();
    let own_time_ms = millis_now(clock.as_ref());
    let node_time_ms = own_time_ms + 400_000;
    let placeholder = NewDevice::new(clock.as_ref(), own_time_ms);
    let (address, peer) = node_address();
    let connector = ScriptedConnector::serving(&peer, &placeholder.bundle);
    connector.refuse_publishes_with(vec![TransportError::TimestampRefused { node_time_ms }]);
    let mut node = connector
        .connect_linking(&crate::NetworkId::public(), &address)
        .await
        .expect("node");

    let invitation = Invitation::publish(connector, &[address], clock as _)
        .await
        .expect("the corrected bundle is accepted");

    let temporary_id = invitation.identity().expect("live").temporary_id();
    let bytes = node
        .fetch_linking_bundle(temporary_id.as_bytes())
        .await
        .expect("the bundle the node accepted");
    let bundle = LinkingBundle::parse(bytes.as_bytes()).expect("parses");
    let accepted = VerifiedLinkingBundle::verify(bundle).expect("verifies");
    assert_eq!(accepted.created_at_ms(), node_time_ms, "the corrected one");
    assert_eq!(invitation.check_code(), Ok(CheckCode::of_bundle(&accepted)));
}

#[tokio::test]
async fn the_check_code_is_shown_exactly_while_the_code_is() {
    let (invitation, _node, clock) = published_invitation_on_a_clock().await;
    assert!(invitation.code().is_ok() && invitation.check_code().is_ok());

    clock.advance(INVITATION_LIFETIME);
    assert_eq!(invitation.code().err(), Some(LinkingError::CodeExpired));
    assert_eq!(invitation.check_code(), Err(LinkingError::CodeExpired));

    clock.advance(DELIVERY_GRACE);
    assert_eq!(invitation.code().err(), Some(LinkingError::Ended));
    assert_eq!(invitation.check_code(), Err(LinkingError::Ended));
}

fn floor_error() -> LinkingError {
    LinkingError::PollIntervalBelowFloor {
        minimum: MIN_RECEIVE_POLL_INTERVAL,
    }
}

#[tokio::test]
async fn next_event_refuses_a_zero_interval_before_reading_the_node() {
    let (mut invitation, node) = published_invitation().await;
    // A blob waits, so a missing check would read it and return it instead of
    // looping forever.
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::ZERO).await;

    assert_eq!(outcome, Err(floor_error()));
    assert_eq!(node.read_count(), 0, "the refusal comes before any read");
}

#[tokio::test]
async fn next_event_refuses_an_interval_one_millisecond_below_the_floor_before_reading_the_node() {
    let (mut invitation, node) = published_invitation().await;
    // A blob waits, so a missing check would read it and return it instead of
    // looping forever.
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::from_millis(499)).await;

    assert_eq!(outcome, Err(floor_error()));
    assert_eq!(node.read_count(), 0, "the refusal comes before any read");
}

#[tokio::test]
async fn next_event_accepts_an_interval_exactly_at_the_floor() {
    let (mut invitation, node) = published_invitation().await;
    node.puts.lock().expect("puts").push(b"blob".to_vec());

    let outcome = invitation.next_event(Duration::from_millis(500)).await;

    assert_eq!(outcome, Ok(PollOutcome::Blobs(vec![b"blob".to_vec()])));
    assert_eq!(node.read_count(), 1);
}

/// A timer whose sleeps end at once, record every duration they were asked for and, when polled,
/// leave a blob in the temporary queue, so the read after the wait finds it.
struct PuttingTimer {
    asked: std::sync::Mutex<Vec<Duration>>,
    puts: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl Timer for PuttingTimer {
    fn sleep(&self, duration: Duration) -> pigeon_crypto::clock::TimerSleep {
        self.asked.lock().expect("asked").push(duration);
        let puts = Arc::clone(&self.puts);
        Box::pin(async move { puts.lock().expect("puts").push(b"blob".to_vec()) })
    }
}

#[tokio::test]
async fn next_event_waits_the_interval_on_the_timer_it_was_given_and_reads_again() {
    let (invitation, node) = published_invitation().await;
    let timer = Arc::new(PuttingTimer {
        asked: std::sync::Mutex::default(),
        puts: Arc::clone(&node.puts),
    });
    let mut invitation = invitation.with_timer(Arc::clone(&timer) as Arc<dyn Timer>);
    let interval = Duration::from_millis(1_234);

    let outcome = invitation.next_event(interval).await;

    assert_eq!(outcome, Ok(PollOutcome::Blobs(vec![b"blob".to_vec()])));
    assert_eq!(*timer.asked.lock().expect("asked"), vec![interval]);
    assert_eq!(node.read_count(), 2, "an empty read, the wait, the read");
}

#[test]
fn the_linking_floor_error_names_only_the_floor() {
    assert_eq!(
        floor_error().to_string(),
        "the poll interval is below the floor of 500 ms"
    );
}

fn junk(index: u8) -> Vec<u8> {
    vec![index; 64]
}

#[tokio::test]
async fn a_blob_that_comes_back_after_a_failed_confirm_is_named_again_but_not_handed_out_again() {
    let (mut invitation, node) = published_invitation().await;
    node.puts
        .lock()
        .expect("puts")
        .extend([junk(1), junk(2), junk(3)]);
    let first = invitation.poll_round().await.expect("first read");
    assert_eq!(
        first.outcome,
        PollOutcome::Blobs(vec![junk(1), junk(2), junk(3)])
    );
    node.fail_next_confirms(1);
    assert!(invitation.confirm(&first.names).await.is_err());

    let second = invitation.poll_round().await.expect("second read");

    assert_eq!(second.outcome, PollOutcome::Empty, "judged once");
    assert_eq!(second.names, first.names, "and confirmed again");
    assert_eq!(invitation.confirm(&second.names).await, Ok(()));
    assert_eq!(node.queued(), 0);
}

#[tokio::test]
async fn a_blob_written_behind_the_deleted_ones_is_not_skipped() {
    // The positional skip of the first version took the first `n` blobs of
    // every answer for read, so after a confirm deleted `n` blobs the next one
    // was never handed out.
    let (mut invitation, node) = published_invitation().await;
    node.puts
        .lock()
        .expect("puts")
        .extend([junk(1), junk(2), junk(3)]);
    let first = invitation.poll_round().await.expect("first read");
    invitation.confirm(&first.names).await.expect("confirmed");
    node.puts.lock().expect("puts").push(junk(4));

    let second = invitation.poll_round().await.expect("second read");

    assert_eq!(second.outcome, PollOutcome::Blobs(vec![junk(4)]));
}

#[tokio::test]
async fn nothing_is_sent_to_confirm_no_names() {
    let (mut invitation, node) = published_invitation().await;

    assert_eq!(invitation.confirm(&[]).await, Ok(()));

    assert_eq!(node.confirms(), Vec::<Vec<IntroBlobName>>::new());
}

#[tokio::test]
async fn a_confirm_names_at_most_one_answer_of_blobs() {
    let (mut invitation, node) = published_invitation().await;
    let names: Vec<IntroBlobName> = (0..=u8::try_from(MAX_GET_BLOBS).expect("fits"))
        .map(|index| IntroBlobName::new([index; 32]))
        .collect();

    assert_eq!(invitation.confirm(&names).await, Ok(()));

    assert_eq!(node.confirms()[0].len(), MAX_GET_BLOBS);
}

#[tokio::test]
async fn a_restart_forgets_the_names_handed_out() {
    let (mut invitation, node) = published_invitation().await;
    node.puts.lock().expect("puts").push(junk(1));
    assert_eq!(
        invitation.poll().await,
        Ok(PollOutcome::Blobs(vec![junk(1)]))
    );
    node.fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    assert_eq!(invitation.poll().await, Ok(PollOutcome::Restarted));

    // A new invitation has a new queue: what it holds is new to it.
    assert_eq!(
        invitation.poll().await,
        Ok(PollOutcome::Blobs(vec![junk(1)]))
    );
}

#[tokio::test]
async fn a_restart_closes_the_old_invitation_before_it_publishes_again() {
    let (mut invitation, node) = published_invitation().await;
    node.fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    assert_eq!(invitation.poll().await, Ok(PollOutcome::Restarted));
    assert_eq!(node.closed(), 1);
}

#[tokio::test]
async fn a_refused_close_does_not_stop_the_restart() {
    let (mut invitation, node) = published_invitation().await;
    node.fail_closes_with(vec![TransportError::Rejected(ErrorCode::QuotaExceeded)]);
    node.fail_reads_with(vec![TransportError::Rejected(ErrorCode::Denied)]);
    assert_eq!(invitation.poll().await, Ok(PollOutcome::Restarted));
    assert_eq!(node.closed(), 1);
    assert!(invitation.code().is_ok(), "the new invitation is live");
}
