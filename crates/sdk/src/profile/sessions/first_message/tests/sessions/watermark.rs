// SPDX-License-Identifier: AGPL-3.0-only
//! The sender-time verdict on real profiles (ADR 0021 section 2.6.2, "Seen message ids
//! (receiver)"): a copy whose id left the seen set and whose sender time is at or below the
//! watermark of its sender or the floor is refused and never acknowledged; a sender time more than
//! an hour ahead of the receiver's clock is refused before the set is read. Every refusal commits
//! the session step and writes nothing else. Real `SQLCipher` files, real libsignal sessions; the
//! only double is the directory connection.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::clock::ManualClock;
use pigeon_store::seen_messages::{floor_row_name, settle_in, shown_row_name, watermark_row_name};

use super::seen_messages::{
    bob_accepted_alice, bob_wrote_first, entry, established, id, open_in, send_id, send_id_at,
    texts,
};
use super::*;
use crate::profile::history::fault_hook;

/// The sender time every test copy carries unless it names another.
const SENT: u64 = crate::test_network::SENT_MS;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// The value of a watermark or a floor record of `time_ms`.
fn mark_value(time_ms: u64) -> Vec<u8> {
    let mut value = vec![0x01];
    value.extend_from_slice(&time_ms.to_be_bytes());
    value
}

/// `owner` holds the watermark `time_ms` for the account of `sender`.
fn plant_watermark(owner: &Party, sender: &Party, time_ms: u64) {
    owner.plant_row_at(
        &watermark_row_name(&sender.account_id()),
        &mark_value(time_ms),
    );
}

/// `owner` holds the floor `time_ms`.
fn plant_floor(owner: &Party, time_ms: u64) {
    owner.plant_row_at(floor_row_name(), &mark_value(time_ms));
}

/// Every record of the families a refused copy must leave alone, with its value.
fn kept_rows(owner: &Party) -> Vec<(String, Vec<u8>)> {
    let mut rows = Vec::new();
    for prefix in ["seen-message.", "history.", "contact.", "grant."] {
        for name in owner.profile.database.names_with_prefix(prefix).unwrap() {
            let value = owner.profile.database.get(&name).unwrap().unwrap();
            rows.push((name, value.to_vec()));
        }
    }
    rows
}

/// The error of an open that was refused.
fn refusal(result: Result<Received, ReceiveError>) -> ReceiveError {
    result.expect_err("the open was refused")
}

/// The wall clock of the receiver in the tests of the clock: a little after the send.
fn clock_after_the_send() -> (ManualClock, u64) {
    let now_ms = SENT + 10_000;
    (
        ManualClock::at(UNIX_EPOCH + Duration::from_millis(now_ms)),
        now_ms,
    )
}

/// Alice and Bob, the established pair of the tests, with Bob's wall clock on `clock`.
async fn established_on(clock: &ManualClock) -> (Party, Party) {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let mut alice = party("alice", 3).await;
    let mut bob = party_in("bob", 3, 1, &environment).await;
    send(&bob, &mut alice, b"lost in transit").await.unwrap();
    let first = send_id(&alice, &mut bob, b"first", id(1)).await;
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    let reply = send(&bob, &mut alice, b"reply").await.unwrap();
    open(&alice, &reply).unwrap();
    (alice, bob)
}

#[tokio::test]
async fn a_copy_at_the_watermark_is_refused_and_one_millisecond_above_it_is_shown() {
    let (alice, mut bob) = established().await;
    plant_watermark(&bob, &alice, SENT + 5_000);
    let at = send_id_at(&alice, &mut bob, b"at", id(7), SENT + 5_000).await;
    let above = send_id_at(&alice, &mut bob, b"above", id(8), SENT + 5_001).await;

    let refused = refusal(open(&bob, &at));
    let shown = open(&bob, &above);

    assert!(
        matches!(refused, ReceiveError::AtOrBelowWatermark),
        "{refused:?}"
    );
    assert_eq!(shown.unwrap().as_slice(), b"above");
    assert!(entry(&bob, &alice, &id(7)).is_none());
    assert!(entry(&bob, &alice, &id(8)).is_some());
}

#[tokio::test]
async fn a_copy_at_the_floor_is_refused_and_one_millisecond_above_it_is_shown() {
    let (alice, mut bob) = established().await;
    plant_floor(&bob, SENT + 5_000);
    let at = send_id_at(&alice, &mut bob, b"at", id(7), SENT + 5_000).await;
    let above = send_id_at(&alice, &mut bob, b"above", id(8), SENT + 5_001).await;

    let refused = refusal(open(&bob, &at));

    assert!(
        matches!(refused, ReceiveError::AtOrBelowWatermark),
        "{refused:?}"
    );
    assert_eq!(open(&bob, &above).unwrap().as_slice(), b"above");
}

#[tokio::test]
async fn the_larger_of_the_watermark_and_the_floor_decides() {
    for (watermark, floor) in [(SENT + 9_000, SENT + 3_000), (SENT + 1_000, SENT + 9_000)] {
        let (alice, mut bob) = established().await;
        plant_watermark(&bob, &alice, watermark);
        plant_floor(&bob, floor);
        let between = send_id_at(&alice, &mut bob, b"between", id(7), SENT + 6_000).await;
        let at_the_larger = send_id_at(&alice, &mut bob, b"top", id(8), SENT + 9_000).await;
        let above = send_id_at(&alice, &mut bob, b"above", id(9), SENT + 9_001).await;

        assert!(matches!(
            refusal(open(&bob, &between)),
            ReceiveError::AtOrBelowWatermark
        ));
        assert!(matches!(
            refusal(open(&bob, &at_the_larger)),
            ReceiveError::AtOrBelowWatermark
        ));
        assert_eq!(open(&bob, &above).unwrap().as_slice(), b"above");
    }
}

#[tokio::test]
async fn the_watermark_of_one_sender_refuses_nothing_of_another() {
    let (alice, mut bob) = established().await;
    let carol = party("carol", 3).await;
    plant_watermark(&bob, &carol, SENT + 5_000);
    let copy = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;

    assert_eq!(open(&bob, &copy).unwrap().as_slice(), b"hello");
}

#[tokio::test]
async fn a_refused_copy_commits_the_session_step_and_writes_no_history_contact_grant_or_seen_record()
 {
    let (alice, mut bob) = established().await;
    plant_watermark(&bob, &alice, SENT + 5_000);
    let refused = send_id_at(&alice, &mut bob, b"old", id(7), SENT).await;
    let next = send_id_at(&alice, &mut bob, b"next", id(8), SENT + 6_000).await;
    let before = kept_rows(&bob);

    let error = refusal(open(&bob, &refused));

    assert!(
        matches!(error, ReceiveError::AtOrBelowWatermark),
        "{error:?}"
    );
    assert_eq!(kept_rows(&bob), before, "nothing was written");
    assert_eq!(texts(&bob, &alice), [b"first".to_vec()]);
    // The step is stored: the next copy of the session opens, and the refused blob is a replay.
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"next");
    assert!(open(&bob, &refused).is_err());
}

#[tokio::test]
async fn a_refusal_owes_no_acknowledgement_even_to_an_accepted_correspondent() {
    let (alice, mut bob) = bob_accepted_alice().await;
    plant_watermark(&bob, &alice, SENT + 5_000);
    let old = send_id_at(&alice, &mut bob, b"old", id(7), SENT).await;
    let mut inbox = bob.profile.inbox(clock());

    let refused = open_in(&bob, &mut inbox, &old).err();

    assert!(
        matches!(refused, Some(ReceiveError::AtOrBelowWatermark)),
        "{refused:?}"
    );
    assert!(
        inbox.take_duplicate_ack().is_none(),
        "a refusal is never acknowledged"
    );
}

#[tokio::test]
async fn a_hit_in_the_set_is_a_duplicate_even_when_its_time_is_below_the_watermark() {
    let (alice, mut bob) = established().await;
    let first = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let again = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello");
    plant_watermark(&bob, &alice, SENT + 5_000);

    let error = refusal(open(&bob, &again));

    assert!(matches!(error, ReceiveError::AlreadyShown), "{error:?}");
}

#[tokio::test]
async fn a_session_starting_copy_at_or_below_the_watermark_is_refused_and_its_session_is_stored() {
    let (mut alice, mut bob) = bob_wrote_first().await;
    plant_watermark(&bob, &alice, SENT + 5_000);
    let first = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    assert!(starts_session(&first));
    let row_before = bob.row_for(&alice);

    let error = refusal(open(&bob, &first));

    assert!(
        matches!(error, ReceiveError::AtOrBelowWatermark),
        "{error:?}"
    );
    assert_ne!(
        bob.row_for(&alice),
        row_before,
        "the session step is stored"
    );
    assert_eq!(texts(&bob, &alice), Vec::<Vec<u8>>::new());
    assert!(entry(&bob, &alice, &id(7)).is_none());
    // The session the refused message advanced carries the next one.
    let reply = send(&bob, &mut alice, b"reply").await.unwrap();
    open(&alice, &reply).unwrap();
    let next = send_id_at(&alice, &mut bob, b"next", id(8), SENT + 6_000).await;
    assert_eq!(open(&bob, &next).unwrap().as_slice(), b"next");
}

#[tokio::test]
async fn a_sender_time_of_now_plus_one_hour_is_shown_and_one_millisecond_more_is_refused_as_ahead()
{
    let (clock, now_ms) = clock_after_the_send();
    let (alice, mut bob) = established_on(&clock).await;
    let limit = send_id_at(&alice, &mut bob, b"limit", id(7), now_ms + HOUR_MS).await;
    let over = send_id_at(&alice, &mut bob, b"over", id(8), now_ms + HOUR_MS + 1).await;
    let before = kept_rows(&bob);

    let error = refusal(open(&bob, &over));

    assert!(matches!(error, ReceiveError::SenderTimeAhead), "{error:?}");
    assert_eq!(kept_rows(&bob), before, "nothing was written");
    assert_eq!(open(&bob, &limit).unwrap().as_slice(), b"limit");
    assert_eq!(
        entry(&bob, &alice, &id(7)).map(|seen| seen.sender_time_ms()),
        Some(now_ms + HOUR_MS)
    );
    assert!(entry(&bob, &alice, &id(8)).is_none());
}

#[tokio::test]
async fn a_sender_time_ahead_is_refused_before_the_seen_ids_are_read() {
    let (clock, now_ms) = clock_after_the_send();
    let (alice, mut bob) = established_on(&clock).await;
    // A damaged entry of the id: any read of the set that looks at it fails.
    bob.plant_row_at(&shown_row_name(&alice.account_id(), &id(7)), &[0x02, 1]);
    let ahead = send_id_at(&alice, &mut bob, b"ahead", id(7), now_ms + HOUR_MS + 1).await;
    let ordinary = send_id_at(&alice, &mut bob, b"ordinary", id(7), now_ms).await;

    let refused = refusal(open(&bob, &ahead));
    let read = refusal(open(&bob, &ordinary));

    assert!(
        matches!(refused, ReceiveError::SenderTimeAhead),
        "{refused:?}"
    );
    assert!(
        matches!(read, ReceiveError::Store(_)),
        "a copy that is not ahead meets the damaged entry: {read:?}"
    );
}

#[tokio::test]
async fn a_future_dated_copy_leaves_no_mark_and_the_floor_never_passes_now_plus_one_hour() {
    let (clock, now_ms) = clock_after_the_send();
    let (alice, mut bob) = established_on(&clock).await;
    let limit = send_id_at(&alice, &mut bob, b"limit", id(7), now_ms + HOUR_MS).await;
    let far = send_id_at(&alice, &mut bob, b"far", id(8), u64::MAX).await;
    assert_eq!(open(&bob, &limit).unwrap().as_slice(), b"limit");

    let error = refusal(open(&bob, &far));
    assert!(matches!(error, ReceiveError::SenderTimeAhead), "{error:?}");
    let marks = bob.profile.marks_for_a_test(&alice.account_id());
    assert_eq!((marks.account(), marks.floor()), (None, None));

    // Ninety-one days on, the entry expires and raises the floor to its time, not above.
    clock.advance(Duration::from_millis(91 * DAY_MS));
    bob.profile.sweep_seen_ids();
    let marks = bob.profile.marks_for_a_test(&alice.account_id());
    assert_eq!(marks.floor(), Some(now_ms + HOUR_MS));
    assert_eq!(marks.account(), None);
}

#[tokio::test]
async fn a_copy_re_delivered_after_the_ninety_day_expiry_is_refused_and_a_newer_one_is_shown() {
    let (wall, _) = clock_after_the_send();
    let (alice, mut bob) = established_on(&wall).await;
    let first = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let again = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let newer = send_id_at(&alice, &mut bob, b"newer", id(8), SENT + 1_000).await;
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"hello");
    wall.advance(Duration::from_millis(91 * DAY_MS));
    bob.profile.sweep_seen_ids();
    assert!(entry(&bob, &alice, &id(7)).is_none(), "the entry expired");
    let before = kept_rows(&bob);
    let mut inbox = bob.profile.inbox(clock());

    let refused = open_in(&bob, &mut inbox, &again).err();

    assert!(
        matches!(refused, Some(ReceiveError::AtOrBelowWatermark)),
        "{refused:?}"
    );
    assert!(inbox.take_duplicate_ack().is_none());
    assert_eq!(kept_rows(&bob), before);
    // Newer than the floor: shown.
    assert_eq!(open(&bob, &newer).unwrap().as_slice(), b"newer");
}

#[tokio::test]
async fn the_sweep_runs_once_per_period_by_the_clock_in_seconds() {
    let (wall, _) = clock_after_the_send();
    let (alice, mut bob) = established_on(&wall).await;
    let period = pigeon_core::seen_messages::SWEEP_PERIOD;
    let ninety_days = Duration::from_millis(90 * DAY_MS);
    let first = send_id_at(&alice, &mut bob, b"first", id(7), SENT).await;
    let second = send_id_at(&alice, &mut bob, b"second", id(8), SENT + 1_000).await;
    assert_eq!(open(&bob, &first).unwrap().as_slice(), b"first");
    wall.advance(period / 2);
    assert_eq!(open(&bob, &second).unwrap().as_slice(), b"second");

    // The first entry expired, the second not yet: the first sweep deletes the first.
    wall.advance(ninety_days);
    wall.set_back(period / 4);
    bob.profile.sweep_seen_ids();
    assert!(entry(&bob, &alice, &id(7)).is_none());
    assert!(entry(&bob, &alice, &id(8)).is_some());

    // The second expired, but the last sweep is less than a period ago: nothing runs.
    wall.advance(period / 2);
    bob.profile.sweep_seen_ids();
    assert!(entry(&bob, &alice, &id(8)).is_some(), "inside the period");

    // A period after the first sweep, the second one runs.
    wall.advance(period / 2);
    bob.profile.sweep_seen_ids();
    assert!(entry(&bob, &alice, &id(8)).is_none(), "a period on");
}

#[tokio::test]
async fn a_copy_re_delivered_after_the_cap_gave_its_entry_up_is_refused() {
    let (alice, mut bob) = established().await;
    let again = send_id_at(&alice, &mut bob, b"first", id(1), SENT).await;
    // The acknowledgement of the first text was queued: its entry is in the shown form, the one a
    // cap gives up first. The set holds it and 4 095 more, first seen later.
    bob.profile
        .database
        .transaction(|transaction| settle_in(transaction, &alice.account_id(), &id(1)))
        .unwrap();
    bob.profile
        .plant_shown_ids_for_a_test(&alice.account_id(), 4_095, (4_000_000_000, SENT + 100));
    let newer = send_id_at(&alice, &mut bob, b"newer", id(9), SENT + 200).await;
    assert_eq!(open(&bob, &newer).unwrap().as_slice(), b"newer");
    assert!(
        entry(&bob, &alice, &id(1)).is_none(),
        "the oldest entry went"
    );
    assert_eq!(
        bob.profile.marks_for_a_test(&alice.account_id()).account(),
        Some(SENT)
    );

    let error = refusal(open(&bob, &again));

    assert!(
        matches!(error, ReceiveError::AtOrBelowWatermark),
        "{error:?}"
    );
    assert_eq!(texts(&bob, &alice), [b"newer".to_vec(), b"first".to_vec()]);
}

#[tokio::test]
async fn a_damaged_watermark_or_floor_rolls_the_step_back_and_the_blob_opens_once_repaired() {
    for floor in [false, true] {
        let (alice, mut bob) = established().await;
        let sealed = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
        let name = if floor {
            floor_row_name().to_owned()
        } else {
            watermark_row_name(&alice.account_id())
        };
        bob.plant_row_at(&name, &[0x01, 7]);

        let error = refusal(open(&bob, &sealed));

        assert!(matches!(error, ReceiveError::Store(_)), "{name}: {error:?}");
        assert!(entry(&bob, &alice, &id(7)).is_none());
        // The step was rolled back: the same blob opens once the row reads back.
        bob.plant_row_at(&name, &mark_value(1));
        assert_eq!(open(&bob, &sealed).unwrap().as_slice(), b"hello", "{name}");
    }
}

#[tokio::test]
async fn a_clock_before_1970_at_the_verdict_leaves_the_blob_retryable() {
    let (clock, now_ms) = clock_after_the_send();
    let (alice, mut bob) = established_on(&clock).await;
    let sealed = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let before = kept_rows(&bob);
    let back = Duration::from_millis(now_ms + 20_000);
    clock.set_back(back);

    let error = refusal(open(&bob, &sealed));

    assert!(
        matches!(error, ReceiveError::Core(_)),
        "a clock before 1970 is an error of the clock: {error:?}"
    );
    assert_eq!(kept_rows(&bob), before);
    clock.advance(back);
    assert_eq!(
        open(&bob, &sealed).unwrap().as_slice(),
        b"hello",
        "the step was not stored: the same blob opens"
    );
}

#[tokio::test]
async fn a_copy_covered_by_a_watermark_raised_between_the_verdict_and_the_insert_is_a_duplicate() {
    let (alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let mut inbox = bob.profile.inbox(clock());
    // Another handle gives entries of Alice up between the verdict and the insert: its eviction
    // raises her watermark over the copy.
    let path = bob.directory.path().join("profile.db");
    let other = Profile::sharing_the_file(|| {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), &bob.seed)
    })
    .unwrap();
    let name = watermark_row_name(&alice.account_id());
    let _gap = fault_hook::before_write(move || plant_row_in(&other, &name, &mark_value(SENT)));

    let result = open_in(&bob, &mut inbox, &sealed).err();

    assert!(
        matches!(result, Some(ReceiveError::AlreadyShown)),
        "{result:?}"
    );
    assert!(
        inbox.take_duplicate_ack().is_none(),
        "a copy the watermark covers is not acknowledged"
    );
    assert_eq!(texts(&bob, &alice), [b"first".to_vec()]);
    assert!(entry(&bob, &alice, &id(7)).is_none());
}

#[tokio::test]
async fn a_copy_whose_id_was_shown_between_the_verdict_and_the_insert_is_re_acknowledged() {
    let (alice, mut bob) = bob_accepted_alice().await;
    let sealed = send_id_at(&alice, &mut bob, b"hello", id(7), SENT).await;
    let mut inbox = bob.profile.inbox(clock());
    // Another handle shows the id and settles its acknowledgement between the verdict and the
    // insert: the entry that holds the id is in the shown form.
    let path = bob.directory.path().join("profile.db");
    let other = Profile::sharing_the_file(|| {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), &bob.seed)
    })
    .unwrap();
    let name = shown_row_name(&alice.account_id(), &id(7));
    let mut value = vec![0x02];
    value.extend_from_slice(&1_000_u64.to_be_bytes());
    value.extend_from_slice(&SENT.to_be_bytes());
    let _gap = fault_hook::before_write(move || plant_row_in(&other, &name, &value));

    let result = open_in(&bob, &mut inbox, &sealed).err();

    assert!(
        matches!(result, Some(ReceiveError::AlreadyShown)),
        "{result:?}"
    );
    assert!(
        inbox.take_duplicate_ack().is_some(),
        "an accepted sender gets the single re-acknowledgement of a shown id"
    );
}

#[tokio::test]
async fn removing_a_contact_keeps_its_watermark_and_the_floor() {
    let (alice, bob) = bob_accepted_alice().await;
    plant_watermark(&bob, &alice, SENT + 5_000);
    plant_floor(&bob, SENT + 1_000);
    let before = bob.profile.marks_for_a_test(&alice.account_id());

    bob.profile.delete_contact(&alice.account_id()).unwrap();

    assert_eq!(bob.profile.marks_for_a_test(&alice.account_id()), before);
    assert_eq!(before.threshold(), Some(SENT + 5_000));
}
