// SPDX-License-Identifier: AGPL-3.0-only
//! Keys that were stamped or made under a clock that was ahead (ADR 0014 section 2.6.1): a time
//! that was later than the clock for 30 days is acted on, and one that was later for less is not,
//! for the clock may be the one that is wrong. Most tests open the profile again for every look, so
//! what is counted is what the file of the profile keeps.

use super::{
    BlobSource, Bob, DAY, Duration, GRACE, IntroDirectory, Key, LATE, MILLISECOND, SECOND, STAMP,
    current_pair, late_note, nothing_from, plant_retired_keys, retired_pair, short_of, text_from,
};
use crate::{
    error::TransportError,
    profile::prekeys::planted::{
        clock_ahead_mark, plant_clock_ahead_mark, plant_damaged_retired_list, retired_key_stamps,
    },
};

use super::intro_directory::Answer;

/// How far ahead the clock was when the pair rotated: three years.
const AHEAD: Duration = Duration::from_hours(3 * 365 * 24);
/// The first look under the right clock.
const FIRST: Duration = Duration::from_hours(10 * 24);

/// Bob with a pair that the static step retired under a clock that was ahead, and one retired
/// one-time prekey.
struct Scene {
    bob: Bob,
    directory: IntroDirectory,
    one_time: u32,
}

impl Scene {
    /// Everything happens at [`AHEAD`], and the directory does `answer` with the new bundle.
    async fn new(answer: Answer) -> Self {
        let bob = Bob::new().await;
        let directory = IntroDirectory::default();
        directory.answer_bundles(answer);
        let first = current_pair(&bob.peer.profile);
        bob.pair.set(Some(first));
        bob.at(AHEAD);
        nothing_from(&mut bob.receiver_at(&directory)).await;
        assert!(bob.holds(Key::Pair), "it rotated");
        let one_time = bob.peer.one_time_ids[0];
        plant_retired_keys(&bob.peer.profile, &[one_time], STAMP + AHEAD.as_secs());
        directory.take_asked();
        Self {
            bob,
            directory,
            one_time,
        }
    }

    fn fail_reads(&self, fail: bool) {
        for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
            self.bob.node.fail_reads(source, fail);
        }
    }

    fn reopened(self) -> Self {
        Self {
            bob: self.bob.reopened(),
            ..self
        }
    }

    /// One round of a new open at `after`, whose reads may fail; the bundles it sent.
    async fn opens_at(self, after: Duration) -> (Self, Vec<u64>) {
        let scene = self.reopened();
        scene.bob.at(after);
        scene.directory.take_asked();
        if let Ok(outcome) = scene.bob.receiver_at(&scene.directory).poll().await {
            assert!(outcome.is_none(), "nothing to hand");
        }
        let sent = scene.directory.bundle_versions();
        (scene, sent)
    }

    fn assert_stamps(&self, pair: Option<Duration>, one_time: Duration, why: &str) {
        assert!(self.bob.holds(Key::Pair), "{why}: the pair");
        match pair {
            Some(after) => self.bob.assert_pair_stamped_at(after, why),
            None => assert!(!self.bob.pair_has_stamp(), "{why}: the pair has a stamp"),
        }
        assert_eq!(
            retired_key_stamps(&self.bob.peer.profile),
            [(self.one_time, STAMP + one_time.as_secs())],
            "{why}: the one-time key"
        );
    }

    /// Looks in new opens from [`FIRST`] on, `every` so many days: no stamp changes until the look
    /// that is 30 days after the first one.
    async fn waits_30_days(self, pair: Option<Duration>, every: usize) -> Self {
        let mut scene = self;
        let days = (0..30).step_by(every).map(|day| FIRST + DAY * day);
        for at in days.chain([short_of(FIRST + GRACE, SECOND)]) {
            (scene, _) = scene.opens_at(at).await;
            scene.assert_stamps(pair, AHEAD, &format!("{at:?}"));
        }
        scene
    }

    fn holds_the_one_time_key(&self) -> bool {
        let held = self.bob.peer.profile.held_one_time_prekey_ids().unwrap();
        held.contains(&self.one_time)
    }

    /// Asserts that both keys went at `at` and that the round of the wipe sent the bundle of the
    /// next rotation.
    fn assert_gone_and_rotated(&self, sent: &[u64], why: &str) {
        assert!(!self.bob.holds(Key::Pair), "{why}: the pair");
        assert!(!self.holds_the_one_time_key(), "{why}: the one-time key");
        assert_eq!(sent, [3], "{why}: the bundle of the next pair");
        assert!(retired_pair(&self.bob.peer.profile).is_some(), "{why}");
    }
}

/// The record of the time `after` the whole second [`STAMP`]: a format byte and the Unix
/// milliseconds, 9 bytes.
fn record_at(after: Duration) -> Vec<u8> {
    let at = Duration::from_secs(STAMP) + after;
    let mut record = vec![1];
    record.extend_from_slice(&u64::try_from(at.as_millis()).unwrap().to_be_bytes());
    record
}

fn no_route() -> TransportError {
    TransportError::connect(std::io::Error::other("no route to the node"))
}

#[tokio::test]
async fn stamps_of_a_clock_that_was_ahead_end_60_days_after_the_first_look_and_the_pair_rotates() {
    let scene = Scene::new(Answer::Takes).await;
    scene.assert_stamps(Some(AHEAD), AHEAD, "under the clock that is ahead");

    let mut scene = scene.waits_30_days(Some(AHEAD), 1).await;
    for day in 30..60 {
        let sent;
        (scene, sent) = scene.opens_at(FIRST + DAY * day).await;
        scene.assert_stamps(Some(FIRST + GRACE), FIRST + GRACE, &format!("day {day}"));
        assert_eq!(sent, [2], "day {day}: the kept bundle");
    }
    let (scene, _) = scene.opens_at(short_of(FIRST + LATE, SECOND)).await;
    assert!(scene.bob.holds(Key::Pair) && scene.holds_the_one_time_key());

    let (scene, sent) = scene.opens_at(FIRST + LATE).await;
    scene.assert_gone_and_rotated(&sent, "30 days after the new stamps");
}

#[tokio::test]
async fn a_pair_that_no_node_confirmed_is_stamped_after_30_days_by_a_request_that_may_have_left() {
    let scene = Scene::new(Answer::Fails(TransportError::TimedOut)).await;
    let scene = scene.waits_30_days(None, 10).await;

    scene.directory.answer_bundles(Answer::Fails(no_route()));
    let (scene, _) = scene.opens_at(FIRST + GRACE).await;
    scene.assert_stamps(None, FIRST + GRACE, "a step that sent nothing");

    let timed_out = Answer::Fails(TransportError::TimedOut);
    scene.directory.answer_bundles(timed_out);
    let (scene, _) = scene.opens_at(FIRST + GRACE).await;
    scene.assert_stamps(Some(FIRST + GRACE), FIRST + GRACE, "it may have left");

    let (scene, sent) = scene.opens_at(FIRST + LATE).await;
    scene.assert_gone_and_rotated(&sent, "30 days after the new stamps");
}

#[tokio::test]
async fn with_reads_that_fail_the_late_rule_ends_the_keys_a_day_after_its_note() {
    let scene = Scene::new(Answer::Takes).await;
    scene.fail_reads(true);
    let mut scene = scene.waits_30_days(Some(AHEAD), 10).await;

    let stamp = FIRST + GRACE;
    for at in [stamp, stamp + GRACE, short_of(stamp + LATE, SECOND)] {
        (scene, _) = scene.opens_at(at).await;
        scene.assert_stamps(Some(stamp), stamp, &format!("{at:?}"));
        assert_eq!(late_note(&scene.bob.peer.profile), None, "{at:?}");
    }
    let (scene, _) = scene.opens_at(stamp + LATE).await;
    scene.assert_stamps(Some(stamp), stamp, "noted");
    let note = late_note(&scene.bob.peer.profile);
    assert_eq!(note, Some(record_at(stamp + LATE)));

    let (scene, sent) = scene.opens_at(stamp + LATE + DAY).await;
    scene.assert_gone_and_rotated(&sent, "a day after the note");
}

#[tokio::test]
async fn a_clock_that_is_behind_for_29_days_changes_no_stamp() {
    let mut bob = Bob::new().await;
    let message = bob.first_message_of("alice", BlobSource::Mailbox).await;
    bob.retire_everything();
    let stamps = retired_key_stamps(&bob.peer.profile);
    bob.at(DAY * 5);
    bob.clock.set_back(DAY * 365);
    for _ in 0..29 {
        nothing_from(&mut bob.receiver()).await;
        bob.assert_kept("under the clock that is behind");
        bob = bob.reopened();
        bob.clock.advance(DAY);
    }

    bob.at(short_of(GRACE, MILLISECOND));
    {
        let mut receiver = bob.receiver();
        nothing_from(&mut receiver).await;
        bob.assert_pair_stamped_at(Duration::ZERO, "the clock is right again");
        assert_eq!(retired_key_stamps(&bob.peer.profile), stamps);
        assert_eq!(clock_ahead_mark(&bob.peer.profile), None, "nothing waits");
        bob.node.put(BlobSource::Mailbox, message);
        text_from(&mut receiver).await;
    }
    bob.assert_kept("a millisecond short of their 30 days");
    let bob = bob.reopened();
    bob.at(GRACE);
    nothing_from(&mut bob.receiver()).await;
    bob.assert_wiped("30 days after their own stamp");
}

#[tokio::test]
async fn one_look_of_a_clock_that_is_ahead_again_starts_the_30_days_again() {
    let scene = Scene::new(Answer::Takes).await;
    scene.fail_reads(true);
    let scene = scene.reopened();
    let (bob, profile) = (&scene.bob, &scene.bob.peer.profile);
    let mut receiver = bob.receiver_at(&scene.directory);
    bob.at(FIRST);
    assert!(receiver.poll().await.is_err(), "both reads fail");
    assert_eq!(clock_ahead_mark(profile), Some(record_at(FIRST)));

    // 20 days later the clock is ahead for an hour, so far that the keys are late.
    let forward = AHEAD + LATE;
    bob.at(forward);
    assert!(receiver.poll().await.is_err(), "both reads fail");
    assert_eq!(clock_ahead_mark(profile), None, "nothing is later than now");
    assert_eq!(late_note(profile), Some(record_at(forward)));
    scene.assert_stamps(Some(AHEAD), AHEAD, "the clock is ahead");

    let again = FIRST + DAY * 20 + Duration::from_hours(1);
    for (at, stamp) in [
        (again, AHEAD),
        (FIRST + GRACE + DAY, AHEAD),
        (short_of(again + GRACE, SECOND), AHEAD),
        (again + GRACE + DAY, again + GRACE + DAY),
    ] {
        bob.at(at);
        assert!(receiver.poll().await.is_err(), "both reads fail");
        assert_eq!(clock_ahead_mark(profile), Some(record_at(again)), "{at:?}");
        assert_eq!(late_note(profile), None, "{at:?}: the note went");
        scene.assert_stamps(Some(stamp), stamp, &format!("{at:?}"));
    }
}

#[tokio::test]
async fn a_mark_that_is_later_than_now_or_in_another_form_starts_again() {
    let mut other_format = record_at(Duration::ZERO);
    other_format[0] = 2;
    let mut long = record_at(Duration::ZERO);
    long.push(0);
    let short = record_at(Duration::ZERO)[..8].to_vec();
    let mut scene = Scene::new(Answer::Takes).await;
    let mut look = FIRST;
    for mark in [
        record_at(FIRST + DAY * 200),
        other_format,
        long,
        short,
        Vec::new(),
    ] {
        look += DAY;
        plant_clock_ahead_mark(&scene.bob.peer.profile, &mark);

        (scene, _) = scene.opens_at(look).await;

        let started = clock_ahead_mark(&scene.bob.peer.profile);
        assert_eq!(started, Some(record_at(look)), "{mark:?}");
        scene.assert_stamps(Some(AHEAD), AHEAD, &format!("{mark:?}"));
    }

    (scene, _) = scene.opens_at(look + GRACE).await;
    scene.assert_stamps(Some(look + GRACE), look + GRACE, "30 days later");
}

// The current pair

#[tokio::test]
async fn a_pair_made_later_than_the_clock_rotates_after_30_days_and_its_mark_goes() {
    let mut bob = Bob::new().await;
    let directory = IntroDirectory::default();
    directory.answer_bundles(Answer::Fails(TransportError::TimedOut));
    let made = current_pair(&bob.peer.profile);
    bob.clock.set_back(DAY * 365);
    for step in [Duration::ZERO, short_of(GRACE, SECOND)] {
        bob.clock.advance(step);
        nothing_from(&mut bob.receiver_at(&directory)).await;
        assert_eq!(directory.bundle_versions(), [0; 0], "{step:?}: not due");
        assert!(clock_ahead_mark(&bob.peer.profile).is_some(), "{step:?}");
        bob = bob.reopened();
    }

    bob.clock.advance(SECOND);
    nothing_from(&mut bob.receiver_at(&directory)).await;
    assert_eq!(directory.bundle_versions(), [2], "30 days after the look");
    assert_eq!(retired_pair(&bob.peer.profile), Some(made));
    assert_eq!(clock_ahead_mark(&bob.peer.profile), None, "it was used");

    // A clock that steps back a second does not find the new rotation 30 days in the future.
    let bob = bob.reopened();
    bob.clock.set_back(SECOND);
    nothing_from(&mut bob.receiver_at(&directory)).await;
    assert_eq!(directory.bundle_versions(), [2, 2], "it may have left");
    assert!(!bob.pair_has_stamp(), "no 30 days for this rotation");
}

// Two records

#[tokio::test]
async fn a_list_that_cannot_be_read_does_not_stop_the_stamp_of_the_pair() {
    let scene = Scene::new(Answer::Takes).await;
    let profile = &scene.bob.peer.profile;
    plant_damaged_retired_list(profile);
    plant_clock_ahead_mark(profile, &record_at(Duration::ZERO));

    let (scene, _) = scene.opens_at(GRACE).await;

    let bob = &scene.bob;
    bob.assert_pair_stamped_at(GRACE, "the list is damaged");
}
