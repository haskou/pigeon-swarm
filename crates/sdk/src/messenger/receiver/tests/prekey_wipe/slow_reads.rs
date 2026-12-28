// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe after reads that take several windows: it counts from the older of the times at which
//! the two reads of the round were asked for, never from an answer, and the round reaches it.

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;

use super::*;

/// A poll that its caller drops while it waits for the node.
async fn dropped_poll(receiver: &mut BobReceiver<'_>) {
    let dropped = timeout(&TokioTimer, SECOND, receiver.poll()).await;
    assert!(dropped.is_err(), "the read is still out");
}

/// The keys of [`Bob::retire_everything`] are due one second after this time and before every
/// answer of these tests.
fn just_before_due() -> Duration {
    short_of(GRACE, SECOND)
}

#[tokio::test(start_paused = true)]
async fn a_read_asked_for_before_a_key_was_due_and_answered_after_keeps_the_key() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        let bob = Bob::new().await;
        bob.retire_everything();
        let mut receiver = bob.receiver();
        bob.at(just_before_due());
        bob.node.silence(source, true);
        dropped_poll(&mut receiver).await;

        bob.at(GRACE + SECOND);
        bob.node.silence(source, false);
        nothing_from(&mut receiver).await;
        bob.assert_kept("the answer is later than the read that proves");

        // The reads are judged once a day.
        bob.at(GRACE + SECOND + DAY);
        nothing_from(&mut receiver).await;
        bob.assert_wiped("a read asked for after it was due");
    }
}

#[tokio::test(start_paused = true)]
async fn a_round_counts_from_its_older_read_also_when_that_one_is_the_queue() {
    let bob = Bob::new().await;
    bob.retire_everything();
    let mut receiver = bob.receiver_opening(Box::new(ScriptedOpens::default()));
    // Eight messages in a row give the queue the first turn of the next round.
    for number in 0..8_u8 {
        bob.node.put(BlobSource::Mailbox, vec![number; 40]);
        assert!(receiver.poll().await.unwrap().is_some());
    }
    bob.at(just_before_due());
    bob.node.silence(BlobSource::IntroQueue, true);
    dropped_poll(&mut receiver).await;
    assert!(bob.node.is_out(BlobSource::IntroQueue));

    bob.at(GRACE + SECOND);
    bob.node.silence(BlobSource::IntroQueue, false);
    nothing_from(&mut receiver).await;
    bob.assert_kept("the queue was asked for before the keys were due");

    // The reads are judged once a day.
    bob.at(GRACE + SECOND + DAY);
    nothing_from(&mut receiver).await;
    bob.assert_wiped("both reads were asked for after it");
}

#[tokio::test(start_paused = true)]
async fn a_round_whose_reads_are_cut_reaches_the_wipe_and_the_prekey_step_once() {
    let bob = Bob::new().await;
    bob.retire_everything();
    bob.at(GRACE);
    let contacts = Contacts::default();
    let mut receiver = bob
        .receiver_opening(Box::new(bob.inbox()))
        .with_directory(Box::new(contacts.clone()));
    bob.node.hold_reads();
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        for _ in 0..3 {
            dropped_poll(&mut receiver).await;
        }
        bob.assert_kept("the round is not over");
        bob.node.answer_the_read_that_is_out(source);
    }

    nothing_from(&mut receiver).await;

    bob.assert_wiped("both reads were answered, each after three calls");
    assert_eq!(contacts.asked().prekey_steps, 1);
}
