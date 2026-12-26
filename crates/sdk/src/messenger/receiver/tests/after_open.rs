// SPDX-License-Identifier: AGPL-3.0-only
//! The runs of the work after an open: what one did is not left as work, and one round gives a
//! number of turns. A test makes a fixed number of runs, so work with no end fails here at once.

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{account::AccountId, clock::Timer as _};
use pigeon_platform::timer::TokioTimer;

use super::{
    doubles::{Fixture, NamedConnection, Node, OwnConnection},
    reads::{SECOND, quiet_window},
};
use crate::{
    messenger::{
        Opens,
        receiver::{Receiver, after_open::Stop},
    },
    profile::{ReceiveError, Received, Replies},
};

#[tokio::test]
async fn an_entry_whose_last_part_was_done_is_no_work_any_more() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    receiver
        .after_open
        .queue_settle_of(fixture.scene.account_id());

    let stop = receiver.desk().run().await;

    assert!(stop == Stop::QueueNodeIsFree, "one part was done");
    assert_eq!(receiver.after_open.entries.len(), 0);
}

#[tokio::test]
async fn an_own_list_that_nobody_can_fetch_is_not_wanted_after_one_try() {
    let fixture = Fixture::new();
    let node = Node::default();
    let mut receiver = fixture.receiver(&node);
    receiver.after_open.own_list_wanted = true;

    let stop = receiver.desk().run().await;

    assert!(stop == Stop::ListEnded, "the fetch has an end");
    assert!(!receiver.after_open.own_list_wanted);
    assert!(!receiver.after_open.own_list_learned);
}

/// A receiver whose work was ready again at once in each of `turns` turns of one round.
async fn after_turns(
    fixture: &Fixture,
    turns: usize,
) -> Receiver<'_, OwnConnection, NamedConnection> {
    let mut receiver = fixture.receiver(&Node::default());
    for turn in 0..turns {
        receiver.after_open.own_list_wanted = true;
        let stop = receiver.desk().run().await;
        assert!(stop == Stop::ListEnded, "turn {turn} was refused");
    }
    receiver.after_open.own_list_wanted = true;
    receiver
}

/// Five for each of 64 entries, both lists and the prekey step.
const TURNS: usize = 5 * 64 + 3;

#[tokio::test]
async fn the_last_turn_of_a_round_does_its_work() {
    let fixture = Fixture::new();
    let mut receiver = after_turns(&fixture, TURNS - 1).await;

    let stop = receiver.desk().run().await;

    assert!(stop == Stop::ListEnded);
    assert!(!receiver.after_open.own_list_wanted);
}

#[tokio::test]
async fn work_beyond_the_turns_of_a_round_stays_for_the_next_one() {
    let fixture = Fixture::new();
    let mut receiver = after_turns(&fixture, TURNS).await;
    receiver
        .after_open
        .queue_settle_of(fixture.scene.account_id());

    let stop = receiver.desk().run().await;

    assert!(stop == Stop::Idle, "the work does not go on for ever");
    assert!(receiver.after_open.own_list_wanted, "nothing is dropped");
    assert_eq!(receiver.after_open.entries.len(), 1);

    assert!(receiver.poll().await.unwrap().is_none());

    assert!(!receiver.after_open.own_list_wanted);
    assert_eq!(receiver.after_open.entries.len(), 0);
}

#[tokio::test]
async fn the_read_for_a_refused_send_gives_the_work_its_turns_anew() {
    let fixture = Fixture::new();
    let mut receiver = after_turns(&fixture, TURNS).await;
    assert!(receiver.desk().run().await == Stop::Idle, "no turn is left");

    receiver.take_grants_from_mailbox().await.unwrap();

    assert!(receiver.desk().run().await == Stop::ListEnded);
    assert!(!receiver.after_open.own_list_wanted);
}

/// Every blob is a copy of a text shown before, and something is owed to its sender.
struct Copies(AccountId);

impl Opens for Copies {
    fn open(
        &mut self,
        _account: &Account,
        _blob: &[u8],
        _source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        Err(ReceiveError::AlreadyShown)
    }

    fn take_replies(&mut self) -> Replies {
        Replies {
            granted: Some(self.0),
            ..Replies::default()
        }
    }
}

/// The news come in one round, whose read of the queue is out. Each copy takes two turns.
#[tokio::test(start_paused = true)]
async fn work_beyond_the_turns_goes_on_in_a_long_receive_with_no_notice() {
    /// Less than a page: a full one starts the next round by itself.
    const COPIES: u8 = 60;
    const NEWS: u8 = 3;
    let (fixture, node) = (Fixture::new(), Node::timed());
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        node.script_subscribes(source, &[Ok(())]);
    }
    let opens = Copies(fixture.scene.account_id());
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));
    // Both streams come up after one interval, so no read comes without a notice.
    quiet_window(&mut receiver).await;
    let before = node.reads_of(BlobSource::Mailbox).len();

    node.silence(BlobSource::IntroQueue, true);
    let news = async {
        for page in 0..NEWS {
            for copy in 0..COPIES {
                node.put(BlobSource::Mailbox, vec![page, copy]);
            }
            node.notice(BlobSource::Mailbox);
            TokioTimer.sleep(SECOND).await;
        }
        node.silence(BlobSource::IntroQueue, false);
    };
    let receive = receiver.receive(60 * SECOND, 40 * SECOND);
    let (came, ()) = tokio::join!(receive, news);

    assert!(came.is_err(), "a copy is no message");
    assert_eq!(receiver.after_open.entries.len(), 0, "all of it was done");
    let reads = node.reads_of(BlobSource::Mailbox).len() - before;
    assert_eq!(reads, 5, "the start, the three news, and one round more");
}
