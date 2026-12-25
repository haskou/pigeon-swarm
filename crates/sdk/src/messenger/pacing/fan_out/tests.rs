// SPDX-License-Identifier: AGPL-3.0-only
//! The turns of a pass, the nodes that are not asked, and the wait after it, on the state alone:
//! what the runs do with it is tested over the mesh.

use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::{AccountBytes, FanOutEnd, FanOutProgress, FanOutWait, NodeAnswers, Told};
use crate::grant_node::node_for_tests;

const A: AccountBytes = [1; 32];
const B: AccountBytes = [2; 32];
const C: AccountBytes = [3; 32];
const NODE: &str = "node";
const OTHER: &str = "other node";

fn grant(version: u64) -> Told {
    Told {
        version,
        node: node_for_tests(1),
    }
}

fn started() -> FanOutProgress {
    let mut progress = FanOutProgress::default();
    progress.begin(&grant(2), false);
    progress
}

/// The next pass, begun while the network waits or not.
fn next_pass(progress: &mut FanOutProgress, left: &[AccountBytes], waits: bool) {
    progress.end_pass(left.to_vec());
    progress.begin(&grant(2), waits);
}

fn both() -> [String; 2] {
    [NODE.to_owned(), OTHER.to_owned()]
}

fn addresses(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn refused_by(node: &str) -> NodeAnswers {
    NodeAnswers {
        refused: addresses(&[node]),
        ..NodeAnswers::default()
    }
}

#[test]
fn an_account_has_one_turn_in_a_pass_and_a_new_one_in_the_next() {
    let mut progress = started();
    assert!(!progress.take_turn(A));

    progress.begin(&grant(2), false);
    assert_eq!(progress.due(vec![A, B]), [B], "the same pass goes on");
    next_pass(&mut progress, &[A, B], false);

    assert_eq!(progress.due(vec![A, B]), [B, A], "first who had no turn");
}

#[test]
fn a_pass_that_gave_everybody_a_turn_is_followed_by_one_in_the_same_order() {
    let mut progress = started();
    for account in [A, B, C] {
        progress.take_turn(account);
    }

    next_pass(&mut progress, &[A, B, C], false);

    assert_eq!(progress.due(vec![A, B, C]), [A, B, C]);
}

#[test]
fn the_account_a_silent_node_stopped_goes_on_once() {
    let mut progress = started();
    progress.take_turn(A);
    progress.stop_at(A);

    assert_eq!(progress.due(vec![A, B]), [A, B]);
    assert!(progress.take_turn(A), "it goes on");
    assert_eq!(progress.due(vec![A, B]), [B]);
    assert!(!progress.take_turn(A));
}

#[test]
fn an_account_that_had_a_turn_in_an_earlier_pass_counts_as_asked_for() {
    let mut progress = started();
    progress.take_turn(A);
    progress.take_turn(B);
    progress.give_turn_back(&B);
    assert!(progress.all_had_a_turn(&[A]));
    assert!(!progress.all_had_a_turn(&[A, B]));

    next_pass(&mut progress, &[A, B], false);
    progress.take_turn(B);

    assert!(progress.all_had_a_turn(&[A, B]));
}

#[test]
fn another_grant_starts_with_no_turn_no_silent_node_and_no_known_device() {
    for other in [
        grant(3),
        Told {
            node: node_for_tests(2),
            ..grant(2)
        },
    ] {
        let mut progress = started();
        progress.take_turn(A);
        progress.note_silence(NODE);
        progress.siblings = vec![[7; 32]];

        progress.begin(&other, true);

        assert_eq!(progress.due(vec![A]), [A]);
        assert!(!progress.all_had_a_turn(&[A]));
        assert_eq!(progress.answering(&both()), both());
        assert_eq!(progress.siblings, Vec::<[u8; 32]>::new());
    }
}

#[test]
fn a_silent_node_is_asked_again_by_the_first_pass_after_the_wait() {
    let mut progress = started();
    progress.note_silence(NODE);
    assert_eq!(progress.answering(&both()), [OTHER]);

    next_pass(&mut progress, &[A], true);
    assert_eq!(progress.answering(&both()), [OTHER], "the wait lasts");
    next_pass(&mut progress, &[A], false);

    assert_eq!(progress.answering(&both()), both());
}

#[test]
fn a_node_rests_after_three_refused_accounts_in_a_row_until_the_wait_is_over() {
    let mut progress = started();
    for account in [A, B] {
        progress.note_answers(account, &refused_by(NODE));
    }
    progress.note_answers(B, &refused_by(NODE));
    assert_eq!(progress.answering(&both()), both(), "two accounts");

    progress.note_answers(C, &refused_by(NODE));

    assert_eq!(progress.answering(&both()), [OTHER]);
    next_pass(&mut progress, &[A], true);
    assert_eq!(progress.answering(&both()), [OTHER], "the wait lasts");
    next_pass(&mut progress, &[A], false);
    assert_eq!(progress.answering(&both()), both());
}

#[test]
fn a_node_that_took_a_message_of_an_account_did_not_refuse_the_account() {
    let mut progress = started();
    for account in [A, B] {
        progress.note_answers(account, &refused_by(NODE));
    }
    let mixed = NodeAnswers {
        took: addresses(&[NODE]),
        refused: addresses(&[NODE]),
    };
    progress.note_answers(C, &mixed);
    for account in [A, B] {
        progress.note_answers(account, &refused_by(NODE));
    }

    assert_eq!(progress.answering(&both()), both());
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
}

/// The end of a run that left somebody.
fn left(stopped: bool, no_turn_yet: bool) -> FanOutEnd {
    FanOutEnd {
        stopped,
        left: true,
        no_turn_yet,
    }
}

#[test]
fn a_run_that_left_nobody_leaves_no_wait() {
    let end = FanOutEnd {
        left: false,
        ..left(false, false)
    };
    let earlier = FanOutWait::after(None, &grant(2), left(false, true), at(0));

    assert!(FanOutWait::after(earlier, &grant(2), end, at(0)).is_none());
}

#[test]
fn the_wait_starts_at_the_end_of_a_pass_and_is_of_its_grant_only() {
    let mut wait = FanOutWait::after(None, &grant(2), left(false, true), at(0)).unwrap();

    assert!(wait.holds_back(&grant(2), at(59)));
    assert!(!wait.holds_back(&grant(3), at(59)));
    assert!(!wait.holds_back(&grant(2), at(60)));
}

#[test]
fn a_run_that_a_silent_node_stopped_starts_no_wait_and_keeps_an_earlier_one() {
    let stopped = FanOutWait::after(None, &grant(2), left(true, true), at(0));
    assert!(!stopped.unwrap().holds_back(&grant(2), at(0)));

    let earlier = FanOutWait::after(None, &grant(2), left(false, true), at(0));
    let kept = FanOutWait::after(earlier, &grant(2), left(true, true), at(30));
    let mut kept = kept.unwrap();

    assert!(kept.holds_back(&grant(2), at(59)));
    assert!(!kept.holds_back(&grant(2), at(60)));
}

#[test]
fn the_attempts_shown_count_the_ended_passes_and_the_one_a_silent_node_stopped() {
    let shown = |wait: &Option<FanOutWait>| wait.as_ref().unwrap().shown_attempts();
    let first = FanOutWait::after(None, &grant(2), left(true, true), at(0));
    assert_eq!(shown(&first), Some(1));
    let ended = FanOutWait::after(first, &grant(2), left(false, true), at(10));
    assert_eq!(shown(&ended), Some(1), "the same pass");
    let again = FanOutWait::after(ended, &grant(2), left(true, true), at(70));
    assert_eq!(shown(&again), Some(2));

    let another = FanOutWait::after(again, &grant(3), left(false, true), at(80));
    assert_eq!(shown(&another), Some(1), "another grant");
    let asked = FanOutWait::after(another, &grant(3), left(false, false), at(140));
    assert_eq!(shown(&asked), None, "everybody had a turn");
}
