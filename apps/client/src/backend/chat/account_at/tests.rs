// SPDX-License-Identifier: AGPL-3.0-only
//! The two tables of the decision: what a node of the account counts as, and
//! the answer from what each of them counts as. The calls that feed them run in
//! `account/tests/account_at.rs`.

use super::{Other, Standing, decide, of_kept, session_counts_as};
use crate::backend::account_at::NodeSays;
use crate::port::account_at::{AccountAt, Elsewhere, OwnNodeSays};

/// Every word of a node that was told before.
const TOLD: [Option<OwnNodeSays>; 3] = [None, Some(OwnNodeSays::Held), Some(OwnNodeSays::NotHeld)];

#[test]
fn a_session_that_is_still_opening_is_never_settled() {
    for now in [NodeSays::Held, NodeSays::NotHeld, NodeSays::NoAnswer] {
        for told in TOLD {
            let counts = session_counts_as(Standing::Opening, now, told);
            assert_eq!(counts, Other::Unsettled, "{now:?} {told:?}");
        }
    }
}

#[test]
fn a_session_that_reads_serves_unless_its_node_says_that_it_has_not_the_account() {
    use NodeSays::{Held, NoAnswer, NotHeld};
    for (now, told, counts) in [
        (Held, None, Other::Serves),
        // A slow answer opens no way past the refusal.
        (NoAnswer, None, Other::Serves),
        (NoAnswer, Some(OwnNodeSays::Held), Other::Serves),
        // The current node was set up again with the same id.
        (NotHeld, None, Other::HasNot),
        (NotHeld, Some(OwnNodeSays::Held), Other::HasNot),
        (NoAnswer, Some(OwnNodeSays::NotHeld), Other::HasNot),
        // The account is there again: the newer word counts.
        (Held, Some(OwnNodeSays::NotHeld), Other::Serves),
    ] {
        let says = session_counts_as(Standing::Reads, now, told);
        assert_eq!(says, counts, "{now:?} {told:?}");
    }
}

#[test]
fn a_session_that_does_not_work_does_not_serve() {
    use NodeSays::{Held, NoAnswer, NotHeld};
    for (now, told, counts) in [
        (NoAnswer, None, Other::NotServing),
        // Its records are there, and the person cannot use it.
        (Held, None, Other::NotServing),
        (NotHeld, None, Other::HasNot),
        (NoAnswer, Some(OwnNodeSays::NotHeld), Other::HasNot),
    ] {
        let says = session_counts_as(Standing::NotWorking, now, told);
        assert_eq!(says, counts, "{now:?} {told:?}");
    }
}

#[test]
fn only_its_own_answer_speaks_for_another_kept_node() {
    assert_eq!(of_kept(NodeSays::Held), Other::Serves);
    assert_eq!(of_kept(NodeSays::NotHeld), Other::HasNot);
    assert_eq!(of_kept(NodeSays::NoAnswer), Other::NotServing);
}

#[test]
fn one_node_that_serves_refuses_and_an_unsettled_one_leaves_it_open() {
    use Elsewhere::{NeitherHas, NoneKnown, NotServing, Serves};
    let not_held = AccountAt::NotHeld;
    for (session, kept, answer) in [
        (None, None, not_held(NoneKnown)),
        (Some(Other::Serves), None, not_held(Serves)),
        (Some(Other::HasNot), None, not_held(NeitherHas)),
        (Some(Other::NotServing), None, not_held(NotServing)),
        (Some(Other::Unsettled), None, AccountAt::NotChecked),
        (Some(Other::Serves), Some(Other::HasNot), not_held(Serves)),
        (
            Some(Other::Serves),
            Some(Other::NotServing),
            not_held(Serves),
        ),
        (
            Some(Other::Unsettled),
            Some(Other::Serves),
            not_held(Serves),
        ),
        (
            Some(Other::Unsettled),
            Some(Other::HasNot),
            AccountAt::NotChecked,
        ),
        (
            Some(Other::Unsettled),
            Some(Other::NotServing),
            AccountAt::NotChecked,
        ),
        (
            Some(Other::HasNot),
            Some(Other::HasNot),
            not_held(NeitherHas),
        ),
        (
            Some(Other::HasNot),
            Some(Other::NotServing),
            not_held(NotServing),
        ),
        (
            Some(Other::NotServing),
            Some(Other::NotServing),
            not_held(NotServing),
        ),
    ] {
        assert_eq!(decide([session, kept]), answer, "{session:?} {kept:?}");
        assert_eq!(decide([kept, session]), answer, "{kept:?} {session:?}");
    }
}
