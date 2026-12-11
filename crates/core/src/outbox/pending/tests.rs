// SPDX-License-Identifier: AGPL-3.0-only
//! One test per answer of the verdict on a pending row. The table of the checks (the order, the
//! age limit and its edges, the gate) is the one of `tail_verdict`, in `reseal/tests.rs`.

use super::*;

const ENQUEUED_AT: u64 = 1_000_000;
const WEEK: u64 = 7 * 24 * 3600;

fn facts() -> PendingFacts {
    PendingFacts {
        now: ENQUEUED_AT + 60,
        history: written(ENQUEUED_AT),
        gate: Gate::Open,
    }
}

fn written(written_at: u64) -> HistoryRow {
    HistoryRow::Written { written_at }
}

fn verdict_of(change: impl FnOnce(&mut PendingFacts)) -> PendingVerdict {
    let mut facts = facts();
    change(&mut facts);
    verdict(&OutboxSettings::default(), &facts)
}

#[test]
fn a_row_whose_checks_pass_moves() {
    assert_eq!(verdict_of(|_| {}), PendingVerdict::Move);
}

#[test]
fn a_history_row_that_is_gone_drops_the_row() {
    assert_eq!(
        verdict_of(|facts| facts.history = HistoryRow::Gone),
        PendingVerdict::Drop(DropReason::HistoryGone)
    );
}

#[test]
fn a_row_past_its_age_limit_expires() {
    assert_eq!(
        verdict_of(|facts| facts.now = ENQUEUED_AT + WEEK),
        PendingVerdict::Expire
    );
}

#[test]
fn a_closed_gate_keeps_the_row_pending() {
    assert_eq!(
        verdict_of(|facts| facts.gate = Gate::Closed),
        PendingVerdict::Stay
    );
}
