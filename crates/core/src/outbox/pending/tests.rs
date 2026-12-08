// SPDX-License-Identifier: AGPL-3.0-only
//! Each step of the order of the checks, and the step each later one must not pass before.

use super::*;

const ENQUEUED_AT: u64 = 1_000_000;
const WEEK: u64 = 7 * 24 * 3600;

fn facts() -> PendingFacts {
    PendingFacts {
        enqueued_at: ENQUEUED_AT,
        now: ENQUEUED_AT + 60,
        holder: Holder::Active,
        text: Text::Present,
        gate: Gate::Open,
    }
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
fn a_contact_that_is_gone_drops_the_row_before_every_other_check() {
    assert_eq!(
        verdict_of(|facts| {
            facts.holder = Holder::ContactGone;
            facts.text = Text::Gone;
            facts.now = ENQUEUED_AT + WEEK;
            facts.gate = Gate::Closed;
        }),
        PendingVerdict::Drop(DropReason::ContactGone)
    );
}

#[test]
fn a_holder_that_changed_drops_the_row_before_the_text_the_age_and_the_gate() {
    assert_eq!(
        verdict_of(|facts| {
            facts.holder = Holder::NotActive;
            facts.text = Text::Gone;
            facts.now = ENQUEUED_AT + WEEK;
            facts.gate = Gate::Closed;
        }),
        PendingVerdict::Drop(DropReason::DeviceNotActive)
    );
}

#[test]
fn a_text_that_is_gone_drops_the_row_before_the_age_and_the_gate() {
    assert_eq!(
        verdict_of(|facts| {
            facts.text = Text::Gone;
            facts.now = ENQUEUED_AT + WEEK;
            facts.gate = Gate::Closed;
        }),
        PendingVerdict::Drop(DropReason::HistoryGone)
    );
}

#[test]
fn a_row_expires_at_the_age_limit_and_not_one_second_before() {
    assert_eq!(
        verdict_of(|facts| facts.now = ENQUEUED_AT + WEEK - 1),
        PendingVerdict::Move
    );
    assert_eq!(
        verdict_of(|facts| facts.now = ENQUEUED_AT + WEEK),
        PendingVerdict::Expire
    );
    assert_eq!(
        verdict_of(|facts| facts.now = ENQUEUED_AT + WEEK + 1),
        PendingVerdict::Expire
    );
}

#[test]
fn a_row_that_expired_ends_even_when_the_gate_is_closed() {
    assert_eq!(
        verdict_of(|facts| {
            facts.now = ENQUEUED_AT + WEEK;
            facts.gate = Gate::Closed;
        }),
        PendingVerdict::Expire
    );
}

#[test]
fn a_row_written_beyond_the_clock_plus_the_longest_delay_expires_at_once() {
    let beyond = OutboxSettings::default().max_delay().as_secs();
    assert_eq!(
        verdict_of(|facts| {
            facts.now = 5000;
            facts.enqueued_at = 5000 + beyond;
        }),
        PendingVerdict::Move,
        "at the longest delay the age can still be proven"
    );
    assert_eq!(
        verdict_of(|facts| {
            facts.now = 5000;
            facts.enqueued_at = 5000 + beyond + 1;
        }),
        PendingVerdict::Expire
    );
}

#[test]
fn a_closed_gate_keeps_a_row_that_is_not_yet_due_to_expire() {
    assert_eq!(
        verdict_of(|facts| facts.gate = Gate::Closed),
        PendingVerdict::Stay
    );
}
