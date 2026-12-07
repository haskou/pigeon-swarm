// SPDX-License-Identifier: AGPL-3.0-only
//! Each step of the order of the checks, and the step each later one must not pass before.

use super::*;
use crate::outbox::settings::OutboxValues;

const SENT_AT: u64 = 1_000_000;
const WAIT: u64 = 72 * 3600;
const AFTER_THE_WAIT: u64 = SENT_AT + WAIT;
const WEEK: u64 = 7 * 24 * 3600;

fn facts() -> ResealFacts {
    ResealFacts {
        round: Round::First,
        sent_at: SENT_AT,
        now: AFTER_THE_WAIT,
        holder: Holder::Active,
        history: HistoryRow::Written {
            written_at: SENT_AT - 10,
        },
        gate: Gate::Open,
    }
}

fn verdict_of(change: impl FnOnce(&mut ResealFacts)) -> ResealVerdict {
    let mut facts = facts();
    change(&mut facts);
    verdict(&OutboxSettings::default(), &facts)
}

#[test]
fn a_copy_whose_wait_has_passed_and_whose_checks_pass_is_sealed_again() {
    assert_eq!(verdict_of(|_| {}), ResealVerdict::Reseal);
}

#[test]
fn a_copy_is_not_due_one_second_before_the_wait_ends_and_is_due_at_it() {
    assert_eq!(
        verdict_of(|facts| facts.now = AFTER_THE_WAIT - 1),
        ResealVerdict::NotDue
    );
    assert_eq!(
        verdict_of(|facts| facts.now = AFTER_THE_WAIT),
        ResealVerdict::Reseal
    );
}

#[test]
fn a_copy_taken_beyond_the_clock_plus_the_longest_delay_is_due_at_once() {
    let beyond = OutboxSettings::default().max_delay().as_secs() + 1;
    assert_eq!(
        verdict_of(|facts| {
            facts.now = 5000;
            facts.sent_at = 5000 + beyond;
            facts.history = HistoryRow::Written { written_at: 5000 };
        }),
        ResealVerdict::Reseal
    );
}

#[test]
fn the_wait_is_checked_before_every_other_fact() {
    for round in [Round::First, Round::Reseal] {
        assert_eq!(
            verdict_of(|facts| {
                facts.round = round;
                facts.now = AFTER_THE_WAIT - 1;
                facts.holder = Holder::ContactGone;
                facts.history = HistoryRow::Gone;
                facts.gate = Gate::Closed;
            }),
            ResealVerdict::NotDue,
            "{round:?}"
        );
    }
}

#[test]
fn a_contact_that_is_gone_drops_the_copy() {
    assert_eq!(
        verdict_of(|facts| facts.holder = Holder::ContactGone),
        ResealVerdict::Drop(DropReason::ContactGone)
    );
}

#[test]
fn a_device_with_no_active_holder_or_a_new_one_drops_the_copy_and_never_gets_it() {
    assert_eq!(
        verdict_of(|facts| facts.holder = Holder::NotActive),
        ResealVerdict::Drop(DropReason::DeviceNotActive)
    );
}

#[test]
fn a_history_row_that_is_gone_drops_the_copy() {
    assert_eq!(
        verdict_of(|facts| facts.history = HistoryRow::Gone),
        ResealVerdict::Drop(DropReason::HistoryGone)
    );
}

#[test]
fn a_drop_wins_over_the_age_limit_and_over_a_closed_gate() {
    for holder in [Holder::ContactGone, Holder::NotActive] {
        assert!(matches!(
            verdict_of(|facts| {
                facts.holder = holder;
                facts.history = HistoryRow::Written { written_at: 0 };
                facts.gate = Gate::Closed;
            }),
            ResealVerdict::Drop(_)
        ));
    }
    assert_eq!(
        verdict_of(|facts| {
            facts.history = HistoryRow::Gone;
            facts.gate = Gate::Closed;
        }),
        ResealVerdict::Drop(DropReason::HistoryGone)
    );
    assert_eq!(
        verdict_of(|facts| {
            facts.holder = Holder::ContactGone;
            facts.history = HistoryRow::Gone;
        }),
        ResealVerdict::Drop(DropReason::ContactGone),
        "the contact is looked at before the history row"
    );
}

#[test]
fn a_message_past_its_age_limit_expires_whether_or_not_the_gate_is_open() {
    for gate in [Gate::Open, Gate::Closed] {
        assert_eq!(
            verdict_of(|facts| {
                facts.gate = gate;
                facts.history = HistoryRow::Written {
                    written_at: facts.now - WEEK,
                };
            }),
            ResealVerdict::Expire,
            "{gate:?}"
        );
    }
}

#[test]
fn a_message_one_second_under_its_age_limit_is_not_expired() {
    assert_eq!(
        verdict_of(|facts| {
            facts.history = HistoryRow::Written {
                written_at: facts.now - WEEK + 1,
            };
        }),
        ResealVerdict::Reseal
    );
}

#[test]
fn a_history_row_written_beyond_the_clock_plus_the_longest_delay_expires() {
    let beyond = OutboxSettings::default().max_delay().as_secs() + 1;
    assert_eq!(
        verdict_of(|facts| {
            facts.history = HistoryRow::Written {
                written_at: facts.now + beyond,
            };
        }),
        ResealVerdict::Expire
    );
}

#[test]
fn a_closed_gate_keeps_the_copy_awaiting() {
    assert_eq!(
        verdict_of(|facts| facts.gate = Gate::Closed),
        ResealVerdict::WaitForGate
    );
}

#[test]
fn the_re_sealed_round_gives_up_and_is_never_sealed_a_second_time() {
    assert_eq!(
        verdict_of(|facts| facts.round = Round::Reseal),
        ResealVerdict::GiveUp
    );
}

#[test]
fn the_re_sealed_round_gives_up_whatever_the_age_and_the_gate_say() {
    assert_eq!(
        verdict_of(|facts| {
            facts.round = Round::Reseal;
            facts.gate = Gate::Closed;
            facts.history = HistoryRow::Written { written_at: 0 };
        }),
        ResealVerdict::GiveUp
    );
}

#[test]
fn the_re_sealed_round_is_dropped_when_its_target_or_its_text_is_gone() {
    assert_eq!(
        verdict_of(|facts| {
            facts.round = Round::Reseal;
            facts.holder = Holder::NotActive;
        }),
        ResealVerdict::Drop(DropReason::DeviceNotActive)
    );
    assert_eq!(
        verdict_of(|facts| {
            facts.round = Round::Reseal;
            facts.history = HistoryRow::Gone;
        }),
        ResealVerdict::Drop(DropReason::HistoryGone)
    );
}

#[test]
fn the_wait_and_the_age_limit_are_the_settings_and_not_fixed_values() {
    let short = OutboxSettings::new(OutboxValues {
        reseal_wait: std::time::Duration::from_hours(1),
        max_age: std::time::Duration::from_hours(2),
        ..OutboxValues::default()
    })
    .unwrap();
    let mut facts = facts();
    facts.now = SENT_AT + 3600;
    facts.history = HistoryRow::Written {
        written_at: facts.now - 7199,
    };
    assert_eq!(verdict(&short, &facts), ResealVerdict::Reseal);
    facts.history = HistoryRow::Written {
        written_at: facts.now - 7200,
    };
    assert_eq!(verdict(&short, &facts), ResealVerdict::Expire);
}
