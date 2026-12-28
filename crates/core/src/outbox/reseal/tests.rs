// SPDX-License-Identifier: AGPL-3.0-only
//! Each step of the order of the checks, and the step each later one must not pass before.

use super::*;
use crate::outbox::settings::OutboxValues;

const SENT_AT: u64 = 1_000_000;
const WAIT: u64 = 72 * 3600;
const AFTER_THE_WAIT: u64 = SENT_AT + WAIT;
const WEEK: u64 = 7 * 24 * 3600;

/// The wait of a first copy that a node took at `sent_at`.
fn first(sent_at: u64) -> AckWait {
    OutboxSettings::default().ack_wait(Round::First, sent_at, sent_at)
}

fn facts() -> ResealFacts {
    ResealFacts {
        round: Round::First,
        wait: first(SENT_AT),
        now: AFTER_THE_WAIT,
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
            facts.wait = first(5000 + beyond);
            facts.history = HistoryRow::Written { written_at: 5000 };
        }),
        ResealVerdict::Reseal
    );
}

#[test]
fn a_resealed_copy_is_due_at_its_stored_due_time_and_not_one_wait_after_it_was_taken() {
    for (now, verdict) in [
        (AFTER_THE_WAIT, ResealVerdict::NotDue),
        (AFTER_THE_WAIT + 9, ResealVerdict::NotDue),
        (AFTER_THE_WAIT + 10, ResealVerdict::GiveUp),
    ] {
        assert_eq!(
            verdict_of(|facts| {
                facts.round = Round::Reseal;
                facts.wait = AckWait {
                    sent_at: SENT_AT,
                    due_at: AFTER_THE_WAIT + 10,
                };
                facts.now = now;
            }),
            verdict,
            "{now}"
        );
    }
}

#[test]
fn the_wait_is_checked_before_every_other_fact() {
    for round in [Round::First, Round::Reseal] {
        assert_eq!(
            verdict_of(|facts| {
                facts.round = round;
                facts.now = AFTER_THE_WAIT - 1;
                facts.history = HistoryRow::Gone;
                facts.gate = Gate::Closed;
            }),
            ResealVerdict::NotDue,
            "{round:?}"
        );
    }
}

#[test]
fn a_history_row_that_is_gone_drops_the_copy() {
    assert_eq!(
        verdict_of(|facts| facts.history = HistoryRow::Gone),
        ResealVerdict::Drop(DropReason::HistoryGone)
    );
}

#[test]
fn a_gone_history_row_wins_over_a_closed_gate() {
    assert_eq!(
        verdict_of(|facts| {
            facts.history = HistoryRow::Gone;
            facts.gate = Gate::Closed;
        }),
        ResealVerdict::Drop(DropReason::HistoryGone)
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
fn the_re_sealed_round_is_dropped_when_its_text_is_gone() {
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
    facts.wait = short.ack_wait(Round::First, SENT_AT, SENT_AT);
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

/// The verdict on a copy that a new session state made due at once, one hour after a node took it.
fn early_verdict_of(round: Round, now: u64, history: HistoryRow, gate: Gate) -> ResealVerdict {
    verdict_of(|facts| {
        facts.round = round;
        facts.wait = AckWait {
            sent_at: SENT_AT,
            due_at: SENT_AT + 3600,
        };
        facts.now = now;
        facts.history = history;
        facts.gate = gate;
    })
}

#[test]
fn a_copy_that_is_due_early_expires_only_when_its_own_wait_has_passed() {
    let last_early = AFTER_THE_WAIT - 1;
    let fresh = HistoryRow::Written {
        written_at: SENT_AT,
    };
    let old = HistoryRow::Written {
        written_at: last_early - WEEK,
    };
    for (what, history, gate, early, own) in [
        (
            "every check passes",
            fresh,
            Gate::Open,
            ResealVerdict::Reseal,
            ResealVerdict::Reseal,
        ),
        (
            "the gate is closed",
            fresh,
            Gate::Closed,
            ResealVerdict::WaitForGate,
            ResealVerdict::WaitForGate,
        ),
        (
            "past the age limit",
            old,
            Gate::Open,
            ResealVerdict::NotDue,
            ResealVerdict::Expire,
        ),
        (
            "the text is gone",
            HistoryRow::Gone,
            Gate::Open,
            ResealVerdict::Drop(DropReason::HistoryGone),
            ResealVerdict::Drop(DropReason::HistoryGone),
        ),
    ] {
        let of = |now| early_verdict_of(Round::First, now, history, gate);
        assert_eq!(of(SENT_AT + 3599), ResealVerdict::NotDue, "{what}");
        assert_eq!(of(last_early), early, "{what}");
        assert_eq!(of(AFTER_THE_WAIT), own, "{what}");
    }
}

#[test]
fn a_re_sealed_copy_whose_due_time_is_reached_ends_whatever_its_wait_was() {
    let history = HistoryRow::Written {
        written_at: SENT_AT,
    };
    assert_eq!(
        early_verdict_of(Round::Reseal, SENT_AT + 3600, history, Gate::Open),
        ResealVerdict::GiveUp
    );
    assert_eq!(
        early_verdict_of(Round::Reseal, SENT_AT + 3600, HistoryRow::Gone, Gate::Open),
        ResealVerdict::Drop(DropReason::HistoryGone)
    );
}
