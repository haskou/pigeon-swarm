// SPDX-License-Identifier: AGPL-3.0-only
//! The table of [`ListHolds::step`], one row a test, on whole milliseconds.

use pigeon_crypto::{account::AccountId, mothers};

use super::{ListHolds, ListStep};

const HOLD: u64 = 600_000;
const WAIT: u64 = 30_000;
const START: u64 = 1_000_000;

fn account(provisioning: &[u8; 64]) -> AccountId {
    *mothers::Account::of(provisioning).keys().account_id()
}

fn bob() -> AccountId {
    account(mothers::provisioning_b())
}

fn carol() -> AccountId {
    account(mothers::provisioning_c())
}

/// The holds after a fetch for each of `accounts` at `now_ms` that no node answered, each in a
/// round of its own, and a new round.
fn failed(holds: &mut ListHolds, accounts: &[AccountId], now_ms: u64) {
    for account in accounts {
        holds.start_round();
        holds.fetch_starts(account, now_ms, WAIT);
    }
    holds.start_round();
}

#[test]
fn the_first_message_of_an_account_fetches() {
    assert_eq!(
        ListHolds::default().step(&bob(), START, HOLD),
        ListStep::Fetch
    );
}

#[test]
fn a_failed_fetch_holds_until_the_next_try_is_due() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob()], START);

    assert_eq!(
        holds.step(&bob(), START, HOLD),
        ListStep::Hold { wait_ms: WAIT }
    );
    assert_eq!(
        holds.step(&bob(), START + WAIT - 1, HOLD),
        ListStep::Hold { wait_ms: 1 }
    );
    assert_eq!(holds.step(&bob(), START + WAIT, HOLD), ListStep::Fetch);
}

#[test]
fn the_hold_is_counted_from_the_first_failed_fetch_and_ends_at_the_limit() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob()], START);
    failed(&mut holds, &[bob()], START + HOLD - 10);

    assert_eq!(
        holds.step(&bob(), START + HOLD - 1, HOLD),
        ListStep::Hold { wait_ms: 1 },
        "one millisecond before the limit"
    );
    assert_eq!(holds.step(&bob(), START + HOLD, HOLD), ListStep::Open);
    assert_eq!(
        holds.step(&bob(), START + HOLD - 10 + WAIT, HOLD),
        ListStep::Fetch,
        "a later message tries again when a try is due"
    );
    failed(&mut holds, &[bob()], START + HOLD - 10 + WAIT);
    assert_eq!(
        holds.step(&bob(), START + HOLD - 10 + WAIT, HOLD),
        ListStep::Open,
        "and is never held again"
    );
}

#[test]
fn a_clock_that_went_back_ends_the_hold_after_one_more_try() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob()], START);

    assert_eq!(holds.step(&bob(), START - 1, HOLD), ListStep::Fetch);
    holds.fetch_starts(&bob(), START - 1, WAIT);

    assert_eq!(holds.step(&bob(), START - 1, HOLD), ListStep::Open);
}

#[test]
fn a_round_with_a_silent_node_fetches_for_no_other_account() {
    let mut holds = ListHolds::default();
    holds.start_round();
    holds.fetch_starts(&bob(), START, WAIT);

    assert_eq!(
        holds.step(&carol(), START, HOLD),
        ListStep::Hold { wait_ms: 0 },
        "held untried: only a new round is missing"
    );
    holds.start_round();
    assert_eq!(holds.step(&carol(), START, HOLD), ListStep::Fetch);
}

#[test]
fn a_list_that_arrived_in_a_silent_round_opens_no_untried_account() {
    let mut holds = ListHolds::default();
    holds.start_round();
    holds.fetch_starts(&bob(), START, WAIT);
    let dee = account(mothers::provisioning_d());

    holds.list_arrived(|account| *account == carol());

    assert_eq!(
        holds.step(&dee, START, HOLD),
        ListStep::Hold { wait_ms: 0 },
        "never asked for, so no hold is over"
    );
    holds.start_round();
    assert_eq!(holds.step(&dee, START, HOLD), ListStep::Fetch);
}

#[test]
fn a_list_of_the_account_that_arrived_in_its_silent_round_does_not_open_its_message() {
    let mut holds = ListHolds::default();
    holds.start_round();
    holds.fetch_starts(&bob(), START, WAIT);

    holds.list_arrived(|account| *account == bob());

    assert_eq!(
        holds.step(&bob(), START, HOLD),
        ListStep::Hold { wait_ms: 0 },
        "a device that list did not name may still be asked for"
    );
    holds.start_round();
    assert_eq!(holds.step(&bob(), START, HOLD), ListStep::Fetch);
}

#[test]
fn a_round_whose_fetches_are_answered_fetches_for_every_account() {
    let mut holds = ListHolds::default();
    holds.start_round();
    holds.fetch_starts(&bob(), START, WAIT);
    holds.answered(&bob());

    assert_eq!(holds.step(&carol(), START, HOLD), ListStep::Fetch);
}

#[test]
fn an_answer_with_no_usable_list_opens_at_once_and_asks_nothing_again() {
    let mut holds = ListHolds::default();
    holds.fetch_starts(&bob(), START, WAIT);
    holds.answered(&bob());

    for now_ms in [START, START + WAIT, START + 10 * HOLD] {
        assert_eq!(holds.step(&bob(), now_ms, HOLD), ListStep::Open);
    }
}

#[test]
fn many_silent_accounts_wait_no_longer_than_the_first_one() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob()], START);
    failed(&mut holds, &[carol()], START + HOLD - 5);

    assert_eq!(
        holds.step(&carol(), START + HOLD - 1, HOLD),
        ListStep::Hold { wait_ms: 1 }
    );
    assert_eq!(holds.step(&carol(), START + HOLD, HOLD), ListStep::Open);
}

#[test]
fn an_untried_account_opens_in_a_silent_round_once_the_node_was_silent_for_the_whole_hold() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob()], START);
    holds.fetch_starts(&bob(), START + HOLD, WAIT);

    assert_eq!(holds.step(&carol(), START + HOLD, HOLD), ListStep::Open);
}

#[test]
fn an_answer_for_one_account_starts_the_silence_anew_and_leaves_the_hold_of_another() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob(), carol()], START);

    holds.answered(&bob());

    assert_eq!(
        holds.step(&carol(), START + 1, HOLD),
        ListStep::Hold { wait_ms: WAIT - 1 }
    );
    failed(&mut holds, &[carol()], START + HOLD - 1);
    assert_eq!(
        holds.step(&carol(), START + HOLD, HOLD),
        ListStep::Open,
        "its own first failure still counts"
    );
    let dee = account(mothers::provisioning_d());
    failed(&mut holds, &[dee], START + HOLD);
    assert_eq!(
        holds.step(&dee, START + HOLD + 1, HOLD),
        ListStep::Hold { wait_ms: WAIT - 1 },
        "the silence is counted from the first failure after the answer"
    );
}

#[test]
fn a_list_that_arrived_on_another_path_ends_the_hold_of_its_account_only() {
    let mut holds = ListHolds::default();
    failed(&mut holds, &[bob(), carol()], START);

    holds.list_arrived(|account| *account == bob());

    assert_eq!(holds.step(&bob(), START + 1, HOLD), ListStep::Fetch);
    assert_eq!(
        holds.step(&carol(), START + 1, HOLD),
        ListStep::Hold { wait_ms: WAIT - 1 }
    );
    holds.answered(&bob());
    holds.list_arrived(|account| *account == bob());
    assert_eq!(
        holds.step(&bob(), START + 1, HOLD),
        ListStep::Open,
        "an answered account is not asked for twice"
    );
}

#[test]
fn a_forgotten_account_is_a_first_sight_again() {
    let mut holds = ListHolds::default();
    holds.fetch_starts(&bob(), START, WAIT);
    holds.answered(&bob());

    holds.forget(&bob());

    assert_eq!(holds.step(&bob(), START, HOLD), ListStep::Fetch);
}
