// SPDX-License-Identifier: AGPL-3.0-only
//! A set of answers loses no answer between the fetch and the decision (ADR
//! 0025 section 9.7): it has no `remove`, `swap_remove`, `pop`, `retain`,
//! `truncate`, `clear` or `drain` (E0599), so a fork that one node served
//! cannot be taken out before the decision reads it.
use pigeon_crypto::identity_records::fetched::FetchedAnswers;

fn drop_the_fork(answers: &mut FetchedAnswers) {
    let _ = answers.remove(0);
    let _ = answers.swap_remove(0);
    let _ = answers.pop();
    answers.retain(|_| true);
    answers.truncate(1);
    answers.clear();
    let _ = answers.drain(..);
}

fn main() {
    let _ = drop_the_fork;
}
