// SPDX-License-Identifier: AGPL-3.0-only
//! The SDK receives the set of every answer of one rotation from
//! `pigeon-directory` and hands it to the decision of `pigeon-crypto` whole
//! (ADR 0025 section 9.7): `FetchedAnswers` has no `remove`, `pop`, `retain`
//! or `clear` (E0599), so a fork one node served cannot be dropped on the way.
use pigeon_crypto::identity_records::fetched::FetchedAnswers;

fn drop_the_fork(answers: &mut FetchedAnswers) {
    let _ = answers.remove(0);
    let _ = answers.pop();
    answers.retain(|_| true);
    answers.clear();
}

fn main() {
    let _ = drop_the_fork;
}
