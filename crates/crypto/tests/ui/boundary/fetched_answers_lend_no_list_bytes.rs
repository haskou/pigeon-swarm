// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a set of answers do not leave it (ADR 0025 section 9.7): no
//! getter (E0599, or E0624 for a crate-private one) and no iteration (E0277),
//! so no caller reads the answers, filters them and judges a list of its own.
use pigeon_crypto::identity_records::fetched::FetchedAnswers;

fn read_out(answers: &FetchedAnswers) {
    let _ = answers.lists();
    let _ = answers.bytes();
    let _ = answers.iter();
    for _ in answers {}
}

fn take_out(answers: FetchedAnswers) {
    let _ = answers.into_lists();
    for _ in answers {}
}

fn main() {
    let _ = read_out;
    let _ = take_out;
}
