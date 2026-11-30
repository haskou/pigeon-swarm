// SPDX-License-Identifier: AGPL-3.0-only
//! `complete` takes the `DueRound` by value: a round completes once, and a second completion
//! needs a new `due` call.
use pigeon_core::rotation::rounds::{DueRound, RoundRead, complete};

fn probe(read: &RoundRead, round: DueRound) {
    let _ = complete(read, round);
    let _ = complete(read, round);
}

fn main() {}
