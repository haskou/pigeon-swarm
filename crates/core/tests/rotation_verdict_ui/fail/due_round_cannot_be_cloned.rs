// SPDX-License-Identifier: AGPL-3.0-only
//! A `DueRound` has no `Clone`: one sealed round has one handle, which completes it once.
use pigeon_core::rotation::rounds::DueRound;

fn probe(round: &DueRound) -> DueRound {
    round.clone()
}

fn main() {}
