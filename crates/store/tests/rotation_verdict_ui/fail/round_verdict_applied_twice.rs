// SPDX-License-Identifier: AGPL-3.0-only
//! A `RoundVerdict` is consumed by `apply_in`: one decision is one write, a second write needs a
//! new read and a new decision.
use pigeon_core::rotation::rounds::RoundVerdict;
use pigeon_store::{database::Transaction, rotation_mark::apply_in};

fn probe(transaction: &Transaction<'_>, verdict: RoundVerdict) {
    let _ = apply_in(transaction, verdict);
    let _ = apply_in(transaction, verdict);
}

fn main() {}
