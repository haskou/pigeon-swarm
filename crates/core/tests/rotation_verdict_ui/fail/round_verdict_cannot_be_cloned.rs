// SPDX-License-Identifier: AGPL-3.0-only
//! A `RoundVerdict` has no `Clone`: one decision is applied once.
use pigeon_core::rotation::rounds::RoundVerdict;

fn probe(verdict: &RoundVerdict) -> RoundVerdict {
    verdict.clone()
}

fn main() {}
