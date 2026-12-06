// SPDX-License-Identifier: AGPL-3.0-only
//! A `RoundVerdict` has no `Default`: no empty verdict stands for a decision that was not made.
use pigeon_core::rotation::rounds::RoundVerdict;

fn probe() -> RoundVerdict {
    RoundVerdict::default()
}

fn main() {}
