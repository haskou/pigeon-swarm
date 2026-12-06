// SPDX-License-Identifier: AGPL-3.0-only
//! A `RoundVerdict` and a `DueRound` have no `Deserialize`: no bytes from a file or a wire stand
//! for a decision or for a sealed round.
use pigeon_core::rotation::rounds::{DueRound, RoundVerdict};

fn needs_deserialize<T: serde::de::DeserializeOwned>() {}

fn probe() {
    needs_deserialize::<RoundVerdict>();
    needs_deserialize::<DueRound>();
}

fn main() {}
