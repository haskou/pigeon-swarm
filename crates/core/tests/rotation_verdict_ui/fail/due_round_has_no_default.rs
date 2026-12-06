// SPDX-License-Identifier: AGPL-3.0-only
//! A `DueRound` has no `Default`: no handle stands for a round that no `due` call sealed.
use pigeon_core::rotation::rounds::DueRound;

fn probe() -> DueRound {
    DueRound::default()
}

fn main() {}
