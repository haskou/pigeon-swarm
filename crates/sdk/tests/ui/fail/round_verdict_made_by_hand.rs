// SPDX-License-Identifier: AGPL-3.0-only
//! A `RoundVerdict` cannot be built with a struct expression from the SDK: its fields are private
//! to `pigeon_core::rotation::rounds`, so only `join`, `due`, `link` and `complete` make one and
//! the store applies only a decided verdict.
use std::collections::BTreeMap;

use pigeon_core::rotation::rounds::{RoundVerdict, Transition};

fn probe() -> RoundVerdict {
    RoundVerdict {
        read: None,
        transition: Transition::Join,
        next: BTreeMap::new(),
    }
}

fn main() {}
