// SPDX-License-Identifier: AGPL-3.0-only
//! The store cannot build a `RoundVerdict` for a record it wants to write: the fields are private
//! to `pigeon_core::rotation::rounds`, so a write exists only for a decided verdict.
use std::collections::BTreeMap;

use pigeon_core::rotation::rounds::{RoundVerdict, Transition};
use pigeon_store::{database::Transaction, rotation_mark::apply_in};

fn probe(transaction: &Transaction<'_>) {
    let verdict = RoundVerdict {
        read: None,
        transition: Transition::Join,
        next: BTreeMap::new(),
    };
    let _ = apply_in(transaction, verdict);
}

fn main() {}
