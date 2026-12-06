// SPDX-License-Identifier: AGPL-3.0-only
//! A `VerifiedJoin` has no `Default`:
//! an empty join is not made by chance.
use pigeon_core::own_list::VerifiedJoin;

fn probe() {
    let _ = VerifiedJoin::default();
}

fn main() {}
