// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of `VerifiedListFetch`: the same imports
//! compile, and the one permitted shape is accepted, so the failures cannot be
//! the harness. The type can be named and passed by value, and it is consumed
//! once; nothing outside the crate makes one, and no conversion out of it is
//! public (the crate spends it into the address it stands for).
use pigeon_sdk::profile::VerifiedListFetch;

/// The proof is spent by its one use.
fn consume(proof: VerifiedListFetch) {
    drop(proof);
}

fn main() {
    let _ = consume;
}
