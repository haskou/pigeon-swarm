// SPDX-License-Identifier: AGPL-3.0-only
//! The first-run choice is always the caller's: `FirstRunChoice` has no
//! `Default`, so no caller gets the password-only choice without naming it
//! (card PS-959, holder SL-HOLD-PS959-r3 6/8, mutant mp3).
use pigeon_sdk::profile::FirstRunChoice;

fn probe() -> FirstRunChoice {
    FirstRunChoice::default()
}

fn main() {}
