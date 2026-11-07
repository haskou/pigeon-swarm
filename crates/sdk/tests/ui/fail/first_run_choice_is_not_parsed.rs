// SPDX-License-Identifier: AGPL-3.0-only
//! The first-run choice is never read from text: `FirstRunChoice` has no
//! `FromStr`, so an environment variable, a file or a message cannot pick the
//! password-only tier; a caller maps its own explicit flag (card PS-959, holder
//! SL-HOLD-PS959-r3 6/8, mutant mp4).
use pigeon_sdk::profile::FirstRunChoice;

fn probe(text: &str) -> FirstRunChoice {
    text.parse::<FirstRunChoice>().unwrap()
}

fn main() {}
