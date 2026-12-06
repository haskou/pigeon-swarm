// SPDX-License-Identifier: AGPL-3.0-only
//! The first-run choice is never read from text:
//! `FirstRunChoice` has no `FromStr`, so an environment
//! variable, a file or a message cannot pick the
//! password-only tier; a caller maps its own explicit flag.
use pigeon_sdk::profile::FirstRunChoice;

fn probe(text: &str) -> FirstRunChoice {
    text.parse::<FirstRunChoice>().unwrap()
}

fn main() {}
