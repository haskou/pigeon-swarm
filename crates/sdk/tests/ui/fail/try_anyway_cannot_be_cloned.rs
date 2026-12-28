// SPDX-License-Identifier: AGPL-3.0-only
//! One refusal for memory gives one open: `TryAnyway` is not `Clone`.
use pigeon_sdk::profile::TryAnyway;

fn probe(try_anyway: TryAnyway) -> (TryAnyway, TryAnyway) {
    (try_anyway.clone(), try_anyway)
}

fn main() {}
