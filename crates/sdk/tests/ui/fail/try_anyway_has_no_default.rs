// SPDX-License-Identifier: AGPL-3.0-only
//! There is no Try anyway without a refusal for memory: `TryAnyway` has no
//! `Default`.
use pigeon_sdk::profile::TryAnyway;

fn probe() -> TryAnyway {
    TryAnyway::default()
}

fn main() {}
