// SPDX-License-Identifier: AGPL-3.0-only
//! A `TryAnyway` cannot be built with a struct expression: its field is
//! private, so only a refusal for memory makes one.
use pigeon_sdk::profile::TryAnyway;

fn probe() -> TryAnyway {
    TryAnyway { _one_open: () }
}

fn main() {}
