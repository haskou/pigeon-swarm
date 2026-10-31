// SPDX-License-Identifier: AGPL-3.0-only
//! There is no empty `UserAuthorization`: it has no `Default` (card PS-401).
use pigeon_sdk::UserAuthorization;

fn probe() -> UserAuthorization {
    UserAuthorization::default()
}

fn main() {}
