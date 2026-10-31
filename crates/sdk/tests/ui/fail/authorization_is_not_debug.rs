// SPDX-License-Identifier: AGPL-3.0-only
//! `UserAuthorization` has no `Debug`, so it is never formatted into a log
//! line or an error text (card PS-401).
use pigeon_sdk::UserAuthorization;

fn probe(authorization: &UserAuthorization) -> String {
    format!("{authorization:?}")
}

fn main() {}
