// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: `UserAuthorization` is not `Clone`
//! (card PS-401).
use pigeon_sdk::UserAuthorization;

fn probe(authorization: UserAuthorization) -> (UserAuthorization, UserAuthorization) {
    (authorization.clone(), authorization)
}

fn main() {}
