// SPDX-License-Identifier: AGPL-3.0-only
//! A `UserAuthorization` cannot be built with a struct expression: its fields
//! are private, so only `Profile::authorize` makes one (card PS-401).
use pigeon_sdk::{AuthorizationMethod, UserAuthorization};

fn probe() -> UserAuthorization {
    UserAuthorization {
        method: AuthorizationMethod::Password,
    }
}

fn main() {}
