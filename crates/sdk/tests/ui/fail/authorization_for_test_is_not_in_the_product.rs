// SPDX-License-Identifier: AGPL-3.0-only
//! The constructor the unit tests of the crate use exists only under
//! `cfg(test)` of `pigeon-sdk`: a dependent crate does not see it (card PS-401).
use pigeon_sdk::{Account, UserAuthorization};

fn probe(account: &Account) {
    let _ = UserAuthorization::for_test(account);
}

fn main() {}
