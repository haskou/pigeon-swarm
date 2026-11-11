// SPDX-License-Identifier: AGPL-3.0-only
//! The constructor the unit tests of the crate use exists only under
//! `cfg(test)` of `pigeon-sdk`: a dependent crate does not see it (card PS-401).
use pigeon_sdk::{DeviceAccount, UserAuthorization};

fn probe(account: &DeviceAccount) {
    let _ = UserAuthorization::for_test(account);
}

fn main() {}
