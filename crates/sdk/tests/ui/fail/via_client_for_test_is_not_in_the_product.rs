// SPDX-License-Identifier: AGPL-3.0-only
//! The `ViaClient` the unit tests of the crate use exists only under
//! `cfg(test)` of `pigeon-sdk`: a dependent crate does not see it (holder
//! SL-HOLD-PS1114, B4, T7b).
use pigeon_sdk::port::ViaClient;

fn probe() -> ViaClient {
    ViaClient::for_test()
}

fn main() {}
