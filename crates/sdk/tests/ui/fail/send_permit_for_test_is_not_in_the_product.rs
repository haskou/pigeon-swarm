// SPDX-License-Identifier: AGPL-3.0-only
//! The `SendPermit` the unit tests of the crate use exists only under
//! `cfg(test)` of `pigeon-sdk`: a dependent crate does not see it, so the one
//! permit outside the crate is the refusal's (ADR 0027 section 2.4).
use pigeon_sdk::port::SendPermit;

fn probe() -> SendPermit<'static> {
    SendPermit::for_test()
}

fn main() {}
