// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendPermit` is not made by hand (E0451): the removed-state refusal of `pigeon-sdk` is its one
//! source (ADR 0027 section 2.4).
use std::marker::PhantomData;

use pigeon_sdk::port::SendPermit;

fn main() {
    let _permit = SendPermit { vault: PhantomData };
}
