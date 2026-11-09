// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendPermit` cannot be built with a struct expression: its field is
//! private, so only the removed-state refusal makes one (ADR 0027 section
//! 2.4; holder SL-HOLD-PS1114, T1).
use std::marker::PhantomData;

use pigeon_sdk::port::SendPermit;

fn probe() -> SendPermit<'static> {
    SendPermit {
        vault: PhantomData,
    }
}

fn main() {}
