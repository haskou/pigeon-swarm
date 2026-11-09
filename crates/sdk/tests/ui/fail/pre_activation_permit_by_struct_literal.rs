// SPDX-License-Identifier: AGPL-3.0-only
//! A `PreActivationPermit` cannot be built with a struct expression: only the
//! accepted provisioning of a new device makes one, for its one reply (ADR
//! 0025 section 2.8.4; holder SL-HOLD-PS1114, B6, T8).
use std::marker::PhantomData;

use pigeon_sdk::port::PreActivationPermit;

fn probe() -> PreActivationPermit<'static> {
    PreActivationPermit {
        provisioning: PhantomData,
    }
}

fn main() {}
