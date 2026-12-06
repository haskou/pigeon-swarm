// SPDX-License-Identifier: AGPL-3.0-only
//! A `PreActivationPermit` is not made by hand (E0451): only an accepted provisioning gives one.
use std::marker::PhantomData;

use pigeon_sdk::port::PreActivationPermit;

fn main() {
    let _permit = PreActivationPermit {
        provisioning: PhantomData,
    };
}
