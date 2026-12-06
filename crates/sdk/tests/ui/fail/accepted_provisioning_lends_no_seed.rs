// SPDX-License-Identifier: AGPL-3.0-only
//! An accepted provisioning lends no seed to a front end (E0624): the seed is
//! read inside the SDK, where the keys of the new device are made.
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe(accepted: &AcceptedProvisioning) {
    let _ = accepted.seed();
}

fn main() {}
