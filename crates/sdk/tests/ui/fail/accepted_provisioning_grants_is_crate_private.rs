// SPDX-License-Identifier: AGPL-3.0-only
//! `AcceptedProvisioning::grants` lends the carried grants; it is private (E0624).
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe() {
    let _ = AcceptedProvisioning::grants;
}

fn main() {}
