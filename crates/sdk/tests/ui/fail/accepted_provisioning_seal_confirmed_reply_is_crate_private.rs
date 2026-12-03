// SPDX-License-Identifier: AGPL-3.0-only
//! `AcceptedProvisioning::seal_confirmed_reply` takes the write grants of the new
//! device; it is private (E0624).
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe() {
    let _ = AcceptedProvisioning::seal_confirmed_reply;
}

fn main() {}
