// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device lends no seed (E0624): the seed has one exit, the
//! display of a new account (ADR 0001 section 2.7.2 item 3).
use pigeon_sdk::DeviceAccount;

fn probe(handle: &DeviceAccount) {
    let _ = handle.seed();
}

fn main() {}
