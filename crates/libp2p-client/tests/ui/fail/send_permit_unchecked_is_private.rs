// SPDX-License-Identifier: AGPL-3.0-only
//! The constructor of a `SendPermit` that checks nothing is private to `pigeon-sdk` (E0624).
use pigeon_sdk::port::SendPermit;

fn main() {
    let _permit = SendPermit::unchecked();
}
