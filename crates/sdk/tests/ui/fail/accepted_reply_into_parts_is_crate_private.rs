// SPDX-License-Identifier: AGPL-3.0-only
//! `AcceptedReply::into_parts` hands out the write grants of the new device; it is private (E0624).
use pigeon_sdk::linking::AcceptedReply;

fn probe() {
    let _ = AcceptedReply::into_parts;
}

fn main() {}
