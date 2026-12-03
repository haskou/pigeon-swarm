// SPDX-License-Identifier: AGPL-3.0-only
//! `AcceptedProvisioning::seal_refused_reply` uses the session of the linking;
//! it is private (E0624).
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe() {
    let _ = AcceptedProvisioning::seal_refused_reply;
}

fn main() {}
