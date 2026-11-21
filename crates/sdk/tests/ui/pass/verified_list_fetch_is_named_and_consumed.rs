// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of `VerifiedListFetch`: the same imports
//! compile, and the one permitted shape is accepted, so the failures cannot be
//! the harness. The type can be named and passed by value, and it is consumed
//! into the address it stands for; nothing outside the crate makes one.
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_sdk::profile::VerifiedListFetch;

/// The address a proof stands for; the proof is spent.
fn consume(proof: VerifiedListFetch) -> SessionRecordAddress {
    proof.into()
}

fn main() {
    let _ = consume;
}
