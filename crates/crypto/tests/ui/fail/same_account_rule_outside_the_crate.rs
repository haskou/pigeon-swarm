// SPDX-License-Identifier: AGPL-3.0-only
// The identity store moves a verified key only between two addresses of one
// account, a rule fixed inside the key adapter. This crate names no such trait
// either, so no caller can hand the store a rule that calls every pair of
// addresses one account.
use pigeon_crypto::keys::store::SameAccount;

struct EveryPairIsOneAccount;

impl SameAccount for EveryPairIsOneAccount {}

fn main() {}
