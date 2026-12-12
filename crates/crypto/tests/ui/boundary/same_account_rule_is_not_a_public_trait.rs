// SPDX-License-Identifier: AGPL-3.0-only
// The rule that a verified key moves only between two addresses of one
// account lives inside the adapter: no caller can name a trait to hand the
// identity store a rule that calls every pair of addresses one account.
use pigeon_keys::SameAccount;
use pigeon_keys::store::SameAccount as StoreSameAccount;

struct EveryPairIsOneAccount;

impl SameAccount for EveryPairIsOneAccount {}
impl StoreSameAccount for EveryPairIsOneAccount {}

fn main() {}
