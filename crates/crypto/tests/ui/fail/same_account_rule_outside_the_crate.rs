// SPDX-License-Identifier: AGPL-3.0-only
// The identity store moves a verified key only between two addresses of one
// account, and asks the crate's address module through `SameAccount`. No other
// crate can name that trait, so none can hand the store a rule that calls every
// pair of addresses one account.
use pigeon_crypto::keys::store::SameAccount;

struct EveryPairIsOneAccount;

impl SameAccount for EveryPairIsOneAccount {}

fn main() {}
