// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the seed bans (PS-766): one function each, in the order of
//! `SEED_PATHS` in tests/clippy_bans.rs. The parsers are planted as calls, the accessor as a call
//! on the account the stub of `pigeon-core` makes.

use pigeon_core::account::Account;
use pigeon_crypto::seed::Seed;

pub fn seed_from_provisioning() { let _ = Seed::from_provisioning(b""); }
pub fn seed_parse_typed() { let _ = Seed::parse_typed(""); }
pub fn account_seed(account: &Account) { let _ = account.seed(); }
