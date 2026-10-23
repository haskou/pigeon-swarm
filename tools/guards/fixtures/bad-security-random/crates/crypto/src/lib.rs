// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: pigeon-crypto is scanned like every other crate
//! (PS-236; its forbidden forms live in `bad-security-random-crypto`), so
//! this clean use of the `rand` 0.9 OS generator must not be reported.

use rand09::TryRngCore as _;
use rand09::rngs::OsRng;

pub fn clean(bytes: &mut [u8]) -> bool {
    OsRng.try_fill_bytes(bytes).is_ok()
}
