// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the approved draw site of the crypto crate (ADR 0013
//! section 3.3), where `OsRng` may be named.

use rand09::TryRngCore as _;
use rand09::rngs::OsRng;

pub fn fill(bytes: &mut [u8]) -> bool {
    OsRng.try_fill_bytes(bytes).is_ok()
}
