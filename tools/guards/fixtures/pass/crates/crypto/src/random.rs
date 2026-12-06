// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the approved draw site of the crypto crate (ADR 0013
//! section 3.3), where `OsRng` may be named inside `fill`, by its path.

use rand09::TryRngCore as _;

pub fn fill(bytes: &mut [u8]) -> bool {
    rand09::rngs::OsRng.try_fill_bytes(bytes).is_ok()
}
