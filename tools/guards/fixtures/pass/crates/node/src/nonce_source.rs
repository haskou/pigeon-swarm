// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: an approved draw site (ADR 0013 section 3.3, row 12), where
//! `SysRng` may be named.

use rand::{TryRng as _, rngs::SysRng};

pub fn fill(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}
