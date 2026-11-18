// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the former draw site of the node (row 12), none since PS-774:
//! both names of `SysRng` are reported.

use rand::{TryRng as _, rngs::SysRng};

pub fn fill(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}
