// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the approved draw site of the node (row 12) in
//! `pigeon-node`; the same file name in another crate is not one.

use rand::{TryRng as _, rngs::SysRng};

pub fn fill(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}
