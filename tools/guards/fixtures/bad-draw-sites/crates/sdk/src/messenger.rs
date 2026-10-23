// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the approved draw site of the sdk (row 10). It may name
//! `SysRng`, not `OsRng`.

use rand::{TryRng as _, rngs::SysRng};

pub fn mailbox_id(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}

pub fn wrong_generator_for_this_crate() -> rand_core::OsRng {
    todo!()
}
