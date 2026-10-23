// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: the approved site `messenger.rs` next to a file
//! that is not one.

mod messenger;

use rand::rngs::SysRng;

pub fn elsewhere() {
    let _ = SysRng;
}
