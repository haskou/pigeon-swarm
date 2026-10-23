// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: test targets are not scanned.

fn sample() {
    let _ = rand::rngs::SysRng;
}
