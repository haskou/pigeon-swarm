// SPDX-License-Identifier: AGPL-3.0-only
//! A local macro_rules (case 15).

macro_rules! start {
    () => {
        std::time::Instant::now()
    };
}

pub fn plant() {
    let _ = start!();
}
