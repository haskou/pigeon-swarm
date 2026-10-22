// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: rand renamed in the manifest is still followed.

pub fn renamed() -> u64 {
    r10::random()
}

use r10::prelude::*;
