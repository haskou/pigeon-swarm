// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: `use std::fs as f`.

use std::path::Path;
use std::fs as f;

pub fn plant(p: &Path) { let _ = f::write(p, b""); }
