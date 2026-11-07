// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: `<File>::create`.

use std::fs::File;
use std::path::Path;

pub fn plant(p: &Path) { let _ = <File>::create(p); }
