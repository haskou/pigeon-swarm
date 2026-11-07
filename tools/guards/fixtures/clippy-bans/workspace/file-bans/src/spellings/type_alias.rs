// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a type alias of `File`.

use std::path::Path;
type Handle = std::fs::File;

pub fn plant(p: &Path) { let _ = Handle::create(p); }
