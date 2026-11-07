// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a function pointer in a `static`.

use std::io;
use std::path::Path;

static MAKE: fn(&'static Path) -> io::Result<()> = std::fs::create_dir::<&'static Path>;
