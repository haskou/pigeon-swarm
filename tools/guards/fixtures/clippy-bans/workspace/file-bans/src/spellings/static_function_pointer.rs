// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a function pointer in a `static`.

use std::io;
use std::path::Path;

static MAKE: fn(&'static Path) -> io::Result<()> = std::fs::create_dir::<&'static Path>;
