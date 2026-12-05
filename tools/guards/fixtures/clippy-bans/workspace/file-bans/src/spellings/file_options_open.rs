// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: `File::options().open(path)`.

use std::fs::File;
use std::path::Path;

pub fn plant(p: &Path) { let _ = File::options().append(true).open(p); }
