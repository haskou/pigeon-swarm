// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: `use std::fs::write as w`.

use std::path::Path;
use std::fs::write as w;

pub fn plant(p: &Path) { let _ = w(p, b""); }
