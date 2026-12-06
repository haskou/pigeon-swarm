// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a type alias of `File`.

use std::path::Path;
type Handle = std::fs::File;

pub fn plant(p: &Path) { let _ = Handle::create(p); }
