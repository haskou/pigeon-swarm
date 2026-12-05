// SPDX-License-Identifier: AGPL-3.0-only
//! A spelling of a banned file call: a function stored as a value in a map.

use std::collections::HashMap;
use std::io;
use std::path::Path;

pub fn plant() {
    let mut table: HashMap<&str, fn(&'static Path) -> io::Result<()>> = HashMap::new();
    table.insert("remove", std::fs::remove_file::<&'static Path>);
}
