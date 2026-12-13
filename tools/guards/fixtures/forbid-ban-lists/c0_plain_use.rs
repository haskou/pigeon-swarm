// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: both ban lists fire on a plain use, in test code too.

use std::collections::HashSet;

/// A banned type outside tests.
pub fn kind() -> HashSet<u8> {
    HashSet::new()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_method_ban_holds_in_tests() {
        let _ = std::process::id();
    }
}
