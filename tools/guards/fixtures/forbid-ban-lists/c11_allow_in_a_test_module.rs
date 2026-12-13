// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: an `allow` inside a `cfg(test)` module is refused.

#[cfg(test)]
mod tests {
    #[allow(clippy::disallowed_methods, clippy::disallowed_types)]
    #[test]
    fn the_ban_cannot_be_silenced_in_tests() {
        let _ = std::process::id();
        let _: std::collections::HashSet<u8> = std::collections::HashSet::new();
    }
}
