// SPDX-License-Identifier: AGPL-3.0-only
//! The rule for a test that starts a product program, or calls a product entry,
//! that makes a profile: such a profile puts its key in the key store of the
//! computer, and on macOS that is the login keychain of the person who runs the
//! test. The test ends there before it starts anything, with [`NOT_RUN`].

/// What a test prints when it ends for this rule.
pub const NOT_RUN: &str = "note: not run: the program would make an item in the login keychain; \
                           run this test through ./dev";

/// Whether a new profile of a product program on the system `os` (a
/// `std::env::consts::OS` name) can get an item in the login keychain of the
/// user. On macOS a build without an Apple-issued signature gets none (ADR 0008
/// section 2.3 rule 3), but a test does not know how its program was signed, so
/// the answer goes by the system alone.
#[must_use]
pub fn is_the_key_store_of(os: &str) -> bool {
    os == "macos"
}

#[cfg(test)]
mod tests {
    use super::is_the_key_store_of;

    #[test]
    fn the_login_keychain_is_the_key_store_of_macos_only() {
        assert!(is_the_key_store_of("macos"));
        assert!(!is_the_key_store_of("linux"));
    }
}
