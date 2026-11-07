// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the ban on `draft_root_key` in `clippy.toml` (card
//! PS-959, SL-PS959 review finding 2, guard G1).
//!
//! The function is crate-private, so the control example of the other bans
//! cannot name it: this module does, once, from a crate module that carries no
//! `expect`, the way a careless later caller would. `tests/key_protection_bans.rs`
//! runs clippy on the library's tests with the `lint-negative-controls` feature
//! and counts exactly one error, for this ban. The test only takes the function
//! as a value: it runs no key derivation.

#[test]
fn a_crate_module_that_names_the_draft_root_key_is_refused_by_clippy() {
    let _ = super::draft_root_key;
}
