// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the root key handle, seen from a dependent. Each file of
//! `tests/ui/fail/*.rs` tries one forbidden shape and must **not compile**; the
//! expected compiler output sits in the `.stderr` next to it, so a file that fails
//! for another reason is also caught. `tests/ui/pass/*.rs` are the controls: the
//! permitted shapes compile, so no failure is the harness.
//!
//! The handle has no `Clone`, `Debug`, `Display` or `Serialize`, its field is
//! private, nothing outside the crate makes one, and the crate does not export
//! the key type (ADR 0028 section 2.5.5).
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo test -p pigeon-key-protection --test handle_ui`
//! and review the diff: every file must still complain about the shape named by its
//! file name.

#[test]
fn the_handle_of_the_root_key_lends_nothing_and_is_made_only_by_the_crate() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/ui/pass/*.rs");
    ui.compile_fail("tests/ui/fail/*.rs");
}
