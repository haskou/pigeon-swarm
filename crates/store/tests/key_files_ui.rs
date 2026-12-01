// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the key files (spec section 3.15.7; ADR 0008 section 2.10): every write or
//! removal of a key file takes the profile lock, a target is minted from the lock one at a time
//! and named by a `SiblingFile`, the kind change takes the token of its checked re-wrap, a
//! reported file is only shown, the staging promotion and the recorded attempt are held by one
//! borrow of the lock, the confirmation of a remove-anyway is made only where the user
//! confirmed and spent by one call, and the profile database is built over no backend from
//! outside the store (ADR 0028 section 2.1, the set of backends is closed).
//!
//! `tests/key_files_ui/fail/*.rs` each try one forbidden shape and must **not compile**; the
//! family is named by the file name (`key_files_*`, `key_file_target_*`, `profile_lock_*`,
//! `reported_key_file_*`, `staging_promotion_*`, `key_protection_*_while_an_attempt_lives`,
//! `remove_anyway_confirmation_*`, `database_with_backend_*`). The expected compiler output sits
//! in the `.stderr` next to each file, so a file that stops compiling for another reason (a typo,
//! a missing import) is also caught.
//! `tests/key_files_ui/pass/*.rs` is the negative control: the same imports and the permitted
//! call shapes compile, so the failures cannot be the harness.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-store --test key_files_ui` and review
//! the diff: every file must still complain about the shape named by its file name.

#[test]
fn a_key_file_is_changed_only_under_the_profile_lock() {
    let ui = trybuild::TestCases::new();
    ui.pass("tests/key_files_ui/pass/*.rs");
    ui.compile_fail("tests/key_files_ui/fail/*.rs");
}
