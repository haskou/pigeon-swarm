// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the purpose types of the file and clock calls (spec
//! section 3.15.7; ADR 0008 section 2.10): a commit takes the synced temporary
//! that one exclusive create made, and spends it; a new file removes only
//! itself, once; one opened lock sidecar makes at most one held lock; the mode
//! of a data directory is set only through the token of its create; no token
//! is cloned, defaulted or built by hand, and no single barrier step is public.
//!
//! `tests/purpose_types_ui/fail*/*.rs` each try one forbidden shape and must
//! **not compile**; the `.stderr` beside each file pins why, so a file that
//! stops compiling for another reason (a typo, a missing import) is caught.
//! `pass*/*.rs` are the controls. The `_linux` folders hold the data
//! directory, which exists on Linux only.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-fsio --test purpose_types_ui`
//! and review the diff: every file must still complain about the shape its
//! name says.

#[test]
fn a_once_rule_of_the_file_calls_is_a_token_argument() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/purpose_types_ui/pass/*.rs");
    cases.compile_fail("tests/purpose_types_ui/fail/*.rs");
    if cfg!(target_os = "linux") {
        cases.pass("tests/purpose_types_ui/pass_linux/*.rs");
        cases.compile_fail("tests/purpose_types_ui/fail_linux/*.rs");
    }
}
