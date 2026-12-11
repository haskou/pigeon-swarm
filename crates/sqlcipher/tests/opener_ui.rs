// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail tests of the `SQLCipher` backend crate (spec section 3.15.7;
//! ADR 0028 section 2.1): a connection exists only as the backend that
//! `SqlCipherBackend::connect` returns, built on the one file opener or the one
//! in-memory opener, both of which set the attached-database limit to 0 before
//! any SQL text. No caller builds a backend by hand, from a raw driver
//! connection or by default; no caller borrows the raw connection, runs SQL
//! text on it or passes open flags; the crate re-exports no driver item and
//! its error converts from no driver error; a stored row is never printed or
//! copied.
//!
//! `tests/opener_ui/fail/*.rs` each try one forbidden shape and must **not
//! compile**; the `.stderr` beside each file pins why, so a file that stops
//! compiling for another reason (a typo, a missing import) is caught.
//! `pass/*.rs` is the control: the permitted surface compiles.
//!
//! To regenerate the `.stderr` files after a toolchain bump:
//! `./dev env TRYBUILD=overwrite cargo nextest run -p pigeon-sqlcipher --test opener_ui`
//! and review the diff: every file must still complain about the shape its
//! name says.

#[test]
fn the_backend_is_reached_only_through_its_openers() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/opener_ui/pass/*.rs");
    cases.compile_fail("tests/opener_ui/fail/*.rs");
}
