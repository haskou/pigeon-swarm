// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail probes of the seal of the factor port (ADR 0008 section 2.3 rule 5
//! (a)): no product crate can plant its own store, and a recorded attempt has
//! no struct literal, no `Clone`, and no mint at
//! all in a product build. The `both` cases also hold the locked secret buffer
//! (ADR 0001 section 2.7.1 rule 11 test (d)): no `Clone`, `Debug`, `Display`,
//! `Deref` or `AsRef`.
//!
//! Which `.stderr` applies follows the feature set of this build, because the
//! blanket impl of the test opening changes the compiler's message: a run of this
//! crate alone has `test-support` off (a product build), and a workspace run unifies
//! it on through the dev-dependencies of other crates. Both refuse.
//!
//! The cases of `ui/node_key_files` hold the type-level rules of the data
//! directory lock (ADR 0031 section 5.3): a node key file is created, replaced
//! or read only through the held lock, and no lock, target or instance name is
//! cloned, defaulted, built by hand or turned back into a path. `pass` holds the
//! permitted shapes.

#[test]
fn a_product_crate_cannot_plant_a_factor_source() {
    let cases = trybuild::TestCases::new();
    if cfg!(feature = "test-support") {
        cases.compile_fail("tests/ui/with_test_support/*.rs");
    } else {
        cases.compile_fail("tests/ui/product/*.rs");
    }
    cases.compile_fail("tests/ui/both/*.rs");
    if cfg!(target_os = "linux") {
        cases.pass("tests/ui/node_key_files/pass/*.rs");
        cases.compile_fail("tests/ui/node_key_files/fail/*.rs");
    }
}
