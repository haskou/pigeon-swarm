// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail probes of the seal of the factor port (ADR 0008 section 2.3 rule 5
//! (a)): no product crate can plant its own store, and a recorded attempt has
//! no struct literal, no `Clone`, and no mint at
//! all in a product build.
//!
//! Which `.stderr` applies follows the feature set of this build, because the
//! blanket impl of the test opening changes the compiler's message: a run of this
//! crate alone has `test-support` off (a product build), and a workspace run unifies
//! it on through the dev-dependencies of other crates. Both refuse.
//!
//! Three cases name `PreparedLocator::new`, which is compiled only on a target
//! whose T1 adapter prepares names (Linux; `keystore/attempt.rs` holds the `cfg`,
//! and an adapter that widens it there widens it here). The compiler's message
//! follows that too (a private function there, no function elsewhere), so those
//! cases have one copy per kind of target, under `t1_adapter/` and
//! `no_t1_adapter/`. Both refuse.

#[test]
fn a_product_crate_cannot_plant_a_factor_source() {
    let cases = trybuild::TestCases::new();
    let features = if cfg!(feature = "test-support") {
        "with_test_support"
    } else {
        "product"
    };
    cases.compile_fail(format!("tests/ui/{features}/*.rs"));
    cases.compile_fail("tests/ui/both/*.rs");
    if cfg!(target_os = "linux") {
        cases.compile_fail(format!("tests/ui/t1_adapter/{features}/*.rs"));
        // A private function is refused in the same words whatever the features.
        cases.compile_fail("tests/ui/t1_adapter/both/*.rs");
    } else {
        cases.compile_fail(format!("tests/ui/no_t1_adapter/{features}/*.rs"));
    }
}
