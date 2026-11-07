// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-fail probes of the seal of the factor port (ADR 0008 section 2.3 rule 5
//! (a), holder cases P22 to P24): no product crate can plant its own store. Card
//! PS-966 adds the recorded attempt: no struct literal, no `Clone`, and no mint at
//! all in a product build.
//!
//! Which `.stderr` applies follows the feature set of this build, because the
//! blanket impl of the test opening changes the compiler's message: a run of this
//! crate alone has `test-support` off (a product build), and a workspace run unifies
//! it on through the dev-dependencies of other crates. Both refuse.

#[test]
fn a_product_crate_cannot_plant_a_factor_source() {
    let cases = trybuild::TestCases::new();
    if cfg!(feature = "test-support") {
        cases.compile_fail("tests/ui/with_test_support/*.rs");
    } else {
        cases.compile_fail("tests/ui/product/*.rs");
    }
    cases.compile_fail("tests/ui/both/*.rs");
}
