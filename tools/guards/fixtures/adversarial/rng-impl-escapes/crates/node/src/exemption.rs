// SPDX-License-Identifier: AGPL-3.0-only
//! Only the exact `#[cfg(test)]` exempts. Reported lines are listed in
//! `tests/adversarial.rs`.

#[cfg(all(test, unix))]
impl rand_core::RngCore for AllTest {}

#[cfg(any(test, feature = "test-support"))]
impl rand_core::RngCore for AnyTest {}

#[cfg(not(test))]
impl rand_core::RngCore for NotTest {}

#[cfg_attr(test, derive(Debug))]
impl rand_core::RngCore for AttrTest {}

#[test]
fn a_test_function_outside_a_test_module() {
    struct InTestFn;
    impl rand_core::RngCore for InTestFn {}
}

hide!(#![cfg(test)]);
impl rand_core::RngCore for AfterHiddenAttribute {}

#[cfg(test)]
mod exempt {
    impl rand_core::RngCore for InTestModule {}
    use rand_core::RngCore as Renamed;
}

#[cfg(test)]
impl rand_core::CryptoRng for ExemptItem {}

#[cfg(test)]
unsafe impl rand_core::TryRng for ExemptUnsafe {}

impl rand_core::SeedableRng for AfterExemptItems {}
