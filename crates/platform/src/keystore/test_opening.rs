// SPDX-License-Identifier: AGPL-3.0-only
//! The test opening of the [`FactorSource`](super::FactorSource) seal (ADR 0008
//! section 2.3 rule 5 (a)): how the counting doubles of other crates' tests
//! implement the port.
//!
//! The module exists only under the `test-support` feature, which `[dev-dependencies]`
//! alone may enable (`tools/guards` rule `platform-test-support`,
//! `tools/dev/product-artifact-check.sh`, `tools/dev/product-member-check.sh`), so
//! no product build can name it.

/// Marks a test double of [`FactorSource`](super::FactorSource). A test crate
/// implements this and then the port itself. Never implemented by product code.
pub trait OpenedForTests {}

impl<T: OpenedForTests> super::seal::Sealed for T {}
