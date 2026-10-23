// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the two `from_seed` entries of `clippy.toml` (ADR 0012
//! section 2.8, decision D-SIG conditions 3 and 6; card PS-265):
//! `cargo clippy --test forbidden_ml_dsa_seed_calls --features lint-negative-controls`
//! must report exactly two `disallowed_methods` errors.
//!
//! A test target, not an example like the other controls: the randomness guard
//! of PS-236 refuses the name `from_seed` in every non-test file of
//! `pigeon-crypto` (example roots included) and accepts no allow comment
//! there, while condition 6 requires a control that calls it. Without the
//! feature the whole file is compiled out (an empty test crate, no tests); with
//! it, it only has to type-check for clippy. Never run.
#![cfg(feature = "lint-negative-controls")]
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

use ml_dsa::{B32, ExpandedSigningKey, MlDsa65, SigningKey};

#[test]
fn calls_both_seed_constructors() {
    let seed = B32::default();
    let _ = SigningKey::<MlDsa65>::from_seed(&seed);
    let _ = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
}
