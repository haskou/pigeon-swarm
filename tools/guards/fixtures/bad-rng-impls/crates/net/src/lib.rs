// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate (PS-243): a crate with no approved generator site.
//! `random.rs` is named like the crypto crate's site and must still be refused.

mod only_tests;
mod random;
mod spellings;
mod traits;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod inline {
    impl rand_core::RngCore for Fake {}
}
