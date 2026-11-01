// SPDX-License-Identifier: AGPL-3.0-only
//! The sdk of the suppression fixture: a banned call behind one reviewed `expect` per row file.

#![expect( //~ SUPPRESSION R3
    clippy::disallowed_methods,
    reason = "crate-root expect"
)]

pub mod other;
pub mod profile;
pub mod signer;
mod pigeon_macros;
#[cfg(test)]
mod test_signing;
