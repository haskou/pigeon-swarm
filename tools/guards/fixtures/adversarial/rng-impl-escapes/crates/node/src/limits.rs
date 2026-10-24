// SPDX-License-Identifier: AGPL-3.0-only
//! Known limits, pinned as passes: an `impl` that a macro or derive written
//! elsewhere produces is not in this file's tokens. Closing these needs
//! macro expansion (follow-up fixture card).

other_crate::make_generators!(Wrapper);
crate::macros::implement!(RngCore, Wrapper);

#[derive(DeriveGenerator)]
struct Derived;
