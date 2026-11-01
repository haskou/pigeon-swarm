// SPDX-License-Identifier: AGPL-3.0-only
//! Suppressions on containers.

#[expect( //~ SUPPRESSION R3
    clippy::disallowed_methods,
    reason = "module-level expect"
)]
pub mod inner {
    /// A function.
    pub fn f() -> u32 {
        1
    }
}

/// A function with an inner attribute.
pub fn with_inner() -> u32 {
    #![expect( //~ SUPPRESSION R4
        clippy::disallowed_methods,
        reason = "inner expect"
    )]
    2
}
