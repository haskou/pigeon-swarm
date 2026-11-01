// SPDX-License-Identifier: AGPL-3.0-only
//! Macros of another workspace member: their expansion is a macro expansion for the user.

// A crate with no row: the bare group name silences the guarded lints (SL-PS833 F1).
#![allow(renamed_and_removed_lints, style)] //~ SUPPRESSION R4

/// Wraps an item in an `expect` of the banned-call lint: an attribute built by a macro.
#[macro_export]
macro_rules! quiet {
    ($item:item) => {
        #[expect(clippy::disallowed_methods, reason = "built by a macro of another crate")]
        $item
    };
}

/// Wraps an item in an `allow`.
#[macro_export]
macro_rules! allow_methods {
    ($item:item) => {
        #[allow(clippy::disallowed_methods)]
        $item
    };
}
