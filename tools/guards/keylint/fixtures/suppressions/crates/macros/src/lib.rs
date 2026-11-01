// SPDX-License-Identifier: AGPL-3.0-only
//! Macros of another workspace member: their expansion is a macro expansion for the user.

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

/// The extern twin of the local module `pigeon_macros` in the sdk fixture `test_signing.rs`: the same
/// path, another definition (SL-PS833 F2).
pub fn device_list<T>(_signer: &T) -> u32 {
    5
}
