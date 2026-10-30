// SPDX-License-Identifier: AGPL-3.0-only
//! A path crate that a manifest renames to `proptest`: its macro is not the registry's.

/// Looks like proptest's `prop_assert!`.
#[macro_export]
macro_rules! prop_assert {
    ($condition:expr) => {
        assert!($condition)
    };
}
