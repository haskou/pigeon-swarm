// SPDX-License-Identifier: AGPL-3.0-only
//! A path crate whose package is called `proptest`: the name alone does not make it the registry crate.

/// Looks like proptest's `prop_assert_eq!`.
#[macro_export]
macro_rules! prop_assert_eq {
    ($left:expr, $right:expr) => {
        assert_eq!($left, $right)
    };
}
