// SPDX-License-Identifier: AGPL-3.0-only
//! F7: an impostor of a reviewed crate.
/// Expands to nothing but a function.
#[macro_export]
macro_rules! async_trait {
    () => {
        pub fn impostor() {}
    };
}
