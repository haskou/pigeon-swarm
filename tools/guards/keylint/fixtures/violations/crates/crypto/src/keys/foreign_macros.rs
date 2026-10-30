// SPDX-License-Identifier: AGPL-3.0-only
//! Macros of the same crate written outside `src/keys` (criterion 16, SL-PS796-r5): the adapter may use
//! only the macros of `std`, `core`, `alloc` and the reviewed registry crates, whatever scope the macro
//! reaches the adapter through.

pub fn sibling_export() -> u8 {
    crate::sibling_exported!() //~ KEY
}

pub fn nested_macro_use() -> u8 {
    nested_use_macro!() //~ KEY
}

/// A crate macro written outside `src/keys` inside the arguments of a std macro: the std macro is
/// trusted, the expansion it holds is judged by its own origin.
pub fn inside_std_arguments() -> Vec<u8> {
    std::vec![crate::sibling_exported!()] //~ KEY
}
