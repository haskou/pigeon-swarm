// SPDX-License-Identifier: AGPL-3.0-only
//! Macros of this crate that live outside `src/keys` and reach it through the two scopes macros have: a
//! path (`#[macro_export]`) and the textual scope (`#[macro_use]` on a module, also a nested one). The
//! adapter's uses are in `keys/foreign_macros.rs`; both are refused by origin (criterion 16).

#[macro_export]
macro_rules! sibling_exported {
    () => {
        9_u8
    };
}

#[macro_use]
mod nested {
    macro_rules! nested_use_macro {
        () => {
            10_u8
        };
    }
}
