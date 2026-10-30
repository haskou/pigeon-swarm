// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter crate of the violations fixture. A line that carries the marker comment of the fixtures is reported by the lint.
#![allow(dead_code, unused, clippy::disallowed_types, warnings)] // allow does not hide a driver error

#![feature(macro_attr, macro_derive, decl_macro)]

mod cases;
#[macro_use]
mod macro_scopes;
mod keys;

pub(crate) use cases::macros::reexported as climbed;

pub use keys::leak_public;

#[cfg(test)]
mod outside_tests {
    #[test]
    fn a_unit_test_outside_the_adapter_leaks() {
        let _ = crate::keys::leak_public(); //~ KEY
    }
}
