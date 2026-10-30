// SPDX-License-Identifier: AGPL-3.0-only
//! Attribute and derive macros written with `macro_rules!` (nightly features of the fixture crate).

#[crate::cases::macros::outside_attr] //~ KEY
pub fn attributed() {}

#[derive(crate::cases::macros::OutsideDerive)] //~ KEY
pub struct Derived;
