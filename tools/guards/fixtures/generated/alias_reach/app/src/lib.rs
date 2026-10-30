// SPDX-License-Identifier: AGPL-3.0-only
//! Planted uses of the associated functions of the private types.

/// Through a public type alias.
pub fn through_an_alias() {
    let _ = dep::Alias::now();
}

/// Through an associated-type projection.
pub fn through_a_projection() {
    let _ = <<dep::Public as dep::Source>::Assoc>::now();
}

/// Through an alias of a type in a `pub(crate)` module.
pub fn through_an_alias_of_a_crate_module() {
    dep::HiddenAlias::open();
}
