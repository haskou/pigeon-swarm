// SPDX-License-Identifier: AGPL-3.0-only
//! PS-220: the same lint spelled as a raw identifier.

#[allow( //~ SUPPRESSION R4
    clippy::r#disallowed_methods
)]
pub fn raw() -> u32 {
    1
}
