// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: forms of suppression outside the `kdf` module.

// Violation: plain allow.
#[allow(clippy::disallowed_types)]
pub struct Plain;

// Violation: expect suppresses as an allow does.
#[expect(clippy::disallowed_methods)]
pub fn expected() {}

// Violation: warn turns a `-D` into a warning.
#[warn(clippy::disallowed_types, reason = "lenient")]
pub fn warned() {}

// Violation: spaces around the path separator.
#[allow(clippy :: disallowed_types)]
pub fn spaced() {}

// Violation: among other lints.
#[allow(unused, clippy::disallowed_methods, clippy::pedantic)]
pub fn listed() {}

// Violation: a group, two attributes.
#[allow(clippy::style)]
#[allow(warnings)]
pub fn groups() {}

// Violation: inside a macro body.
macro_rules! lenient {
    () => {
        #[allow(clippy::disallowed_types)]
        struct Generated;
    };
}

// Violation: the bare group names; rustc reads an unknown bare name `X` as `clippy::X`.
#[allow(renamed_and_removed_lints, style)]
pub fn bare_style() {}

#[allow(all)]
pub fn bare_all() {}

#[expect(style, reason = "bare group")]
pub fn bare_expect() {}
