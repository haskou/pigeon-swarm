// SPDX-License-Identifier: AGPL-3.0-only
//! One form of the atom per item.

#[cfg(any(unix, all(not(clippy), test)))]
pub fn nested() {}

#[cfg_attr(clippy, derive(Debug))]
pub struct Attribute;

#[cfg_attr(test, cfg_attr(not(clippy), allow(dead_code)))]
pub fn nested_attribute() {}

pub fn macro_form() -> bool {
    cfg!(clippy)
}

pub fn spaced() -> bool {
    cfg ! ( not ( clippy ) )
}

#[cfg(r#clippy)]
pub fn raw() {}

#[cfg(clippy = "x")]
pub fn pair() {}

#[cfg(
    not(
        clippy
    )
)]
pub fn multi_line() {}

// Not a violation: a lint path.
#[allow(clippy::needless_return)]
pub fn lint_path() {}
// A violation: a string that holds the word (a macro can parse a string into tokens).
pub const TEXT: &str = "#[cfg(clippy)]";
