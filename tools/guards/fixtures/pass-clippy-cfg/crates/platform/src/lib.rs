// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: legitimate mentions of clippy.
#![allow(clippy::pedantic)]
#![cfg_attr(test, allow(clippy::unwrap_used, reason = "tests"))]
#![clippy::msrv = "1.99"]

#[allow(clippy::needless_return)]
#[expect(clippy::too_many_lines, reason = "fixture")]
#[deny(::clippy::style)]
#[deny(clippy :: needless_return)]
#[cfg_attr(test, cfg_attr(unix, forbid(clippy::unwrap_used)))]
#[clippy::cognitive_complexity = "30"]
pub fn lint_paths() {}

#[cfg(feature = "clippyish")]
pub fn a_feature_named_like_the_tool() {}

// The cargo feature predicate and an item named `feature` are not feature gates.
#[cfg(feature = "x")]
pub fn a_cargo_feature_predicate() {}
#[cfg_attr(feature = "x", derive(Debug))]
pub struct Attribute;
#[cfg(all(feature = "a", not(feature = "b")))]
pub fn a_nested_predicate() {}
pub fn feature(value: u8) -> u8 {
    value
}
pub fn calls_it() -> u8 {
    feature(1)
}

// A macro that does not name the atom, called without it.
macro_rules! quiet {
    () => {
        pub fn quiet() {}
    };
}
quiet!();

// #[cfg(clippy)] in a comment
// A string is never excused by being quoted: a string that holds the word is a finding, so the
// look-alikes below stand for the text the old fixture quoted.
pub const TEXT: &str = "#[cfg(clippy_x)]";
pub const COMMAND: [&str; 2] = ["cargo", "clippy_driver"];
