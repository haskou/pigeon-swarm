// SPDX-License-Identifier: AGPL-3.0-only
//! A `cfg` predicate that reaches the compiler through a macro (SL-PS796-r4 N1). The shipped shape: a
//! release or other-platform branch calls a macro written outside `src/keys`, and the body or the call
//! shows no `cfg(...)` the closed set could judge. Every `cfg` or `cfg_attr` identifier in a token
//! stream must be followed by a readable group, and no attribute in a macro body may start with `$`.
//! Each marked line must be reported once.

macro_rules! cfg_then_a_metavariable { //~ KEY
    ($predicate:tt) => {
        #[cfg $predicate] //~ KEY
        pub fn gated_by_a_forwarded_predicate() {}
    };
}
cfg_then_a_metavariable!((not(debug_assertions))); //~ KEY

macro_rules! cfg_attr_then_a_metavariable { //~ KEY
    ($predicate:tt) => {
        #[cfg_attr $predicate] //~ KEY
        pub fn attributed_by_a_forwarded_predicate() {}
    };
}
cfg_attr_then_a_metavariable!((not(debug_assertions), inline)); //~ KEY

/// The attribute name arrives from the call: the body shows no `cfg` (first marker), and the call spells
/// `cfg` without a group after it (second marker). Since criterion 16 every definition and every use of a
/// macro of the adapter is an error too (the markers on the `macro_rules!` and call lines).
macro_rules! attribute_named_by_the_caller { //~ KEY
    ($name:ident, $($predicate:tt)*) => {
        #[$name($($predicate)*)] //~ KEY
        pub fn named_by_the_caller() {}
    };
}
attribute_named_by_the_caller!( //~ KEY
    cfg, not(debug_assertions) //~ KEY
);

macro_rules! cfg_macro_then_a_metavariable { //~ KEY
    ($predicate:tt) => {
        pub fn dynamic_by_a_forwarded_predicate() -> bool {
            cfg! $predicate //~ KEY
        }
    };
}
cfg_macro_then_a_metavariable!((debug_assertions)); //~ KEY

macro_rules! ignore_tokens { //~ KEY
    ($($tokens:tt)*) => {};
}
ignore_tokens!( //~ KEY
    cfg //~ KEY
);

// The readable forms stay silent: a closed-set predicate written in full, attributes whose path is not a
// metavariable, and `cfg!` with its group.
macro_rules! readable_forms { //~ KEY
    () => {
        #[cfg(test)]
        pub fn only_in_tests() {}

        #[cfg_attr(test, allow(dead_code))]
        #[inline]
        pub fn attributed() -> bool {
            cfg!(feature = "test-support")
        }
    };
}
readable_forms!(); //~ KEY
