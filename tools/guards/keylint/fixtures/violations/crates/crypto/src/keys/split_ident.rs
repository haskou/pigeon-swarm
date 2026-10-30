// SPDX-License-Identifier: AGPL-3.0-only
//! A `cfg` identifier split from its group in a matcher and joined again by the body (SL-PS796-r5 N1r).
//! Neither the body nor the call shows a `cfg` followed by a predicate that is not the real one: the
//! reading of tokens cannot close this class, the ban on defining macros in the adapter does. Each marked
//! line is reported once: the definition and the call.

macro_rules! shape_a { //~ KEY
    ($name:tt $group:tt, $predicate:tt) => {
        #[cfg_attr(all(), $name $predicate)]
        pub fn split_in_the_matcher() {}
    };
}
shape_a!(cfg (test), (not(debug_assertions))); //~ KEY

macro_rules! shape_b { //~ KEY
    ($pound:tt, $name:tt $group:tt, $predicate:tt) => {
        $pound [$name $predicate]
        pub fn split_with_the_pound() {}
    };
}
shape_b!(#, cfg (test), (not(debug_assertions))); //~ KEY
