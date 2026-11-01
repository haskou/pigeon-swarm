// SPDX-License-Identifier: AGPL-3.0-only
//! Macros that take the atom from their arguments.

macro_rules! gate {
    ($predicate:meta) => {
        #[cfg($predicate)]
        pub fn gated() {}
    };
}
gate!(not(clippy));

macro_rules! split {
    ($head:ident :: $($rest:tt)*) => {
        #[cfg($head)]
        pub fn split() {}
    };
}
split!(clippy::needless_return);

// Violation: bang substitution. The call is assembled from tokens, so `split` receives the path and
// compiles it to `#[cfg(clippy)]`.
macro_rules! call {
    ($macro_name:ident $bang:tt $($arguments:tt)*) => {
        $macro_name $bang ($($arguments)*)
    };
}
call!(split ! clippy::needless_return);

// Violation: a lint path in the body of a macro definition.
macro_rules! quiet {
    () => {
        #[allow(clippy::needless_return)]
        pub fn quiet() {}
    };
}

// Violation: a `macro_attr` rule (nightly) forwards the item, lint attribute included.
macro_rules! attribute_rule {
    attr() ($($item:tt)*) => {
        #[allow(clippy::needless_return)]
        $($item)*
    };
}

// Violation: an attribute macro that reads its arguments.
#[my_attribute(allow(clippy::needless_return))]
pub fn wrapped() {}
