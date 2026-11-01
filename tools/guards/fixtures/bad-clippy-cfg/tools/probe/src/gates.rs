// SPDX-License-Identifier: AGPL-3.0-only
//! Violations: every way to enable an unstable feature gate. None of them is a reviewed row for this file.
#![feature(macro_attr)]
#![feature(macro_derive)]
#![cfg_attr(all(), feature(macro_attr))]
#![cfg_attr(test, cfg_attr(unix, feature(macro_attr)))]
#![r#feature(macro_attr)]
#![feature(rustc_private)]
#![feature(rustc_private, macro_attr)]

// The use of the gate: a `macro_rules!` attribute receives the item with its allowed lint attribute.
macro_rules! split {
    attr() (#[allow($head:ident :: $lint:ident)] $($item:tt)*) => {
        #[cfg(not($head))] fn gated() {}
        #[cfg($head)] fn gated() {}
    };
}
#[split]
#[allow(clippy::needless_return)]
fn wrapped() {}
