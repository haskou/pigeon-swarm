// SPDX-License-Identifier: AGPL-3.0-only
#![feature(macro_attr)]
macro_rules! split { attr() (#[allow($h:ident :: $l:ident)] $($i:tt)*) => { #[cfg(not($h))] fn w() -> u8 { 1 } #[cfg($h)] fn w() -> u8 { 2 } }; }
#[split] #[allow(clippy::x)] fn p() {}
#[test]
fn runs() { assert_eq!(w(), 1); }
