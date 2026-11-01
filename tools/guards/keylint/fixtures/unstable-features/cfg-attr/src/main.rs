// SPDX-License-Identifier: AGPL-3.0-only
#![feature(rustc_private)]
#![cfg_attr(all(), feature(macro_attr))]
macro_rules! split { attr() (#[allow($h:ident :: $l:ident)] $($i:tt)*) => { #[cfg(not($h))] fn w() -> u8 { 1 } #[cfg($h)] fn w() -> u8 { 2 } }; }
#[split] #[allow(clippy::x)] fn p() {}
fn main() { println!("{}", w()); }
