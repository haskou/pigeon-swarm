// SPDX-License-Identifier: AGPL-3.0-only
#![feature(macro_derive)]
macro_rules! Split { derive() (#[allow($h:ident :: $l:ident)] struct $n:ident;) => { #[cfg(not($h))] fn w() -> u8 { 1 } #[cfg($h)] fn w() -> u8 { 2 } }; }
#[derive(Split)] #[allow(clippy::x)] struct S;
fn main() { let _ = S; println!("{}", w()); }
