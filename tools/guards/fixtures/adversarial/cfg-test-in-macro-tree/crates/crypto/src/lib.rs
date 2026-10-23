// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture (PS-236), a `#![cfg(test)]` inside a macro token tree.

hide!(#![cfg(test)]);
hide![#![cfg(test)]];
macro_rules! m ( () => ( #![cfg(test)] ) );

pub mod sub;

pub fn real() -> u64 {
    rand09::random()
}

#[cfg(test)]
mod leading;
