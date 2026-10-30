// SPDX-License-Identifier: AGPL-3.0-only
//! A derive whose output names a key type: external proc-macro output, reported at the derive line.

use proc_macro::TokenStream;

/// Emits an inherent function that returns a libsignal public key.
#[proc_macro_derive(Leak)]
pub fn leak(input: TokenStream) -> TokenStream {
    let text = input.to_string();
    let name = text.split("struct ").nth(1).and_then(|rest| rest.split(|c: char| !c.is_alphanumeric() && c != '_').next()).unwrap_or("Leaked");
    format!("impl {name} {{ pub fn leaked() -> ::libsignal_core::curve::PublicKey {{ ::libsignal_core::curve::PublicKey([0; 33]) }} }}").parse().unwrap()
}
