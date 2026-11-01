// SPDX-License-Identifier: AGPL-3.0-only
//! The string channel, reduced to what a review found in libp2p-swarm-derive: the macro takes a
//! string of its input, parses it into tokens (`syn::parse_str` there, `TokenStream::from_str`
//! here) and prints the tokens into a type position.

use proc_macro::TokenStream;
use std::str::FromStr;

/// `wire_type!(Name = "tokens")` becomes `pub type Name = tokens;`.
///
/// # Panics
///
/// Panics (a compile error at the call site) when the input is not `Name = "tokens"`.
#[proc_macro]
pub fn wire_type(input: TokenStream) -> TokenStream {
    let text = input.to_string();
    let (name, quoted) = text.split_once('=').expect("the input is `Name = \"tokens\"`");
    let tokens = quoted.trim().trim_matches('"');
    TokenStream::from_str(&format!("pub type {} = {tokens};", name.trim()))
        .expect("the string holds a type")
}
