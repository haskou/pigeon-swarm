// SPDX-License-Identifier: AGPL-3.0-only
//! F9: a derive that adds an associated function.
use proc_macro::TokenStream;

/// Writes `impl Name { pub const HELLO: u8 = 1; }`.
#[proc_macro_derive(Hello)]
pub fn hello(input: TokenStream) -> TokenStream {
    let text = input.to_string();
    let name = text
        .split_whitespace()
        .skip_while(|word| *word != "struct")
        .nth(1)
        .unwrap_or("Unknown")
        .trim_end_matches(';')
        .to_owned();
    format!("impl {name} {{ pub const HELLO: u8 = 1; }}")
        .parse()
        .unwrap_or_default()
}
