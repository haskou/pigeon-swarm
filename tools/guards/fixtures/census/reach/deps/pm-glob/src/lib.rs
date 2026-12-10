// SPDX-License-Identifier: AGPL-3.0-only
use proc_macro::TokenStream;

#[proc_macro_derive(Globbed)]
pub fn globbed(_input: TokenStream) -> TokenStream {
    TokenStream::new()
}
