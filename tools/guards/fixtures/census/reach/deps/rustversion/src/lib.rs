// SPDX-License-Identifier: AGPL-3.0-only
use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn rustversion(_args: TokenStream, item: TokenStream) -> TokenStream {
    item
}
