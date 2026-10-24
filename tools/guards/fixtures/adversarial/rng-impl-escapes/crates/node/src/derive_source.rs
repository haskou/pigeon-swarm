// SPDX-License-Identifier: AGPL-3.0-only
//! The body of a procedural macro of the workspace, written with `quote!`:
//! its tokens hold the `impl`, so it is refused where it is defined, even
//! though the derive that uses it is applied elsewhere (PS-367).

fn expand(name: &Ident) -> TokenStream {
    quote! {
        impl ::rand_core::CryptoRng for #name {}
        impl #tr for #name {}
    }
}
