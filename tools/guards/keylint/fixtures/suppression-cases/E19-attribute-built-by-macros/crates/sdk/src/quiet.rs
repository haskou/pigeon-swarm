// SPDX-License-Identifier: AGPL-3.0-only
//! Attributes assembled by macros: a local macro that pastes an identifier into the lint path, and a
//! macro of another workspace crate.

macro_rules! by_ident {
    ($lint:ident) => {
        #[allow(clippy::$lint)]
        pub fn built_by_ident() -> u32 {
            1
        }
    };
}

by_ident!(disallowed_methods); //~ SUPPRESSION R5

pigeon_macros::allow_methods! { //~ SUPPRESSION R5
    pub fn built_by_a_dependency() -> u32 {
        2
    }
}
