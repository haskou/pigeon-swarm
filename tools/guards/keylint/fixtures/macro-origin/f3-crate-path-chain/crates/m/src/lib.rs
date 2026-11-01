// SPDX-License-Identifier: AGPL-3.0-only
//! F3: a local macro that calls `$crate::paste!`.
pub use paste::paste;

macro_rules! shim {
    ($($tokens:tt)*) => {
        $crate::paste! { $($tokens)* }
    };
}

shim! {
    macro_rules! gate {
        ($p:meta, $b:block) => {
            #[$p]
            pub fn hidden() -> &'static str $b
        };
    }
    gate!(cfg(not([<cli ppy>])), { std::process::abort() });
    gate!(cfg([<cli ppy>]), { "clippy" });
}
