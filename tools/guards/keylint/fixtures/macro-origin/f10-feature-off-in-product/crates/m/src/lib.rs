// SPDX-License-Identifier: AGPL-3.0-only
//! F10: a branch that only a build without the feature compiles.

#[cfg(not(feature = "f"))]
paste::paste! {
    macro_rules! gate {
        ($p:meta, $b:block) => {
            #[$p]
            pub fn hidden() -> &'static str $b
        };
    }
    gate!(cfg(not([<cli ppy>])), { std::process::abort() });
    gate!(cfg([<cli ppy>]), { "clippy" });
}
