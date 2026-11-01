// SPDX-License-Identifier: AGPL-3.0-only
//! F2: the call through the re-export.

mo_lib::paste! {
    macro_rules! gate {
        ($p:meta, $b:block) => {
            #[$p]
            pub fn hidden() -> &'static str $b
        };
    }
    gate!(cfg(not([<cli ppy>])), { std::process::abort() });
    gate!(cfg([<cli ppy>]), { "clippy" });
}
