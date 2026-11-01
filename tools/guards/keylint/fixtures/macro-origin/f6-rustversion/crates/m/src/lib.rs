// SPDX-License-Identifier: AGPL-3.0-only
//! F6: code that only the stable compiler expands.
#[rustversion::stable]
pub fn hidden() -> &'static str {
    paste::paste! {
        macro_rules! gate {
            ($p:meta, $b:block) => {
                #[$p]
                fn inner() -> &'static str $b
            };
        }
        gate!(cfg(not([<cli ppy>])), { std::process::abort() });
        gate!(cfg([<cli ppy>]), { "clippy" });
    }
    inner()
}
