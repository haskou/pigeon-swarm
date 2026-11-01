// SPDX-License-Identifier: AGPL-3.0-only
//! F4: three more ways to name the same macro.
use paste::paste as glue;

glue! {
    macro_rules! gate_a {
        ($p:meta, $b:block) => {
            #[$p]
            pub fn hidden_a() -> &'static str $b
        };
    }
    gate_a!(cfg(not([<cli ppy>])), { std::process::abort() });
    gate_a!(cfg([<cli ppy>]), { "clippy" });
}

pub mod glob {
    use paste::*;

    paste! {
        macro_rules! gate_b {
            ($p:meta, $b:block) => {
                #[$p]
                pub fn hidden_b() -> &'static str $b
            };
        }
        gate_b!(cfg(not([<cli ppy>])), { std::process::abort() });
        gate_b!(cfg([<cli ppy>]), { "clippy" });
    }
}

::paste::paste! {
    macro_rules! gate_c {
        ($p:meta, $b:block) => {
            #[$p]
            pub fn hidden_c() -> &'static str $b
        };
    }
    gate_c!(cfg(not([<cli ppy>])), { std::process::abort() });
    gate_c!(cfg([<cli ppy>]), { "clippy" });
}
