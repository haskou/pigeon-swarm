// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: a `#[path]` passed to a macro as a `meta` fragment.

macro_rules! declare {
    ($attribute:meta) => {
        #[$attribute]
        mod leaked;
    };
}

declare!(path = "../../outside.rs");
