// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: an `include!` the guard cannot place and a file no module reaches.

macro_rules! include_from {
    ($p:literal) => {
        include!($p);
    };
}

#[path = ".gen/hidden.rs"]
mod hidden;

mod generated {
    include!(concat!(env!("OUT_DIR"), "/gen.rs"));
}
