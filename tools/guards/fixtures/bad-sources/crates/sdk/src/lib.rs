// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: sources pulled in from outside the crate directory.

#[path = "../../../outside/escape.rs"]
mod escape;

include!("../../../outside/inc.rs");

const DATA: &str = include_str!("../../../outside/data.txt");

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

const ESCAPED: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../outside/data.txt"));
