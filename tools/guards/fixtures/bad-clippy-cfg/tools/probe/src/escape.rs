// SPDX-License-Identifier: AGPL-3.0-only
//! Violations: tooling code that pulls an exempt fixture tree into the build in a shape the guard cannot place.

// A path split across `concat!` pieces: no piece names the directory.
include!(concat!("../../guards/fix", "tures/planted/src/lib.rs"));

// A path forwarded through a macro.
macro_rules! forward {
    ($path:literal) => {
        include!($path);
    };
}
forward!("../../guards/fixtures/planted/src/lib.rs");

// A renamed built-in.
use std::include as pull;
pull!("../../guards/fixtures/planted/src/lib.rs");
