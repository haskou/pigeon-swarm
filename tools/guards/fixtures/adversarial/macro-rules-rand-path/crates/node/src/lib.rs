// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture crate: the function after `rand::` comes from a
//! macro fragment.

/// The function name is a fragment, so the call is invisible in the body.
macro_rules! draw {
    ($function:ident) => {
        rand::$function()
    };
}

/// Draws from `ThreadRng` once the macro is expanded.
pub fn drawn() -> u64 {
    draw!(random)
}

/// The crate path is the fragment (KNOWN LIMITATION: not reported).
macro_rules! draw_from {
    ($krate:path) => {
        $krate::random()
    };
}

/// Draws from `ThreadRng` too; the guard sees no `rand` name here.
pub fn drawn_through_path() -> u64 {
    draw_from!(rand)
}

/// The plain spelling, so the pin proves the scan runs.
pub fn plain() -> u64 {
    rand::random()
}
