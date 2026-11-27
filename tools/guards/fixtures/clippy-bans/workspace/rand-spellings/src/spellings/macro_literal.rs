// SPDX-License-Identifier: AGPL-3.0-only
//! A local `macro_rules!` with the path written in its body (E10).

macro_rules! draw {
    () => {
        rand09::rng()
    };
}

pub fn f() {
    let _ = draw!();
}
