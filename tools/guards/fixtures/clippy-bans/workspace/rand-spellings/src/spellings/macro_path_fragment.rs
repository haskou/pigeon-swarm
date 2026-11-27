// SPDX-License-Identifier: AGPL-3.0-only
//! A local `macro_rules!` that receives the path as a `$path` fragment (E10).

macro_rules! call {
    ($function:path) => {
        $function()
    };
}

pub fn f() {
    let _: u8 = call!(rand10::random);
}
