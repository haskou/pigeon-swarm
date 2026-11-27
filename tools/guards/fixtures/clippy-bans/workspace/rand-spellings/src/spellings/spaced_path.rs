// SPDX-License-Identifier: AGPL-3.0-only
//! Whitespace inside the path and the turbofish (E1).

pub fn f() {
    let _ = rand10 :: random :: < u32 > ();
}
