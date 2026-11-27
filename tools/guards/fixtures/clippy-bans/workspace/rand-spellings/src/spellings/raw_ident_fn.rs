// SPDX-License-Identifier: AGPL-3.0-only
//! A raw identifier is the identifier: `rand09::r#random()` (E1).

pub fn f() {
    let _: u8 = rand09::r#random();
}
