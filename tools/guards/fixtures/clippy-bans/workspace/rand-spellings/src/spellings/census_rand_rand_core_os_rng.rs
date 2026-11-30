// SPDX-License-Identifier: AGPL-3.0-only
//! Generator census, `OsRng` through the `rand_core` re-export of `rand`: a type position names the type through the re-export path.

pub fn f() {
    let _: Option<rand09::rand_core::OsRng> = None;
}
