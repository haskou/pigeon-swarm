// SPDX-License-Identifier: AGPL-3.0-only
//! Generator census, `ThreadRng` through `rand::prelude`: a type position names the type through the re-export path.

pub fn f() {
    let _: Option<rand09::prelude::ThreadRng> = None;
}
