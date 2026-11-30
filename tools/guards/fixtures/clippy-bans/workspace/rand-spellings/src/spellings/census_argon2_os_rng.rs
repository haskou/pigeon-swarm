// SPDX-License-Identifier: AGPL-3.0-only
//! Generator census, `OsRng` through the `rand_core` re-export of `argon2::password_hash`: a type position names the type through the re-export path.

pub fn f() {
    let _: Option<argon2::password_hash::rand_core::OsRng> = None;
}
