// SPDX-License-Identifier: AGPL-3.0-only
//! Generator census, `SysRng` through the `getrandom` re-export below `hkdf`: a type position names the type through the re-export path.

pub fn f() {
    let _: Option<hkdf::hmac::digest::common::getrandom::SysRng> = None;
}
