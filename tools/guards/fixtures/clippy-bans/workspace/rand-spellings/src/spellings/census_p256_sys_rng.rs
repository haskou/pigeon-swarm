// SPDX-License-Identifier: AGPL-3.0-only
//! Generator census, `SysRng` through `p256::elliptic_curve`: a type position names the type through the re-export path.

pub fn f() {
    let _: Option<p256::elliptic_curve::common::getrandom::SysRng> = None;
}
