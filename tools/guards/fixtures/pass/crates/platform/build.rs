// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: pigeon-platform's build script may probe the target.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo::rustc-cfg=linux_like");
    }
}
