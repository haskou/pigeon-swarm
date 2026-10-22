// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a build script that probes the target platform.

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "linux" {
        println!("cargo::rustc-cfg=linux_like");
    }
}
