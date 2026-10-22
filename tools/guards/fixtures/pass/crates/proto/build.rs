// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: a build script that does not look at the platform.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(has_generated)");
}
