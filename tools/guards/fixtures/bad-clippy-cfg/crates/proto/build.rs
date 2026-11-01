// SPDX-License-Identifier: AGPL-3.0-only
//! Violations: directives on the atom and a second file.

mod generated;

fn main() {
    println!("cargo:rustc-cfg=clippy");
    println!("cargo::rustc-cfg=clippy");
    println!("cargo:rustc-check-cfg=cfg(clippy)");
    println!("cargo::rustc-check-cfg=cfg(clippy)");
    println!("cargo:rerun-if-changed=build.rs");
}
