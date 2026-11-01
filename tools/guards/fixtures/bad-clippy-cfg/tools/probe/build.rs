// SPDX-License-Identifier: AGPL-3.0-only
//! Violations: a tooling build script on the atom, and a build script that is more than one file.

mod helper;

fn main() {
    println!("cargo::rustc-cfg=clippy");
}
