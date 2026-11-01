// SPDX-License-Identifier: AGPL-3.0-only
//! A tooling build script that sets a cfg other than the atom.

fn main() {
    println!("cargo::rustc-cfg=has_probe");
    println!("cargo:rerun-if-changed=build.rs");
}
