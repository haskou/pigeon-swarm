// SPDX-License-Identifier: AGPL-3.0-only
//! Violation: a tooling build script that is more than one file.

mod helper;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
