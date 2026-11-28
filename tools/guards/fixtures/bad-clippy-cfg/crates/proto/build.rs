// SPDX-License-Identifier: AGPL-3.0-only
//! Violation: a build script that is more than one file.

mod generated;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
}
