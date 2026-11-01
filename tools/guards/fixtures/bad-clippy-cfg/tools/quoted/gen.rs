// SPDX-License-Identifier: AGPL-3.0-only
//! Violation: a build script that no name-based walk would take for one.

fn main() {
    println!("cargo::rustc-cfg=clippy");
}
