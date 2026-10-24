// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture build script.
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
}
