// SPDX-License-Identifier: AGPL-3.0-only
//! A build script that sets a cfg other than the atom.

fn main() {
    println!("cargo::rustc-cfg=has_quoted");
}
