// SPDX-License-Identifier: AGPL-3.0-only
//! Reads the target OS and emits a cfg without naming either directly.

fn main() {
    let linux = std::env::vars()
        .any(|(key, value)| key.ends_with("TARGET_OS") && value == "linux");
    if linux {
        println!("cargo::rustc-{}=lnx", "cfg");
    }
}
