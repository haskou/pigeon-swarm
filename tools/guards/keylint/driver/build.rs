// SPDX-License-Identifier: AGPL-3.0-only
//! Links the driver against the compiler libraries of the toolchain that builds it: the driver is a
//! program that loads `librustc_driver` at run time, and cargo starts it as a rustc wrapper without
//! the library path a `cargo run` would set. The run-path of the sysroot is written into the binary.

use std::env;
use std::process::Command;

fn main() {
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let output = Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .unwrap_or_else(|error| panic!("cannot run {rustc} --print sysroot: {error}"));
    assert!(output.status.success(), "{rustc} --print sysroot failed");
    let sysroot = String::from_utf8(output.stdout).expect("the sysroot path is UTF-8");
    let sysroot = sysroot.trim();
    println!("cargo:rustc-link-arg=-Wl,-rpath,{sysroot}/lib");
    println!("cargo:rustc-env=KEYLINT_SYSROOT={sysroot}");
    println!(
        "cargo:rustc-env=KEYLINT_BUILT_WITH={}",
        rustc_commit(&rustc)
    );
    println!("cargo:rerun-if-changed=build.rs");
}

/// The commit hash the building `rustc` reports in `rustc -vV`: the driver is only valid for that compiler.
fn rustc_commit(rustc: &str) -> String {
    let output = Command::new(rustc)
        .arg("-vV")
        .output()
        .unwrap_or_else(|error| panic!("cannot run {rustc} -vV: {error}"));
    let text = String::from_utf8(output.stdout).expect("rustc -vV is UTF-8");
    text.lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
        .expect("rustc -vV prints a commit-hash line")
        .to_owned()
}
