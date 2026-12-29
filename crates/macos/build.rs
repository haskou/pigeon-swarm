// SPDX-License-Identifier: AGPL-3.0-only
//! Builds the Swift part of the security chip (`swift/`) into a static library and links it.
//!
//! Only for `aarch64-apple-darwin` on a Mac; there a missing compiler or an error stops the build.
//! On every other host or target the script does nothing. It writes no Rust and sets no `cfg`
//! (ADR 0004 section 15).

use std::env;
use std::error::Error;
use std::path::PathBuf;
use std::process::Command;

/// The Swift files of the library. Each one is an object file of its own.
const SOURCES: [&str; 2] = ["swift/chip.swift", "swift/software_keys.swift"];

/// The library and the Swift module.
const LIBRARY: &str = "pigeon_chip";

/// The least macOS that Rust documents for this target, so both halves run on the same systems.
const SWIFT_TARGET: &str = "arm64-apple-macos11.0";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    for source in SOURCES {
        println!("cargo:rerun-if-changed={source}");
    }
    let for_apple_silicon = env::var("CARGO_CFG_TARGET_OS")? == "macos"
        && env::var("CARGO_CFG_TARGET_ARCH")? == "aarch64";
    if !(for_apple_silicon && env::var("HOST")?.ends_with("-apple-darwin")) {
        return Ok(());
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    output_of(
        xcrun()
            .args([
                "swiftc",
                "-emit-library",
                "-static",
                "-parse-as-library",
                "-O",
            ])
            .args(["-swift-version", "5", "-module-name", LIBRARY])
            .args(["-target", SWIFT_TARGET, "-module-cache-path"])
            .arg(out_dir.join("module-cache"))
            .arg("-o")
            .arg(out_dir.join(format!("lib{LIBRARY}.a")))
            .args(SOURCES),
    )?;
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static={LIBRARY}");
    // The libraries that the Swift object files name themselves: the runtime of the system, and
    // beside the compiler the static parts that an older system lacks.
    let sdk = output_of(xcrun().arg("--show-sdk-path"))?;
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    let compiler = PathBuf::from(output_of(xcrun().args(["--find", "swiftc"]))?);
    let toolchain = compiler
        .ancestors()
        .nth(2)
        .ok_or("swiftc is in no toolchain folder")?;
    println!(
        "cargo:rustc-link-search=native={}/lib/swift/macosx",
        toolchain.display()
    );
    Ok(())
}

/// The system's tool chooser for the macOS SDK, without the variables that would point it at
/// another toolchain.
fn xcrun() -> Command {
    let mut command = Command::new("/usr/bin/xcrun");
    command.args(["--sdk", "macosx"]);
    for variable in ["DEVELOPER_DIR", "SDKROOT", "TOOLCHAINS"] {
        command.env_remove(variable);
    }
    command
}

/// The trimmed output of `command`; its error output goes to the output of the build.
fn output_of(command: &mut Command) -> Result<String, Box<dyn Error>> {
    let output = command.stderr(std::process::Stdio::inherit()).output()?;
    if !output.status.success() {
        return Err(format!("{command:?} failed: {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
