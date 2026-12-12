// SPDX-License-Identifier: AGPL-3.0-only
//! A doctest of this crate compiles against the crate's own dependencies, and
//! none of them is a libsignal package (only `pigeon-keys` depends on one, ADR
//! 0004 section 3), so a doctest that names a libsignal item does not compile
//! (E0433). The crate has no doctest of its own, so this test plants one: it
//! runs `cargo test --doc` with `RUSTDOC` set to a wrapper that hands rustdoc a
//! planted crate root in place of `src/lib.rs` and every other argument cargo
//! gives it, the `--extern` flags of the dependencies included. The green twin
//! is the same doctest naming a type of a dependency the crate has.
//!
//! Under cargo-mutants (`INSIDE_MUTANTS` set) both tests return at once: they
//! judge the dependency set of the doctest, which no mutant of the library
//! changes, so they kill no mutant and would only add two nested cargo runs
//! to each one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;

/// Replaces the crate root argument of rustdoc by the planted root and runs
/// the real rustdoc with every argument in its place.
const WRAPPER: &str = "#!/bin/sh\nset -eu\nfor argument do\n  shift\n  case $argument in\n    \
                       */src/lib.rs) set -- \"$@\" \"$PLANTED_DOCTEST_ROOT\" ;;\n    \
                       *) set -- \"$@\" \"$argument\" ;;\n  esac\ndone\nexec rustdoc \"$@\"\n";

fn inside_mutants() -> bool {
    std::env::var_os("INSIDE_MUTANTS").is_some()
}

/// The outcome of `cargo test --doc` with the doctest `body` as the only one.
fn doctest(name: &str, body: &str) -> (bool, String) {
    let folder =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("doctest-boundary-{name}"));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).expect("create the folder");
    let wrapper = folder.join("rustdoc");
    fs::write(&wrapper, WRAPPER).expect("write the wrapper");
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).expect("make it runnable");
    let root = folder.join("lib.rs");
    fs::write(&root, format!("//! ```\n//! {body}\n//! ```\n")).expect("write the planted root");
    let output = Command::new(env!("CARGO"))
        .args([
            "test",
            "--doc",
            "--locked",
            "--offline",
            "-p",
            "pigeon-crypto",
        ])
        .arg("--manifest-path")
        .arg(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .env("RUSTDOC", &wrapper)
        .env("PLANTED_DOCTEST_ROOT", &root)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo test can be started");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

#[test]
fn a_doctest_naming_a_libsignal_item_does_not_compile() {
    if inside_mutants() {
        return;
    }
    let (passed, output) = doctest(
        "libsignal",
        "let _ = libsignal_protocol::PublicKey::deserialize(&[5; 33]);",
    );
    assert!(!passed, "the planted doctest compiled:\n{output}");
    assert!(
        output.contains("error[E0433]") && output.contains("`libsignal_protocol`"),
        "the planted doctest failed for another reason:\n{output}"
    );
}

#[test]
fn a_doctest_naming_a_dependency_of_the_crate_compiles() {
    if inside_mutants() {
        return;
    }
    let (passed, output) = doctest(
        "twin",
        "let _: Option<pigeon_keys::curve::CurvePublicKey> = None;",
    );
    assert!(passed, "the green twin failed:\n{output}");
    assert!(
        output.contains("1 passed"),
        "the planted doctest did not run:\n{output}"
    );
}
