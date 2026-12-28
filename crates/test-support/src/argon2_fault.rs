// SPDX-License-Identifier: AGPL-3.0-only
//! A planted fault for the start-up self-test (ADR 0001 section 2.15): a shared
//! object that refuses the one allocation of its Argon2id check.
//!
//! A test compiles it with plain `rustc` and loads it into a child with
//! `LD_PRELOAD`, so the program under test is the product program with no seam
//! in it and the real check gives no answer. The tests of `pigeon-node` hold a
//! copy: that crate has no edge to this one.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// The source of the shared object.
const SOURCE: &str = r#"//! Refuses the one allocation of the Argon2id check of the start-up self-test:
//! 1 MiB aligned to 64 bytes. Every other request goes to `memalign`.
use std::ffi::{c_int, c_void};

const ENOMEM: c_int = 12;

unsafe extern "C" {
    fn memalign(alignment: usize, size: usize) -> *mut c_void;
}

/// Replaces `posix_memalign`, which the Rust allocator calls for an alignment
/// above 16 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_memalign(
    out: *mut *mut c_void,
    alignment: usize,
    size: usize,
) -> c_int {
    if (alignment, size) == (64, 1_048_576) {
        return ENOMEM;
    }
    let block = unsafe { memalign(alignment, size) };
    if block.is_null() {
        return ENOMEM;
    }
    unsafe { out.write(block) };
    0
}
"#;

/// Builds the fault into `directory` and returns the path for `LD_PRELOAD`.
/// `None` with a note outside Linux, where the fault cannot be planted.
///
/// # Panics
/// As [`compile_plant`].
#[must_use]
pub fn build(directory: &Path) -> Option<PathBuf> {
    if std::env::consts::OS != "linux" {
        eprintln!("note: the planted fault needs Linux; run this test through ./dev");
        return None;
    }
    Some(compile_plant("argon2_fault", SOURCE, directory))
}

/// Compiles `source` into the shared object `lib<name>.so` in `directory`,
/// through the standard input of `rustc`, and returns its path.
///
/// # Panics
/// When `rustc` is missing or refuses the source: never a skip.
#[must_use]
pub fn compile_plant(name: &str, source: &str, directory: &Path) -> PathBuf {
    let library = directory.join(format!("lib{name}.so"));
    let mut rustc = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "cdylib"])
        .args(["--crate-name", name, "-C", "panic=abort"])
        .arg("-o")
        .arg(&library)
        .arg("-")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("cannot start rustc: {error}"));
    if let Some(mut stdin) = rustc.stdin.take() {
        // A `rustc` that stopped reading reports its reason below.
        let _ = stdin.write_all(source.as_bytes());
    }
    let output = rustc
        .wait_with_output()
        .unwrap_or_else(|error| panic!("rustc did not end: {error}"));
    assert!(
        output.status.success(),
        "the plant {name} did not build: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    library
}

#[cfg(test)]
mod tests {
    use super::build;

    #[test]
    fn the_fault_is_a_file_in_the_given_folder_on_linux_and_nothing_elsewhere() {
        let directory =
            std::env::temp_dir().join(format!("pigeon-argon2-fault-{}", std::process::id()));
        std::fs::create_dir(&directory).expect("creates a folder");

        let library = build(&directory);
        let built = directory.join("libargon2_fault.so").is_file();
        std::fs::remove_dir_all(&directory).expect("removes the folder");

        let linux = std::env::consts::OS == "linux";
        assert_eq!(built, linux);
        assert_eq!(library, linux.then(|| directory.join("libargon2_fault.so")));
    }
}
