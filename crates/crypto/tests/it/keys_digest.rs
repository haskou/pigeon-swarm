// SPDX-License-Identifier: AGPL-3.0-only
//! PS-785 (plan D8, escape E6): the key adapter `src/keys/` is the only code
//! that may suppress the `disallowed_types` / `disallowed_methods` lints and
//! name libsignal's key types, so an edit inside it is a reviewed change.
//!
//! The SHA-256 digest of every file below `src/keys/` (relative path, length
//! and bytes, in path order) is committed in `tests/fixtures/keys.digest`. Any
//! edit of the directory fails this test until a reviewer has read the change
//! and the digest is updated in the same card:
//!
//! ```text
//! KEYS_DIGEST_PRINT=1 ./dev cargo nextest run -p pigeon-crypto -E 'binary(it) & test(/^keys_digest::/)' --no-capture
//! ```
//!
//! What the bytes alone miss is held elsewhere (PS-796): a symbolic link below `src/keys/` or a path that
//! is not valid UTF-8 makes the digest fail here (`keys_inputs`); a macro definition anywhere in
//! the adapter, a macro expanded in it that is not from `std`, `core`, `alloc` or a reviewed registry
//! crate, `include!`, a `path` attribute and a `cfg` outside the closed set make the
//! key-type lint driver (`tools/guards/keylint`) fail in `just guards`; the rows of `clippy.toml` that are
//! not key bans are checked against the adapter by the audit clippy pass.
//!
//! Mutation control (producer-run): one byte changed in any file of
//! `src/keys/`, a file added to it, or the digest line removed from
//! `tests/fixtures/keys.digest`, each fails the first test.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach them: a failed setup is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../keys_inputs/mod.rs"]
mod keys_inputs;

use keys_inputs::{InputError, files_below};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The digest of the adapter directory: for each file in path order, its
/// relative path, its length as 8 big-endian bytes and its content, each path
/// followed by a zero byte so two layouts cannot give the same stream. A
/// symbolic link anywhere below `src/keys/` is an error, not a digest.
fn adapter_digest(root: &Path) -> Result<String, InputError> {
    let files = files_below(root, &root.join("src/keys"))?;
    let mut hasher = Sha256::new();
    for file in &files {
        let path = root.join(file);
        let bytes = fs::read(&path).map_err(|error| InputError::Io(path, error))?;
        hasher.update(file.as_bytes());
        hasher.update([0]);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    let mut hex = String::new();
    for byte in hasher.finalize() {
        write!(hex, "{byte:02x}").expect("writing to a string");
    }
    Ok(hex)
}

fn digest_of(root: &Path) -> String {
    adapter_digest(root).unwrap_or_else(|error| panic!("{error}"))
}

/// The committed digest: the one line of the file that is not a comment.
fn committed_digest(root: &Path) -> String {
    let text = fs::read_to_string(root.join("tests/fixtures/keys.digest"))
        .expect("tests/fixtures/keys.digest is readable");
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 1, "keys.digest holds exactly one digest line");
    lines[0].to_owned()
}

#[test]
fn the_key_adapter_matches_its_reviewed_digest() {
    let root = crate_root();
    let actual = digest_of(&root);
    if std::env::var_os("KEYS_DIGEST_PRINT").is_some() {
        println!("keys digest: {actual}");
    }
    assert_eq!(
        actual,
        committed_digest(&root),
        "src/keys/ changed: a reviewer must read the change, then \
         tests/fixtures/keys.digest is updated (see the module docs)"
    );
}

#[test]
fn the_digest_covers_every_adapter_file_and_the_layout() {
    let root = crate_root();
    let files = files_below(&root, &root.join("src/keys")).expect("no link in the adapter");
    for expected in [
        "src/keys/mod.rs",
        "src/keys/curve.rs",
        "src/keys/kem.rs",
        "src/keys/bundle.rs",
    ] {
        assert!(files.iter().any(|file| file == expected), "{expected}");
    }
    let digest = digest_of(&root);
    assert_eq!(digest.len(), 64, "a SHA-256 digest in hex");
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

/// A crate-like scratch root holding a copy of `src/keys/`, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ce-ps785-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let target = root.join("src/keys");
        fs::create_dir_all(&target).expect("create the scratch directory");
        for entry in fs::read_dir(crate_root().join("src/keys")).expect("read src/keys") {
            let entry = entry.expect("entry");
            fs::copy(entry.path(), target.join(entry.file_name())).expect("copy");
        }
        Self(root)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the parent");
        fs::write(path, text).expect("write");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn an_unchanged_copy_has_the_same_digest() {
    let copy = Scratch::new("same");
    assert_eq!(digest_of(&copy.0), digest_of(&crate_root()));
}

#[test]
fn one_changed_byte_in_one_file_changes_the_digest() {
    let copy = Scratch::new("byte");
    let file = copy.0.join("src/keys/curve.rs");
    let mut bytes = fs::read(&file).expect("read");
    bytes.push(b' ');
    fs::write(&file, bytes).expect("write");
    assert_ne!(digest_of(&copy.0), digest_of(&crate_root()));
}

#[test]
fn an_added_file_changes_the_digest() {
    let copy = Scratch::new("added");
    fs::write(copy.0.join("src/keys/extra.rs"), b"").expect("write");
    assert_ne!(digest_of(&copy.0), digest_of(&crate_root()));
}

#[test]
fn moving_bytes_between_two_files_changes_the_digest() {
    // The path and length framing keeps "a" + "bc" apart from "ab" + "c".
    let copy = Scratch::new("moved");
    let first = digest_of(&copy.0);
    let curve = copy.0.join("src/keys/curve.rs");
    let kem = copy.0.join("src/keys/kem.rs");
    let curve_bytes = fs::read(&curve).expect("read");
    let mut kem_bytes = fs::read(&kem).expect("read");
    let (kept, moved) = curve_bytes.split_at(curve_bytes.len() - 1);
    fs::write(&curve, kept).expect("write");
    kem_bytes.splice(0..0, moved.iter().copied());
    fs::write(&kem, kem_bytes).expect("write");
    assert_ne!(digest_of(&copy.0), first);
}

// Symbolic links are made with `std::os::unix`, as the other tests of the
// workspace that need a Unix file system do: the tests run in the Linux
// container (`./dev`), and a platform `cfg` belongs to `pigeon-platform` only
// (spec section 2.2, `tools/guards` rule `platform-cfg`).
use std::os::unix::fs::symlink;

fn assert_refused_as_a_link(root: &Path) {
    let outcome = adapter_digest(root);
    assert!(
        matches!(outcome, Err(InputError::Symlink(_))),
        "{outcome:?}"
    );
}

#[test]
fn a_symbolic_link_to_a_file_in_the_adapter_is_refused() {
    let copy = Scratch::new("file-link");
    copy.write("outside.rs", "pub fn hidden() {}\n");
    symlink(copy.0.join("outside.rs"), copy.0.join("src/keys/hidden.rs")).expect("create the link");
    assert_refused_as_a_link(&copy.0);
}

#[test]
fn a_symbolic_link_to_a_directory_in_the_adapter_is_refused() {
    let copy = Scratch::new("dir-link");
    copy.write("elsewhere/hidden.rs", "pub fn hidden() {}\n");
    symlink(copy.0.join("elsewhere"), copy.0.join("src/keys/nested")).expect("create the link");
    assert_refused_as_a_link(&copy.0);
}

#[test]
fn the_adapter_directory_itself_as_a_symbolic_link_is_refused() {
    let copy = Scratch::new("root-link");
    fs::rename(copy.0.join("src/keys"), copy.0.join("real-keys")).expect("move");
    symlink(copy.0.join("real-keys"), copy.0.join("src/keys")).expect("create the link");
    assert_refused_as_a_link(&copy.0);
}

#[test]
fn a_file_with_a_name_that_is_not_valid_utf_8_is_refused() {
    // Two different byte names would collapse into one lossy path string and so into one digest input.
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let copy = Scratch::new("non-utf8");
    let name = OsStr::from_bytes(b"bad\xff.rs");
    fs::write(copy.0.join("src/keys").join(name), b"").expect("write");
    let outcome = adapter_digest(&copy.0);
    assert!(
        matches!(outcome, Err(InputError::NonUtf8Path(_))),
        "{outcome:?}"
    );
}

#[test]
fn a_non_utf_8_name_in_a_nested_folder_is_refused_too() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let copy = Scratch::new("non-utf8-nested");
    let folder = copy.0.join("src/keys").join(OsStr::from_bytes(b"dir\xfe"));
    fs::create_dir_all(&folder).expect("create the folder");
    fs::write(folder.join("a.rs"), b"").expect("write");
    let outcome = adapter_digest(&copy.0);
    assert!(
        matches!(outcome, Err(InputError::NonUtf8Path(_))),
        "{outcome:?}"
    );
}
