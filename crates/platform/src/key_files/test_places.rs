// SPDX-License-Identifier: AGPL-3.0-only
//! Places and files for the tests of the node key files and the settings file:
//! a private temporary root with a data directory and a key directory, planted
//! files with a given mode, a pipe, and the encodings under which a planted key
//! must not appear.
#![cfg(unix)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use pigeon_test_support::files;

use crate::data_dir::{private_tempdir, set_permission_bits};

/// A 32-byte operator key that no error text may contain, raw, in hex or in
/// base64. Printable, so a raw copy would be seen in a message.
pub(super) const PLANTED_KEY: &[u8; 32] = b"PLANTED-KEY-0123456789-abcdefghi";

/// A private temporary root holding `data` (a data directory) and `keys` (the
/// directory of key files), both mode `0700`.
pub(super) struct Places {
    /// Removes the tree when dropped.
    _root: tempfile::TempDir,
    /// The resolved path of the root.
    pub(super) root: PathBuf,
    pub(super) data_dir: PathBuf,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "read by the node key tests, which run on Linux only"
        )
    )]
    pub(super) keys_dir: PathBuf,
}

pub(super) fn places() -> Places {
    let root = private_tempdir().unwrap();
    let resolved = fs::canonicalize(root.path()).unwrap();
    let data_dir = resolved.join("data");
    let keys_dir = resolved.join("keys");
    for directory in [&data_dir, &keys_dir] {
        files::create_dir(directory).unwrap();
        assert!(set_permission_bits(directory, 0o700).unwrap());
    }
    Places {
        _root: root,
        root: resolved,
        data_dir,
        keys_dir,
    }
}

/// A file of `bytes` with exactly `mode` at `path`.
pub(super) fn plant(path: &Path, bytes: &[u8], mode: u32) {
    files::write(path, bytes).unwrap();
    assert!(set_permission_bits(path, mode).unwrap());
}

/// A pipe at `path`.
pub(super) fn make_fifo(path: &Path) {
    let status = files::command("mkfifo").arg(path).status().unwrap();
    assert!(status.success());
}

/// The sorted names in `directory`.
pub(super) fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Runs `call` on another thread and fails when it does not return within ten
/// seconds: the proof that a call on a pipe does not block.
pub(super) fn returns_without_blocking<T: Send + 'static>(
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(call());
    });
    receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the call must return, never wait on a pipe")
}

/// `bytes` as lowercase hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// `bytes` as standard base64 with padding.
pub(super) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |group, (index, byte)| {
                group | (u32::from(*byte) << (16 - 8 * index))
            });
        for index in 0..4 {
            if index <= chunk.len() {
                let sextet = usize::try_from((group >> (18 - 6 * index)) & 0x3f).unwrap();
                text.push(char::from(ALPHABET[sextet]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// Whether `text` holds the planted key raw, in hex, in base64 or as the
/// `Debug` form of its bytes (`[80, 76, ...]`, what a derived `Debug` on a byte
/// field prints, for an array and for a slice, and its pretty form `{:#?}`, one
/// number per line and indented one level deeper for each struct around it).
/// The text and every form are compared with their whitespace removed, so the
/// indentation of a nested pretty print cannot hide the key.
pub(super) fn leaks_the_planted_key(text: &str) -> bool {
    let raw = String::from_utf8_lossy(PLANTED_KEY).into_owned();
    let array = format!("{PLANTED_KEY:?}");
    let slice = format!("{:?}", PLANTED_KEY.as_slice());
    let pretty = format!("{PLANTED_KEY:#?}");
    let text = without_whitespace(text);
    [
        raw,
        hex(PLANTED_KEY),
        base64(PLANTED_KEY),
        array,
        slice,
        pretty,
    ]
    .iter()
    .any(|form| text.contains(&without_whitespace(form)))
}

/// `text` without any whitespace character.
fn without_whitespace(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hex_and_base64_helpers_match_known_answers() {
        assert_eq!(hex(&[0x00, 0xff, 0x10]), "00ff10");
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn the_leak_check_sees_each_form_of_the_key_and_nothing_else() {
        assert!(leaks_the_planted_key(&hex(PLANTED_KEY)));
        assert!(leaks_the_planted_key(&base64(PLANTED_KEY)));
        assert!(leaks_the_planted_key(&String::from_utf8_lossy(PLANTED_KEY)));
        assert!(leaks_the_planted_key(&format!("{PLANTED_KEY:?}")));
        assert!(leaks_the_planted_key(&format!("{PLANTED_KEY:#?}")));
        assert!(leaks_the_planted_key(&format!("{:?}", &PLANTED_KEY[..])));
        assert!(leaks_the_planted_key(&format!(
            "Some({:?})",
            PLANTED_KEY.to_vec()
        )));
        assert!(!leaks_the_planted_key(
            "operator key file /x is 33 bytes long"
        ));
    }

    #[test]
    fn the_leak_check_sees_the_pretty_bytes_of_a_key_nested_in_wrappers() {
        let printed = format!("{:#?}", Some(Some(*PLANTED_KEY)));

        assert!(
            printed.contains("        80,"),
            "the key is nested: {printed}"
        );
        assert!(!printed.contains(&format!("{PLANTED_KEY:#?}")));
        assert!(leaks_the_planted_key(&printed));
    }
}
