// SPDX-License-Identifier: AGPL-3.0-only
//! The `openssl` oracle: it decrypts every page of the database file independently of `SQLCipher`.

use super::keys::{IV_LEN, PAGE_SIZE, RESERVE, SALT_LEN};
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_store::error::StoreError;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

/// The 64 hex digits of the raw key, read through the only way out of the
/// secret type (test code only).
pub(crate) fn key_hex(key: &DatabaseKey) -> String {
    let mut hex = String::new();
    key.with_sqlcipher_key_statement(|statement| {
        hex.push_str(&statement[16..80]);
        Ok::<(), StoreError>(())
    })
    .unwrap();
    hex
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// AES-256-CBC of one page by `openssl enc`, outside `SQLCipher`.
pub(crate) fn openssl_decrypt(key_hex: &str, iv: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut child = pigeon_test_support::files::command("openssl")
        .args([
            "enc",
            "-d",
            "-aes-256-cbc",
            "-nopad",
            "-K",
            key_hex,
            "-iv",
            &hex(iv),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the openssl command of the ./dev image");
    child.stdin.take().unwrap().write_all(ciphertext).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Every page of `path` decrypted (`SQLCipher` 4 layout: page 1 starts with
/// the 16-byte salt; each page ends with an 80-byte reserve whose first 16
/// bytes are the CBC IV).
pub(crate) fn decrypted_pages(path: &Path, key_hex: &str) -> Vec<Vec<u8>> {
    let file = std::fs::read(path).unwrap();
    assert_eq!(file.len() % PAGE_SIZE, 0, "whole pages");
    file.chunks(PAGE_SIZE)
        .enumerate()
        .map(|(index, page)| {
            let start = if index == 0 { SALT_LEN } else { 0 };
            let end = PAGE_SIZE - RESERVE;
            openssl_decrypt(key_hex, &page[end..end + IV_LEN], &page[start..end])
        })
        .collect()
}

/// The oracle reads the SQLite header correctly: page size 4096 and an
/// 80-byte reserve at the offsets of the SQLite file format (bytes 16-17, 20),
/// counted from the start of page 1 (the decrypted part starts at byte 16).
pub(crate) fn assert_the_oracle_reads_the_header(pages: &[Vec<u8>]) {
    let header = &pages[0];
    assert_eq!(&header[..2], &[0x10, 0x00], "page size 4096");
    assert_eq!(header[4], 80, "reserve bytes");
    assert_eq!(&header[5..8], &[64, 32, 32], "fixed payload fractions");
}
