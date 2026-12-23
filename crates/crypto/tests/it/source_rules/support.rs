// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the source rule tests share.

use std::fs;
use std::path::{Path, PathBuf};

pub(super) const SRC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src");

/// Every `.rs` file below `dir` as (path, text).
pub(super) fn rust_sources(dir: &Path) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            found.extend(rust_sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let text = fs::read_to_string(&path).expect("readable source");
            found.push((path.display().to_string(), text));
        }
    }
    found
}

/// The fixtures of one kind under `base` as (name without extension, text).
pub(super) fn fixtures_in(base: &str, kind: &str) -> Vec<(String, String)> {
    let directory: PathBuf = Path::new(base).join(kind);
    let mut found = Vec::new();
    for entry in fs::read_dir(&directory).expect("fixture directory") {
        let path = entry.expect("entry").path();
        let file_name = path.file_name().expect("file name").to_string_lossy();
        let name = file_name
            .strip_suffix(".rs.txt")
            .unwrap_or_else(|| panic!("{file_name}: fixtures end in .rs.txt"))
            .to_owned();
        found.push((name, fs::read_to_string(&path).expect("readable fixture")));
    }
    found
}

/// Fails when the manifest and the directory under `base` differ, naming each difference.
pub(super) fn assert_manifest_equals(base: &str, kind: &str, manifest: &[&str]) {
    let mut on_disk: Vec<String> = fixtures_in(base, kind)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    on_disk.sort();
    let mut listed: Vec<&str> = manifest.to_vec();
    listed.sort_unstable();
    let missing: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|name| !on_disk.iter().any(|found| found == name))
        .collect();
    let unlisted: Vec<&String> = on_disk
        .iter()
        .filter(|found| !listed.contains(&found.as_str()))
        .collect();
    assert!(
        missing.is_empty() && unlisted.is_empty(),
        "{kind}: listed but not on disk: {missing:?}; on disk but not listed: {unlisted:?}"
    );
}

/// The source path relative to `src/`, with `/` separators.
pub(super) fn relative_to_src(path: &str) -> String {
    Path::new(path)
        .strip_prefix(SRC)
        .expect("a path below src")
        .to_string_lossy()
        .replace('\\', "/")
}

/// `src/creation.rs`, the one file that makes the `creation::Token`.
pub(super) const CREATION_SOURCE: &str = include_str!("../../../src/creation.rs");

/// `src/seed/block.rs`, the one module that reads the seed bytes.
pub(super) const SEED_BLOCK_SOURCE: &str = include_str!("../../../src/seed/block.rs");

/// Source with the first `from` replaced by `to`; the text must exist.
pub(super) fn replaced(source: &str, from: &str, to: &str) -> String {
    assert!(source.contains(from), "the planted case needs `{from}`");
    source.replacen(from, to, 1)
}

/// The reviewed-content manifest of the capability files.
pub(super) const CAPABILITY_MANIFEST: &str = include_str!("../../capability_files.txt");

/// The capability files as (manifest path, exact bytes).
pub(super) const CAPABILITY_FILES: [(&str, &[u8]); 32] = [
    (
        "src/creation.rs",
        include_bytes!("../../../src/creation.rs"),
    ),
    ("src/seed.rs", include_bytes!("../../../src/seed.rs")),
    (
        "src/seed/block.rs",
        include_bytes!("../../../src/seed/block.rs"),
    ),
    (
        "src/seed/generation.rs",
        include_bytes!("../../../src/seed/generation.rs"),
    ),
    // The sink of the seed's persist exit (`SeedSealing::seal`).
    (
        "src/local_protection/seed_wrap.rs",
        include_bytes!("../../../src/local_protection/seed_wrap.rs"),
    ),
    // The only file that can build a `DeviceAuthKey`
    // from its field, and the root-key opener `open_sealed` decrypts through.
    (
        "src/device_auth.rs",
        include_bytes!("../../../src/device_auth.rs"),
    ),
    (
        "src/local_protection/seal.rs",
        include_bytes!("../../../src/local_protection/seal.rs"),
    ),
    // The files that can build a `MailboxKey` or a
    // `MailboxWriteKey` from their fields, the owner of their key block (hedged
    // generation and the in-file opener), and the grant reader, whose result is
    // a received key and never one of those.
    (
        "src/mailbox_key.rs",
        include_bytes!("../../../src/mailbox_key.rs"),
    ),
    (
        "src/mailbox_write_key.rs",
        include_bytes!("../../../src/mailbox_write_key.rs"),
    ),
    (
        "src/mailbox_scalar.rs",
        include_bytes!("../../../src/mailbox_scalar.rs"),
    ),
    (
        "src/write_grant.rs",
        include_bytes!("../../../src/write_grant.rs"),
    ),
    // The only file that can build a `ReceivedWriteKey`
    // from its field. New files go at the end, so the positions above hold.
    (
        "src/received_write_key.rs",
        include_bytes!("../../../src/received_write_key.rs"),
    ),
    // The block of the root key, the two other files that
    // make a `RootKeyUse`, the children of `seal.rs` that seal under it, and the
    // files that read the bytes of the wrap key and of its inputs.
    (
        "src/local_protection/key_material.rs",
        include_bytes!("../../../src/local_protection/key_material.rs"),
    ),
    (
        "src/local_protection/hedge_key.rs",
        include_bytes!("../../../src/local_protection/hedge_key.rs"),
    ),
    (
        "src/local_protection/seal/scalar.rs",
        include_bytes!("../../../src/local_protection/seal/scalar.rs"),
    ),
    (
        "src/local_protection/seal/prekeys.rs",
        include_bytes!("../../../src/local_protection/seal/prekeys.rs"),
    ),
    (
        "src/local_protection/seal/seed.rs",
        include_bytes!("../../../src/local_protection/seal/seed.rs"),
    ),
    (
        "src/kdf/combine.rs",
        include_bytes!("../../../src/kdf/combine.rs"),
    ),
    (
        "src/kdf/derivation.rs",
        include_bytes!("../../../src/kdf/derivation.rs"),
    ),
    ("src/factor.rs", include_bytes!("../../../src/factor.rs")),
    // The other product files that may name a banned AEAD or KDF entry
    // point (`clippy.toml`).
    ("src/random.rs", include_bytes!("../../../src/random.rs")),
    (
        "src/history/keys.rs",
        include_bytes!("../../../src/history/keys.rs"),
    ),
    (
        "src/history/seal.rs",
        include_bytes!("../../../src/history/seal.rs"),
    ),
    (
        "src/history/open.rs",
        include_bytes!("../../../src/history/open.rs"),
    ),
    // The only readers of the password bytes and of the database key
    // bytes, where one word or one in-file function hands them to the whole crate.
    (
        "src/password.rs",
        include_bytes!("../../../src/password.rs"),
    ),
    (
        "src/local_protection/database_key.rs",
        include_bytes!("../../../src/local_protection/database_key.rs"),
    ),
    // A child of `random.rs` that draws through it reads
    // its private items without naming `OsRng`, which the file-scoped draw-site
    // rule does not see.
    (
        "src/random/padding_fresh.rs",
        include_bytes!("../../../src/random/padding_fresh.rs"),
    ),
    // ADR 0013 row 35: the id of a queued copy is a child of `random.rs` that
    // draws through it, held for the same reason.
    (
        "src/random/message_id.rs",
        include_bytes!("../../../src/random/message_id.rs"),
    ),
    // ADR 0013 rows 32 to 34 and 36: the uniform draw is a child of
    // `random.rs` that draws through `process_context`, held for the same reason.
    (
        "src/random/uniform.rs",
        include_bytes!("../../../src/random/uniform.rs"),
    ),
    // The test-support reader of the private bytes of the
    // three mailbox key types, where a second reader or a borrow would hand
    // them to every test crate.
    (
        "src/canary_bytes.rs",
        include_bytes!("../../../src/canary_bytes.rs"),
    ),
    // ADR 0002 section 2.12: the one HMAC site of the record tags and the
    // record-set sum.
    (
        "src/local_protection/record_tag.rs",
        include_bytes!("../../../src/local_protection/record_tag.rs"),
    ),
    // ADR 0013 row 46: the lasting id of a history row is a child of `random.rs` that draws
    // through it, held for the same reason as the id of a copy.
    (
        "src/random/history_row_id.rs",
        include_bytes!("../../../src/random/history_row_id.rs"),
    ),
];
