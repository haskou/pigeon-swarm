// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: the owner stores, lists and removes objects beside a serving node, and
//! the start of the node deletes the files of objects that have no row (ADR 0009 section 2.10).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use pigeon_platform::data_dir;

use crate::node_identity::fixture::{Place, bare, serve};

/// The root of 65 537 bytes, byte `i` equal to `i mod 251`, in blocks of 64 KiB, as
/// `crates/crypto/tests/vectors/object_manifest_v1.txt` has it.
const ROOT: &str = "ef1a28940b6aa530539dd11e9d7bd6efbd8adffbe7eed537c1d17d61f1772efd";

const OPTIONS: [&str; 4] = [
    "--data-plane-store-cap",
    "1048576",
    "--data-plane-block-kib",
    "64",
];

fn serving(place: &Place) -> Command {
    let mut command = place.node();
    command.env("RUST_LOG", "trace").args(OPTIONS);
    command
}

/// `pigeon-node object` with the data directory of `place` and no key file.
fn object(place: &Place, arguments: &[&str]) -> Output {
    bare(place, "trace")
        .args(OPTIONS)
        .arg("object")
        .args(arguments)
        .output()
        .expect("cannot run pigeon-node")
}

fn printed(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn sample(place: &Place) -> String {
    let file = place.root.join("sample");
    let bytes: Vec<u8> = (0..=250).cycle().take(65_537).collect();
    fs::write(&file, bytes).unwrap();
    file.to_str().unwrap().to_owned()
}

#[test]
fn an_object_is_imported_listed_and_removed_beside_a_serving_node() {
    let place = Place::new();
    let mut node = serve(serving(&place));
    let file = sample(&place);

    assert_eq!(
        printed(&object(&place, &["import", &file])),
        format!("uploaded object={ROOT} bytes=65537\n")
    );
    assert_eq!(
        printed(&object(&place, &["list"])),
        format!("object={ROOT} bytes=65537 stored=65601\n")
    );
    assert_eq!(
        printed(&object(&place, &["remove", ROOT])),
        format!("removed object={ROOT}\n")
    );
    assert_eq!(printed(&object(&place, &["list"])), "");
    let again = object(&place, &["remove", ROOT]);
    assert_eq!(again.status.code(), Some(1), "{again:?}");
    assert!(again.stdout.is_empty(), "{again:?}");
    let reason = String::from_utf8(again.stderr).unwrap();
    assert!(reason.contains("does not hold this object"), "{reason}");

    let log = node.stop();
    assert!(!log.contains(ROOT), "the log names an object:\n{log}");
}

#[test]
fn the_start_deletes_the_files_of_objects_without_a_row_and_keeps_the_held_ones() {
    let place = Place::new();
    let folders = [place.file("objects"), place.file("objects").join("public")];
    for folder in &folders {
        data_dir::prepare(folder).unwrap();
    }
    let orphans: [PathBuf; 2] =
        ["blocks", "proofs"].map(|kind| folders[1].join(format!("{}.{kind}", "5a".repeat(32))));
    let notes = folders[1].join("notes.txt");
    let imported = object(&place, &["import", &sample(&place)]);
    for path in orphans.iter().chain([&notes]) {
        fs::write(path, "bytes").unwrap();
    }

    serve(serving(&place)).stop();

    for path in &orphans {
        assert!(!path.exists(), "kept {}", path.display());
    }
    assert!(notes.exists(), "a file with another name went");
    assert_eq!(
        printed(&imported),
        format!("uploaded object={ROOT} bytes=65537\n")
    );
    for kind in ["blocks", "proofs"] {
        assert!(folders[1].join(format!("{ROOT}.{kind}")).is_file());
    }
}

/// A node whose owner stores nothing gets no file of the objects.
#[test]
fn a_start_without_a_cap_makes_no_store() {
    let place = Place::new();
    serve(place.node()).stop();
    for name in ["objects", "objects.db"] {
        assert!(!place.file(name).exists(), "{name} was made");
    }
}
