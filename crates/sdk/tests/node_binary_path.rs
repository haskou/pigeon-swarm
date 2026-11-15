// SPDX-License-Identifier: AGPL-3.0-only
//! The check of the prebuilt `pigeon-node` path (`support/node_binary_path.rs`):
//! only `<target directory>/prebuilt/pigeon-node` is accepted. The helper that
//! starts the node is compiled into several test binaries; this check runs in
//! this one only.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/node_binary_path.rs"]
mod binary_path;

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

use binary_path::{
    NODE_BINARY_VARIABLE, NodeBinaryError, TARGET_DIRECTORY_VARIABLE, resolve_node_binary,
};

// Files and folders come from `tempfile`: the clippy.toml of this crate bans
// `std::fs::write` and `create_dir` outside the key-file store (PS-868). A
// builder with no random part gives the exact names the recipe uses.
fn text(path: &Path) -> OsString {
    path.as_os_str().to_owned()
}

fn named_dir_in(parent: &Path, name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(name)
        .rand_bytes(0)
        .tempdir_in(parent)
        .unwrap()
}

fn named_file_in(parent: &Path, name: &str) -> tempfile::NamedTempFile {
    tempfile::Builder::new()
        .prefix(name)
        .rand_bytes(0)
        .tempfile_in(parent)
        .unwrap()
}

/// A target directory with `prebuilt/pigeon-node` in it, as the recipe makes it.
struct Layout {
    target: tempfile::TempDir,
    prebuilt: tempfile::TempDir,
    node: tempfile::NamedTempFile,
}

fn new_layout() -> Layout {
    let target = tempfile::tempdir().unwrap();
    let prebuilt = named_dir_in(target.path(), "prebuilt");
    let node = named_file_in(prebuilt.path(), "pigeon-node");
    Layout {
        target,
        prebuilt,
        node,
    }
}

fn resolve(binary: &Path, target: &Path) -> Result<PathBuf, NodeBinaryError> {
    resolve_node_binary(Some(text(binary)), Some(text(target)))
}

#[test]
fn the_prebuilt_node_in_the_target_directory_is_accepted() {
    let layout = new_layout();
    let resolved = resolve(layout.node.path(), layout.target.path()).unwrap();
    assert_eq!(resolved, layout.node.path().canonicalize().unwrap());
}

#[test]
fn an_unset_binary_variable_is_refused_by_name() {
    let layout = new_layout();
    assert_eq!(
        resolve_node_binary(None, Some(text(layout.target.path()))),
        Err(NodeBinaryError::Unset(NODE_BINARY_VARIABLE))
    );
}

#[test]
fn an_unset_target_directory_is_refused_by_name() {
    let layout = new_layout();
    assert_eq!(
        resolve_node_binary(Some(text(layout.node.path())), None),
        Err(NodeBinaryError::Unset(TARGET_DIRECTORY_VARIABLE))
    );
}

#[test]
fn a_missing_file_is_refused() {
    let target = tempfile::tempdir().unwrap();
    let binary = target.path().join("prebuilt").join("pigeon-node");
    assert!(matches!(
        resolve(&binary, target.path()),
        Err(NodeBinaryError::Missing(_))
    ));
}

#[test]
fn a_cargo_output_binary_under_the_target_directory_is_refused() {
    let layout = new_layout();
    let debug = named_dir_in(layout.target.path(), "debug");
    let linked_by_the_test_build = named_file_in(debug.path(), "pigeon-node");
    assert!(matches!(
        resolve(linked_by_the_test_build.path(), layout.target.path()),
        Err(NodeBinaryError::NotThePrebuiltPath { .. })
    ));
}

#[test]
fn another_file_of_the_prebuilt_directory_is_refused() {
    let layout = new_layout();
    let other = named_file_in(layout.prebuilt.path(), "other-node");
    assert!(matches!(
        resolve(other.path(), layout.target.path()),
        Err(NodeBinaryError::NotThePrebuiltPath { .. })
    ));
}

#[test]
fn a_binary_outside_the_target_directory_is_refused() {
    let layout = new_layout();
    let elsewhere = new_layout();
    assert!(matches!(
        resolve(elsewhere.node.path(), layout.target.path()),
        Err(NodeBinaryError::NotThePrebuiltPath { .. })
    ));
}

#[test]
fn a_path_that_climbs_out_of_the_target_directory_is_refused() {
    let outer = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir_in(outer.path()).unwrap();
    let sibling_prebuilt = named_dir_in(outer.path(), "prebuilt");
    let outside = named_file_in(sibling_prebuilt.path(), "pigeon-node");
    let climbing = target
        .path()
        .join("..")
        .join("prebuilt")
        .join(outside.path().file_name().unwrap());
    assert!(matches!(
        resolve(&climbing, target.path()),
        Err(NodeBinaryError::NotThePrebuiltPath { .. })
    ));
}

#[test]
fn a_directory_in_place_of_the_binary_is_refused() {
    let target = tempfile::tempdir().unwrap();
    let prebuilt = named_dir_in(target.path(), "prebuilt");
    let directory = named_dir_in(prebuilt.path(), "pigeon-node");
    assert!(matches!(
        resolve(directory.path(), target.path()),
        Err(NodeBinaryError::NotAFile(_))
    ));
}

#[test]
fn a_sibling_whose_name_starts_like_the_target_directory_is_refused() {
    let outer = tempfile::tempdir().unwrap();
    let target = tempfile::tempdir_in(outer.path()).unwrap();
    let target_name = target.path().file_name().unwrap().to_str().unwrap();
    let sibling = tempfile::Builder::new()
        .prefix(target_name)
        .tempdir_in(outer.path())
        .unwrap();
    let prebuilt = named_dir_in(sibling.path(), "prebuilt");
    let binary = named_file_in(prebuilt.path(), "pigeon-node");
    assert!(matches!(
        resolve(binary.path(), target.path()),
        Err(NodeBinaryError::NotThePrebuiltPath { .. })
    ));
}
