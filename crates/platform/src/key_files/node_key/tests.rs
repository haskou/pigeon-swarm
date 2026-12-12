// SPDX-License-Identifier: AGPL-3.0-only
//! The names of the node key files and the targets that create or replace them.
#![cfg(target_os = "linux")]

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;

use super::{
    InvalidNodeInstanceName, NewNodeKey, NodeInstanceName, NodeKeyFile, NodeKeyRole, PROOF_LEN,
    create_node_key_file, replace_node_proof,
};
use crate::data_dir::prepare_locked;
use crate::key_files::test_places::{names, places, plant};

const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// ---- the instance name ----

#[test]
fn an_instance_is_public_or_64_lowercase_hex_digits() {
    assert_eq!(NodeInstanceName::new("public").unwrap().as_str(), "public");
    assert_eq!(NodeInstanceName::new(HEX).unwrap().as_str(), HEX);
    assert_eq!(
        NodeInstanceName::public(),
        NodeInstanceName::new("public").unwrap()
    );
    assert_eq!(
        NodeInstanceName::new(&"0".repeat(64)).unwrap().as_str(),
        "0".repeat(64)
    );
    assert_eq!(
        NodeInstanceName::new(&"f".repeat(64)).unwrap().as_str(),
        "f".repeat(64)
    );
}

#[test]
fn every_other_instance_is_refused() {
    let upper = HEX.to_uppercase();
    let mixed = format!("A{}", &HEX[1..]);
    let non_hex = format!("g{}", &HEX[1..]);
    let with_separator = format!("{}/{}", &HEX[..31], &HEX[32..]);
    let refused = [
        "",
        "PUBLIC",
        "Public",
        "public ",
        " public",
        "public/..",
        "public.v1",
        "../x",
        "..",
        ".",
        "/etc/passwd",
        "a/b",
        "a\\b",
        "public\0",
        &HEX[..63],
        &HEX[..1],
        &format!("{HEX}0"),
        upper.as_str(),
        mixed.as_str(),
        non_hex.as_str(),
        with_separator.as_str(),
        &"é".repeat(32),
        &"٠".repeat(64),
    ];
    for text in refused {
        assert_eq!(
            NodeInstanceName::new(text),
            Err(InvalidNodeInstanceName),
            "{text:?}"
        );
    }
}

#[test]
fn the_refusal_names_the_fix() {
    let message = InvalidNodeInstanceName.to_string();

    assert!(message.contains("public"), "{message}");
    assert!(message.contains("64 lowercase hex"), "{message}");
}

// ---- the file names ----

#[test]
fn the_names_of_the_files_are_the_closed_grammar() {
    let public = NodeInstanceName::public();
    let private = NodeInstanceName::new(HEX).unwrap();
    assert_eq!(
        NodeKeyFile::NodeSecret(public.clone()).file_name(),
        "node-secret.public.v1"
    );
    assert_eq!(
        NodeKeyFile::Identity(public.clone()).file_name(),
        "identity.public.v1"
    );
    assert_eq!(NodeKeyFile::Pnet(public).file_name(), "pnet.public.v1");
    assert_eq!(
        NodeKeyFile::NodeSecret(private.clone()).file_name(),
        format!("node-secret.{HEX}.v1")
    );
    assert_eq!(
        NodeKeyFile::Identity(private.clone()).file_name(),
        format!("identity.{HEX}.v1")
    );
    assert_eq!(
        NodeKeyFile::Pnet(private).file_name(),
        format!("pnet.{HEX}.v1")
    );
}

#[test]
fn a_name_parses_back_to_its_file_and_only_a_name_of_the_grammar_does() {
    for file in [
        NodeKeyFile::NodeSecret(NodeInstanceName::public()),
        NodeKeyFile::Identity(NodeInstanceName::new(HEX).unwrap()),
        NodeKeyFile::Pnet(NodeInstanceName::public()),
    ] {
        assert_eq!(NodeKeyFile::from_file_name(&file.file_name()), Some(file));
    }
    for name in [
        "node-secret.public.v2",
        "node-secret.public",
        "node-secret.v1",
        "node-secret..v1",
        "node-proof.public.v1",
        "other.public.v1",
        "Identity.public.v1",
        "identity.PUBLIC.v1",
        "identity.public.v1 ",
        "identity.public.v1.tmp-1",
    ] {
        assert_eq!(NodeKeyFile::from_file_name(name), None, "{name}");
    }
}

#[test]
fn a_new_key_is_the_node_secret_or_the_identity_and_names_its_sealed_file() {
    let instance = NodeInstanceName::new(HEX).unwrap();

    assert_eq!(
        NewNodeKey::NodeSecret(instance.clone()).file(),
        NodeKeyFile::NodeSecret(instance.clone())
    );
    assert_eq!(
        NewNodeKey::Identity(instance.clone()).file(),
        NodeKeyFile::Identity(instance)
    );
}

// ---- the targets ----

fn locked_data_dir() -> (
    crate::key_files::test_places::Places,
    crate::data_dir::DataDirLock,
) {
    let places = places();
    let (_directory, lock) = prepare_locked(&places.data_dir).unwrap();
    (places, lock)
}

#[test]
fn a_create_writes_the_sealed_bytes_owner_only_and_leaves_no_temporary() {
    let (places, mut lock) = locked_data_dir();
    let key = NewNodeKey::NodeSecret(NodeInstanceName::public());

    create_node_key_file(lock.create_target(&key), &[9_u8; 63]).unwrap();

    let path = places.data_dir.join("node-secret.public.v1");
    assert_eq!(fs::read(&path).unwrap(), [9_u8; 63]);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(fs::metadata(&path).unwrap().nlink(), 1);
    assert_eq!(
        names(&places.data_dir),
        ["node-secret.public.v1", "node.lock"]
    );
}

#[test]
fn a_create_over_an_existing_file_says_so_and_leaves_it() {
    let (places, mut lock) = locked_data_dir();
    let key = NewNodeKey::Identity(NodeInstanceName::public());
    plant(
        &places.data_dir.join("identity.public.v1"),
        &[1_u8; 63],
        0o600,
    );

    let error = create_node_key_file(lock.create_target(&key), &[2_u8; 63]).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(places.data_dir.join("identity.public.v1")).unwrap(),
        [1_u8; 63]
    );
    assert_eq!(names(&places.data_dir), ["identity.public.v1", "node.lock"]);
}

#[test]
fn the_target_of_the_proof_file_is_never_created() {
    let (places, mut lock) = locked_data_dir();

    let error = create_node_key_file(lock.proof_target(), &[1_u8; PROOF_LEN]).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(names(&places.data_dir), ["node.lock"]);
}

#[test]
fn the_proof_is_written_and_replaced_atomically_with_no_temporary() {
    let (places, mut lock) = locked_data_dir();
    let path = places.data_dir.join("node-proof.public.v1");

    replace_node_proof(lock.proof_target(), &[1_u8; PROOF_LEN]).unwrap();
    assert_eq!(fs::read(&path).unwrap(), [1_u8; PROOF_LEN]);
    replace_node_proof(lock.proof_target(), &[2_u8; PROOF_LEN]).unwrap();

    assert_eq!(fs::read(&path).unwrap(), [2_u8; PROOF_LEN]);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(
        names(&places.data_dir),
        ["node-proof.public.v1", "node.lock"]
    );
}

#[test]
fn a_sealed_file_is_never_replaced_through_the_proof_write() {
    let (places, mut lock) = locked_data_dir();
    let key = NewNodeKey::NodeSecret(NodeInstanceName::public());

    let error = replace_node_proof(lock.create_target(&key), &[1_u8; PROOF_LEN]).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(names(&places.data_dir), ["node.lock"]);
}

#[test]
fn a_target_shows_its_role_and_no_path() {
    let (places, mut lock) = locked_data_dir();
    let key = NewNodeKey::Identity(NodeInstanceName::public());
    let directory = places.data_dir.display().to_string();

    let created = lock.create_target(&key);
    let role = created.role();
    let shown = format!("{created:?}");
    drop(created);
    let proof = lock.proof_target();
    let proof_role = proof.role();
    let proof_shown = format!("{proof:?}");

    assert_eq!(role, NodeKeyRole::Identity);
    assert_eq!(proof_role, NodeKeyRole::Proof);
    assert_eq!(shown, "NodeKeyTarget { role: Identity, .. }");
    assert_eq!(proof_shown, "NodeKeyTarget { role: Proof, .. }");
    assert!(!shown.contains(&directory) && !proof_shown.contains(&directory));
}

#[test]
fn the_target_of_a_node_secret_is_its_own_role() {
    let (_places, mut lock) = locked_data_dir();
    let key = NewNodeKey::NodeSecret(NodeInstanceName::public());

    assert_eq!(lock.create_target(&key).role(), NodeKeyRole::NodeSecret);
}
