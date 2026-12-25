// SPDX-License-Identifier: AGPL-3.0-only
//! Which networks open, and which files refuse the start.

use pigeon_crypto::node_keys::NodeKeyFileError;

use super::super::test_place::{Place, config, network};
use super::*;

const TWO: [&str; 4] = ["--private-network", "0a", "--private-network", "0b"];

/// The refusal of a start on `place`.
fn refused(place: &mut Place, arguments: &[&str]) -> IdentityError {
    match place.open(&config(arguments)) {
        Ok(opened) => panic!("{} networks opened", opened.len()),
        Err(error) => error,
    }
}

#[test]
fn a_network_without_a_key_file_is_left_out_and_gets_no_identity() {
    let mut place = Place::new();
    place.seal(&network(0x0b), 7);
    let opened = place.open(&config(&TWO)).unwrap();
    let ids: Vec<_> = opened.iter().map(|one| one.network.id()).collect();
    assert_eq!(ids, [&network(0x0b)]);
    let instance = opened[0].network.instance_name().as_str();
    assert_eq!(
        place.sealed_files(),
        [
            format!("identity.{instance}.v1"),
            format!("node-secret.{instance}.v1"),
            format!("pnet.{instance}.v1"),
        ]
    );
}

#[test]
fn each_network_has_its_own_identity_and_keeps_it() {
    let mut place = Place::new();
    place.seal(&network(0x0a), 7);
    place.seal(&network(0x0b), 7);
    let peers = |opened: Vec<OpenedNetwork>| -> Vec<_> {
        opened.iter().map(|one| one.keypair.peer_id()).collect()
    };
    let first = peers(place.open(&config(&TWO)).unwrap());
    assert_eq!(first.len(), 2);
    assert_ne!(first[0], first[1]);
    assert_eq!(peers(place.open(&config(&TWO)).unwrap()), first);
}

#[test]
fn a_key_file_under_another_operator_key_refuses_and_makes_no_identity() {
    let mut place = Place::new();
    let id = network(0x0a);
    place.seal_as(&id, 7, 2, &id);
    let error = refused(&mut place, &TWO[..2]);
    let IdentityError::Open { path, source } = &error else {
        panic!("{error}");
    };
    assert_eq!(*path, place.key_path(&id));
    assert_eq!(*source, NodeKeyFileError::TagMismatch);
    assert_eq!(place.sealed_files().len(), 1, "only the key file");
}

#[test]
fn a_key_file_of_another_network_refuses() {
    let mut place = Place::new();
    place.seal_as(&network(0x0c), 7, 1, &network(0x0a));
    let error = refused(&mut place, &TWO[..2]);
    let IdentityError::Open { path, source } = &error else {
        panic!("{error}");
    };
    assert_eq!(*path, place.key_path(&network(0x0a)));
    assert_eq!(*source, NodeKeyFileError::NetworkMismatch);
    assert_eq!(place.sealed_files().len(), 1, "only the key file");
}

#[test]
fn a_key_file_that_cannot_be_read_is_never_taken_as_absent() {
    let mut place = Place::new();
    let id = network(0x0a);
    std::fs::create_dir(place.key_path(&id)).unwrap();
    assert!(matches!(
        refused(&mut place, &TWO[..2]),
        IdentityError::Read(_)
    ));
}
